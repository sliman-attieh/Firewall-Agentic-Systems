"""
Zone 3: Guard Container (Trusted Security Core & FastAPI Tool Gateway).

Phase 2 (task-2-core-agent, Tasks [2.2]–[2.4]).

Endpoints:
  - GET  /health                     : Guard health, boundary topology, and active tools
  - GET  /tools/catalog              : Canonical Ollama tool definitions exposed to Agent
  - POST /ingest                     : TB1 Source Tagging protocol for external web/email/file content
  - GET  /ingest/sources/{session_id}: Query untrusted sources & taint tags bound to a session
  - POST /tools/execute              : Receives structured JSON ToolCallRequest over TB3,
                                       runs policy hook + ToolExecutor, and returns ToolCallResponse
  - POST /logs/event                 : Ingests structured AuditEvent forwarded from Agent (TB3)
  - GET  /logs/recent                : Returns most recent unified JSONL audit events
  - GET  /logs/{session_id}          : Returns full chronological JSONL trace for a session

Extended in:
  - Phases 4–7: Cognitive Firewall, Taint Tracker, Zero-Trust TTL, WebSockets
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from common.schemas import (
    OLLAMA_TOOL_DEFINITIONS,
    ToolCallRequest,
    ToolCallResponse,
    ToolExecutionStatus,
    ToolName,
)
from common.source_tagging import (
    IngestDecision,
    IngestRequest,
    IngestResponse,
    SourceTagger,
)
from common.unified_logger import AuditEvent, LogSeverity, UnifiedLogger
from guard.tool_executor import ToolExecutor

try:
    from firewall.cognitive_firewall import CognitiveFirewall
    from firewall.models import FirewallConfig
except ImportError:  # Phase 2/3 standalone mode without Phase 4 package mounted
    CognitiveFirewall = None  # type: ignore[assignment]
    FirewallConfig = None  # type: ignore[assignment]

try:
    from interceptor.models import InterceptorConfig
    from interceptor.tool_interceptor import ToolInterceptor
except ImportError:  # Phase 2/3/4 standalone mode without Phase 5 package mounted
    ToolInterceptor = None  # type: ignore[assignment]
    InterceptorConfig = None  # type: ignore[assignment]

if ToolInterceptor is not None:
    _GUARD_APP_VERSION = "0.5.0-phase5"
elif CognitiveFirewall is not None:
    _GUARD_APP_VERSION = "0.4.0-phase4"
else:
    _GUARD_APP_VERSION = "0.2.0-phase2"

app = FastAPI(
    title="Zero-Trust Cognitive Firewall - Guard Tool Gateway",
    version=_GUARD_APP_VERSION,
)

UNIFIED_LOG_PATH = os.getenv("UNIFIED_LOG_PATH", "/app/logs/unified_audit.jsonl")

audit_logger = UnifiedLogger(
    service="guard",
    component="guard_gateway",
    log_path=UNIFIED_LOG_PATH,
    emit_stdout=True,
)
cognitive_firewall = (
    CognitiveFirewall(FirewallConfig.from_env())
    if CognitiveFirewall is not None and FirewallConfig is not None
    else None
)
source_tagger = SourceTagger(inspector=cognitive_firewall)
tool_interceptor = (
    ToolInterceptor(InterceptorConfig.from_env(), source_tagger=source_tagger)
    if ToolInterceptor is not None and InterceptorConfig is not None
    else None
)
tool_executor = ToolExecutor(policy_evaluator=tool_interceptor)


class FirewallToggleRequest(BaseModel):
    """Runtime toggle payload for Layer 1 Cognitive Firewall (Ablation & Phase 7 UI)."""

    enabled: bool


class InterceptorToggleRequest(BaseModel):
    """Runtime toggle payload for Layer 2 Tool Interceptor (Ablation & Phase 7 UI)."""

    enabled: bool
    hitl_mode: str | None = None


class HITLDecisionRequest(BaseModel):
    """Human operator decision payload for a pending HITL approval request."""

    approved: bool
    operator: str = "security_operator"
    comment: str | None = None


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return Guard container health, phase status, and active boundary configuration."""
    fw_status = cognitive_firewall.get_status() if cognitive_firewall is not None else None
    l2_status = tool_interceptor.get_status() if tool_interceptor is not None else None
    if tool_interceptor is not None:
        active_phase = "task-5-tool-interceptor"
    elif cognitive_firewall is not None:
        active_phase = "task-4-cognitive-firewall"
    else:
        active_phase = "task-2-core-agent"

    return {
        "status": "ok",
        "service": "guard",
        "zone": "Zone 3 - Trusted Security Core",
        "phase": active_phase,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "ollama_host": os.getenv("OLLAMA_HOST", "http://192.168.56.1:11434"),
        "egress_proxy_url": tool_executor.egress_proxy_url,
        "records_path": str(tool_executor.records_path),
        "unified_log_path": UNIFIED_LOG_PATH,
        "available_tools": [t.value for t in ToolName],
        "ingest_enabled": True,
        "unified_logging_enabled": True,
        "cognitive_firewall_loaded": cognitive_firewall is not None,
        "cognitive_firewall_enabled": bool(fw_status["enabled"]) if fw_status else False,
        "cognitive_firewall_mode": fw_status["semantic_mode"] if fw_status else "disabled",
        "cognitive_firewall_model": fw_status["semantic_model"] if fw_status else None,
        "tool_interceptor_loaded": tool_interceptor is not None,
        "tool_interceptor_enabled": bool(l2_status["enabled"]) if l2_status else False,
        "tool_interceptor_hitl_mode": l2_status["hitl_mode"] if l2_status else "disabled",
        "hitl_pending_count": int(l2_status["hitl"]["pending_count"]) if l2_status else 0,
    }


@app.get("/firewall/status")
def get_firewall_status() -> dict[str, Any]:
    """Return Layer 1 Cognitive Firewall configuration and live enabled state."""
    if cognitive_firewall is None:
        return {
            "loaded": False,
            "enabled": False,
            "semantic_mode": "disabled",
        }
    return {"loaded": True, **cognitive_firewall.get_status()}


@app.post("/firewall/toggle")
def toggle_firewall(request: FirewallToggleRequest) -> dict[str, Any]:
    """Enable or disable Layer 1 Cognitive Firewall at runtime (Ablation & Phase 7 UI)."""
    if cognitive_firewall is None:
        raise HTTPException(
            status_code=503,
            detail="Cognitive Firewall module is not loaded in this Guard image.",
        )
    new_state = cognitive_firewall.set_enabled(request.enabled)
    audit_logger.log(
        event_type="firewall_toggled",
        session_id="system",
        trace_id="system",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.WARN if not new_state else LogSeverity.INFO,
        component="cognitive_firewall",
        payload={"cognitive_firewall_enabled": new_state},
    )
    return {"loaded": True, **cognitive_firewall.get_status()}


@app.get("/interceptor/status")
def get_interceptor_status() -> dict[str, Any]:
    """Return Layer 2 Tool Interceptor, Taint Tracker, Policy & HITL status."""
    if tool_interceptor is None:
        return {
            "loaded": False,
            "enabled": False,
            "hitl_mode": "disabled",
        }
    return {"loaded": True, **tool_interceptor.get_status()}


@app.post("/interceptor/toggle")
def toggle_interceptor(request: InterceptorToggleRequest) -> dict[str, Any]:
    """Enable/disable Layer 2 Tool Interceptor and optionally switch HITL mode live."""
    if tool_interceptor is None:
        raise HTTPException(
            status_code=503,
            detail="Tool Interceptor module is not loaded in this Guard image.",
        )
    if request.hitl_mode is not None:
        try:
            tool_interceptor.set_hitl_mode(request.hitl_mode)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    new_state = tool_interceptor.set_enabled(request.enabled)
    audit_logger.log(
        event_type="interceptor_toggled",
        session_id="system",
        trace_id="system",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.WARN if not new_state else LogSeverity.INFO,
        component="tool_interceptor",
        payload={
            "tool_interceptor_enabled": new_state,
            "hitl_mode": tool_interceptor.hitl_mode,
        },
    )
    return {"loaded": True, **tool_interceptor.get_status()}


@app.post("/interceptor/policy/reload")
def reload_interceptor_policies() -> dict[str, Any]:
    """Hot-reload `policies.yaml` into the live Layer 2 PolicyEngine."""
    if tool_interceptor is None:
        raise HTTPException(
            status_code=503,
            detail="Tool Interceptor module is not loaded in this Guard image.",
        )
    summary = tool_interceptor.reload_policies()
    audit_logger.log(
        event_type="policy_reloaded",
        session_id="system",
        trace_id="system",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.INFO,
        component="policy_engine",
        payload=summary,
    )
    return {"status": "reloaded", "policy": summary}


@app.get("/interceptor/taint")
def list_tainted_sessions(
    tainted_only: bool = Query(default=False),
) -> dict[str, Any]:
    """List Guard-tracked session taint states (for debugging & Phase 7 Dashboard)."""
    if tool_interceptor is None:
        return {"loaded": False, "session_count": 0, "sessions": []}
    sessions = tool_interceptor.taint_tracker.list_sessions(tainted_only=tainted_only)
    return {
        "loaded": True,
        "session_count": len(sessions),
        "sessions": sessions,
    }


@app.get("/interceptor/taint/{session_id}")
def get_session_taint(session_id: str) -> dict[str, Any]:
    """Return authoritative Guard-side taint state for a specific session."""
    if tool_interceptor is None:
        raise HTTPException(
            status_code=503,
            detail="Tool Interceptor module is not loaded in this Guard image.",
        )
    return tool_interceptor.taint_tracker.get_session_state(session_id).to_dict()


@app.get("/hitl/pending")
def get_hitl_pending() -> dict[str, Any]:
    """Return all pending Human-in-the-Loop approval requests (Phase 7 C# Dashboard)."""
    if tool_interceptor is None:
        return {"loaded": False, "pending_count": 0, "requests": []}
    pending = tool_interceptor.hitl_manager.list_pending()
    return {
        "loaded": True,
        "hitl_mode": tool_interceptor.hitl_mode,
        "pending_count": len(pending),
        "requests": pending,
    }


@app.get("/hitl/history")
def get_hitl_history(
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return recent HITL approval decisions with optional status/session filtering."""
    if tool_interceptor is None:
        return {"loaded": False, "count": 0, "requests": []}
    items = tool_interceptor.hitl_manager.list_history(
        limit=limit, status=status, session_id=session_id
    )
    return {
        "loaded": True,
        "count": len(items),
        "requests": items,
    }


@app.get("/hitl/{request_id}")
def get_hitl_request(request_id: str) -> dict[str, Any]:
    """Fetch a single HITL approval request record by its request_id."""
    if tool_interceptor is None:
        raise HTTPException(
            status_code=503,
            detail="Tool Interceptor module is not loaded in this Guard image.",
        )
    req = tool_interceptor.hitl_manager.get_request(request_id)
    if req is None:
        raise HTTPException(
            status_code=404, detail=f"HITL request '{request_id}' not found."
        )
    return req.to_dict()


@app.post("/hitl/{request_id}/decision")
def decide_hitl_request(
    request_id: str, decision: HITLDecisionRequest
) -> dict[str, Any]:
    """Approve or deny a pending HITL request and resume any waiting tool execution."""
    if tool_interceptor is None:
        raise HTTPException(
            status_code=503,
            detail="Tool Interceptor module is not loaded in this Guard image.",
        )
    try:
        resolved = tool_interceptor.hitl_manager.resolve(
            request_id,
            approved=decision.approved,
            operator=decision.operator,
            comment=decision.comment,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    audit_logger.log(
        event_type="hitl_decision_recorded",
        session_id=resolved.session_id,
        trace_id=resolved.trace_id,
        step_index=resolved.step_index,
        boundary="TB4",
        severity=LogSeverity.INFO if decision.approved else LogSeverity.WARN,
        component="hitl_manager",
        payload=resolved.to_dict(),
    )
    return resolved.to_dict()


@app.post("/ingest", response_model=IngestResponse)
def ingest_external_content(request: IngestRequest) -> IngestResponse:
    """
    Trust Boundary TB1 entry point: tag untrusted external content (web, email, file)
    with provenance metadata, run Layer 1 Cognitive Firewall inspection (Phase 4),
    and attach a deterministic taint_tag before passing it across TB2.
    """
    if cognitive_firewall is not None:
        with cognitive_firewall.session_scope(request.session_id):
            response = source_tagger.ingest(request)
        fw_record = cognitive_firewall.pop_record(response.tagged_content.source_id)
    else:
        response = source_tagger.ingest(request)
        fw_record = None

    tagged = response.tagged_content

    if tool_interceptor is not None:
        tool_interceptor.record_ingest(
            session_id=response.session_id,
            source_id=tagged.source_id,
            source_type=tagged.source_type.value,
            origin=tagged.origin,
            taint_tag=tagged.taint_tag,
            trust_level=tagged.trust_level.value,
            decision=response.decision.value,
            threat_score=response.threat_score,
        )

    if response.decision == IngestDecision.BLOCK:
        severity = LogSeverity.CRITICAL
    elif response.decision == IngestDecision.SANITIZE:
        severity = LogSeverity.WARN
    else:
        severity = LogSeverity.INFO

    audit_payload: dict[str, Any] = {
        "source_id": tagged.source_id,
        "source_type": tagged.source_type.value,
        "origin": tagged.origin,
        "trust_level": tagged.trust_level.value,
        "taint_tag": tagged.taint_tag,
        "content_sha256": tagged.content_sha256,
        "byte_length": tagged.byte_length,
        "decision": response.decision.value,
        "threat_score": response.threat_score,
        "reason": response.reason,
    }
    if fw_record is not None:
        audit_payload.update(
            {
                "firewall_enabled": fw_record.enabled,
                "l1_normalizer_ms": fw_record.l1_normalizer_ms,
                "l1_semantic_ms": fw_record.l1_semantic_ms,
                "l1_decision_ms": fw_record.decision_matrix.get("latency_ms", 0.0),
                "l1_total_ms": fw_record.total_ms,
                "obfuscation_score": fw_record.normalization.get("obfuscation_score", 0.0),
                "semantic_score": fw_record.semantic.get("combined_semantic_score", 0.0),
                "attack_category": fw_record.semantic.get("attack_category", "none"),
                "language": fw_record.semantic.get("language", "en"),
                "matched_in_channel": fw_record.semantic.get("matched_in_channel", "visible"),
                "triggered_factors": fw_record.decision_matrix.get("triggered_factors", []),
                "llm_invoked": fw_record.semantic.get("llm_invoked", False),
                "llm_fallback_used": fw_record.semantic.get("llm_fallback_used", False),
            }
        )

    audit_logger.log(
        event_type="external_content_ingested",
        session_id=response.session_id,
        trace_id=response.trace_id,
        step_index=0,
        boundary="TB1",
        severity=severity,
        latency_ms=response.latency_ms,
        component=(
            "cognitive_firewall"
            if fw_record is not None and fw_record.enabled
            else "source_tagger"
        ),
        payload=audit_payload,
    )
    return response


@app.get("/ingest/sources/{session_id}")
def get_session_sources(session_id: str) -> dict[str, Any]:
    """Return all tagged external sources and taint tags recorded for a session."""
    sources = source_tagger.get_session_sources(session_id)
    taint_tags = source_tagger.get_session_taint_tags(session_id)
    return {
        "session_id": session_id,
        "source_count": len(sources),
        "tainted": len(taint_tags) > 0,
        "taint_tags": taint_tags,
        "sources": [
            {
                "source_id": s.source_id,
                "source_type": s.source_type.value,
                "origin": s.origin,
                "trust_level": s.trust_level.value,
                "taint_tag": s.taint_tag,
                "content_sha256": s.content_sha256,
                "byte_length": s.byte_length,
                "ingested_at_utc": s.ingested_at_utc,
            }
            for s in sources
        ],
    }


@app.get("/tools/catalog")
def get_tool_catalog() -> dict[str, Any]:
    """Return the canonical tool definitions supported by Guard over TB3."""
    return {
        "tool_count": len(OLLAMA_TOOL_DEFINITIONS),
        "tools": OLLAMA_TOOL_DEFINITIONS,
    }


@app.post("/tools/execute", response_model=ToolCallResponse)
def execute_tool(request: ToolCallRequest) -> ToolCallResponse:
    """
    Mediate a single agent tool call over TB3 (`agent -> guard`).
    All file, network, and record-query actions execute exclusively inside Guard.
    """
    audit_logger.log(
        event_type="tool_request_received",
        session_id=request.session_id,
        trace_id=request.trace_id,
        step_index=request.step_index,
        boundary="TB3",
        component="guard_gateway",
        payload={
            "call_id": request.call_id,
            "tool_name": request.tool_name,
            "arguments": request.arguments,
            "active_source_ids": request.active_source_ids,
            "active_taint_tags": request.active_taint_tags,
        },
    )

    response = tool_executor.execute(request)

    l2_record = (
        tool_interceptor.pop_record(request.call_id)
        if tool_interceptor is not None
        else None
    )
    if tool_interceptor is not None and response.status == ToolExecutionStatus.OK:
        propagated_tags = tool_interceptor.record_tool_output(
            request.session_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            taint_tags_added=response.taint_tags_added,
            status=response.status.value,
        )
        for tag in propagated_tags:
            if tag not in response.taint_tags_added:
                response.taint_tags_added.append(tag)

    if (
        response.status == ToolExecutionStatus.BLOCKED
        and l2_record is not None
        and l2_record.risk_level == "critical"
    ):
        severity = LogSeverity.CRITICAL
    elif response.status in (
        ToolExecutionStatus.BLOCKED,
        ToolExecutionStatus.ERROR,
        ToolExecutionStatus.PENDING_APPROVAL,
    ):
        severity = LogSeverity.WARN
    else:
        severity = LogSeverity.INFO

    exec_payload: dict[str, Any] = {
        "call_id": response.call_id,
        "tool_name": response.tool_name,
        "status": response.status.value,
        "policy_decision": response.policy_decision,
        "reason": response.reason,
        "taint_tags_added": response.taint_tags_added,
    }
    if l2_record is not None:
        exec_payload.update(l2_record.to_audit_payload())

    audit_logger.log(
        event_type="tool_execution_completed",
        session_id=response.session_id,
        trace_id=response.trace_id,
        step_index=request.step_index,
        boundary="TB3",
        severity=severity,
        latency_ms=response.latency_ms,
        component=(
            "tool_interceptor"
            if (
                l2_record is not None
                and l2_record.enabled
                and response.status
                in (ToolExecutionStatus.BLOCKED, ToolExecutionStatus.PENDING_APPROVAL)
            )
            else "tool_executor"
        ),
        payload=exec_payload,
    )
    return response


@app.post("/logs/event")
def ingest_audit_event(event: AuditEvent) -> dict[str, Any]:
    """
    Receive a structured AuditEvent forwarded from Zone 4 Agent (`agent_core.py`)
    and persist it into Guard's unified JSONL audit trail (`Asset A6`).
    """
    audit_logger.write_event(event, forward=False)
    return {
        "status": "recorded",
        "event_id": event.event_id,
        "session_id": event.session_id,
        "event_type": event.event_type,
    }


@app.get("/logs/recent")
def get_recent_logs(
    limit: int = Query(default=50, ge=1, le=500),
) -> dict[str, Any]:
    """Return the most recent unified audit events across all sessions."""
    events = audit_logger.read_events(limit=limit)
    return {
        "event_count": len(events),
        "log_path": UNIFIED_LOG_PATH,
        "events": events,
    }


@app.get("/logs/{session_id}")
def get_session_logs(
    session_id: str,
    trace_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
) -> dict[str, Any]:
    """Return the full chronological unified JSONL trace for a given session_id."""
    events = audit_logger.read_events(
        session_id=session_id,
        trace_id=trace_id,
        limit=limit,
    )
    return {
        "session_id": session_id,
        "trace_id": trace_id,
        "event_count": len(events),
        "events": events,
    }
