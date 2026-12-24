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

app = FastAPI(
    title="Zero-Trust Cognitive Firewall - Guard Tool Gateway",
    version="0.4.0-phase4" if CognitiveFirewall is not None else "0.2.0-phase2",
)

UNIFIED_LOG_PATH = os.getenv("UNIFIED_LOG_PATH", "/app/logs/unified_audit.jsonl")

audit_logger = UnifiedLogger(
    service="guard",
    component="guard_gateway",
    log_path=UNIFIED_LOG_PATH,
    emit_stdout=True,
)
tool_executor = ToolExecutor()
cognitive_firewall = (
    CognitiveFirewall(FirewallConfig.from_env())
    if CognitiveFirewall is not None and FirewallConfig is not None
    else None
)
source_tagger = SourceTagger(inspector=cognitive_firewall)


class FirewallToggleRequest(BaseModel):
    """Runtime toggle payload for Layer 1 Cognitive Firewall (Ablation & Phase 7 UI)."""

    enabled: bool


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return Guard container health, phase status, and active boundary configuration."""
    fw_status = cognitive_firewall.get_status() if cognitive_firewall is not None else None
    return {
        "status": "ok",
        "service": "guard",
        "zone": "Zone 3 - Trusted Security Core",
        "phase": "task-4-cognitive-firewall" if cognitive_firewall is not None else "task-2-core-agent",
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

    severity = (
        LogSeverity.WARN
        if response.status in (ToolExecutionStatus.BLOCKED, ToolExecutionStatus.ERROR)
        else LogSeverity.INFO
    )
    audit_logger.log(
        event_type="tool_execution_completed",
        session_id=response.session_id,
        trace_id=response.trace_id,
        step_index=request.step_index,
        boundary="TB3",
        severity=severity,
        latency_ms=response.latency_ms,
        component="tool_executor",
        payload={
            "call_id": response.call_id,
            "tool_name": response.tool_name,
            "status": response.status.value,
            "policy_decision": response.policy_decision,
            "reason": response.reason,
            "taint_tags_added": response.taint_tags_added,
        },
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
