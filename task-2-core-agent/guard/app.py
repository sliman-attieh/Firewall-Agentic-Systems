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

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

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
from guard.tool_executor import PolicyDecision, ToolExecutor, baseline_allow_policy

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

try:
    from zero_trust.models import ZeroTrustConfig
    from zero_trust.zero_trust_engine import ZeroTrustEngine
except ImportError:  # Phase 2–5 standalone mode without Phase 6 package mounted
    ZeroTrustEngine = None  # type: ignore[assignment]
    ZeroTrustConfig = None  # type: ignore[assignment]

if ZeroTrustEngine is not None:
    _GUARD_APP_VERSION = "0.6.0-phase6"
elif ToolInterceptor is not None:
    _GUARD_APP_VERSION = "0.5.0-phase5"
elif CognitiveFirewall is not None:
    _GUARD_APP_VERSION = "0.4.0-phase4"
else:
    _GUARD_APP_VERSION = "0.2.0-phase2"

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
zero_trust_engine = (
    ZeroTrustEngine(ZeroTrustConfig.from_env())
    if ZeroTrustEngine is not None and ZeroTrustConfig is not None
    else None
)


def _layered_policy_evaluator(request: ToolCallRequest) -> PolicyDecision:
    """
    Compose Layer 2 (ToolInterceptor) and Layer 3 (ZeroTrustEngine) cleanly across TB3
    while preserving independent Ablation toggling (`C0`–`C4`).
    """
    l2_decision: PolicyDecision | None = None
    if tool_interceptor is not None:
        l2_decision = tool_interceptor(request)
        if not l2_decision.allowed:
            return l2_decision

    if zero_trust_engine is not None:
        l3_decision = zero_trust_engine(request)
        if not l3_decision.allowed:
            return l3_decision
        if zero_trust_engine.is_enabled:
            return l3_decision

    if l2_decision is not None:
        return l2_decision
    return baseline_allow_policy(request)


tool_executor = ToolExecutor(policy_evaluator=_layered_policy_evaluator)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    if zero_trust_engine is not None:
        await zero_trust_engine.attach_loop()
    try:
        yield
    finally:
        if zero_trust_engine is not None:
            await zero_trust_engine.close_async()


app = FastAPI(
    title="Zero-Trust Cognitive Firewall - Guard Tool Gateway",
    version=_GUARD_APP_VERSION,
    lifespan=_lifespan,
)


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


class ZeroTrustToggleRequest(BaseModel):
    """Runtime toggle payload for Layer 3 Zero-Trust Engine (Ablation & Phase 7 UI)."""

    enabled: bool
    ttl_mode: str | None = None


class TTLGrantRequest(BaseModel):
    """Operator/API request to issue an explicit scoped TTL permission grant."""

    session_id: str
    tool_name: str
    target_scope: str = "*"
    ttl_seconds: float | None = None
    single_use: bool = True
    issued_by: str = "security_operator"
    reason: str | None = None


class TTLRevokeRequest(BaseModel):
    """Operator request to revoke an active TTL grant."""

    reason: str = "manual_revocation"


class ZeroTrustAlertIngestRequest(BaseModel):
    """External Layer 3 alert forwarded from Egress Proxy (TB5) or Host Monitor."""

    severity: str = "WARN"
    source: str = "external"
    category: str = "zero_trust_alert"
    session_id: str = "egress-tb5"
    trace_id: str = "egress-tb5"
    message: str = "Zero-Trust alert received"
    details: dict[str, Any] = Field(default_factory=dict)


class SyscallIngestRequest(BaseModel):
    """Micro-batch of Linux Seccomp audit events pushed by Parrot OS host monitor."""

    container_name: str | None = None
    events: list[dict[str, Any]] = Field(default_factory=list)


class AnomalyResetRequest(BaseModel):
    """Operator reset request clearing session and/or container quarantine state."""

    session_id: str | None = None
    container_name: str | None = None


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return Guard container health, phase status, and active boundary configuration."""
    fw_status = cognitive_firewall.get_status() if cognitive_firewall is not None else None
    l2_status = tool_interceptor.get_status() if tool_interceptor is not None else None
    l3_status = zero_trust_engine.get_status() if zero_trust_engine is not None else None
    if zero_trust_engine is not None:
        active_phase = "task-6-zero-trust-engine"
    elif tool_interceptor is not None:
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
        "zero_trust_loaded": zero_trust_engine is not None,
        "zero_trust_enabled": bool(l3_status["enabled"]) if l3_status else False,
        "zero_trust_ttl_mode": l3_status["ttl_mode"] if l3_status else "disabled",
        "zero_trust_active_grants": int(l3_status["ttl"]["active_grant_count"]) if l3_status else 0,
        "zero_trust_anomaly_state": (
            l3_status["anomaly_tracker"]["container"]["state"] if l3_status else "disabled"
        ),
        "zero_trust_alerts_count": (
            int(l3_status["anomaly_tracker"]["counters"]["total_alerts_emitted"])
            if l3_status
            else 0
        ),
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


# ----------------------------------------------------------------------
# Phase 6 (Layer 3 Zero-Trust Engine) REST APIs (Postman & Phase 7 C# UI)
# ----------------------------------------------------------------------


def _require_zero_trust() -> Any:
    if zero_trust_engine is None:
        raise HTTPException(
            status_code=503,
            detail="Zero-Trust Engine module is not loaded in this Guard image.",
        )
    return zero_trust_engine


@app.get("/zerotrust/status")
def get_zerotrust_status() -> dict[str, Any]:
    """Return Layer 3 Zero-Trust Engine status (TTL, LeakInspector, EgressGuard, Anomaly)."""
    if zero_trust_engine is None:
        return {
            "loaded": False,
            "enabled": False,
            "ttl_mode": "disabled",
        }
    return {"loaded": True, **zero_trust_engine.get_status()}


@app.post("/zerotrust/toggle")
def toggle_zerotrust(request: ZeroTrustToggleRequest) -> dict[str, Any]:
    """Enable/disable Layer 3 Zero-Trust Engine and optionally switch TTL mode live."""
    zt = _require_zero_trust()
    if request.ttl_mode is not None:
        try:
            zt.set_ttl_mode(request.ttl_mode)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    new_state = zt.set_enabled(request.enabled)
    audit_logger.log(
        event_type="zerotrust_toggled",
        session_id="system",
        trace_id="system",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.WARN if not new_state else LogSeverity.INFO,
        component="zero_trust_engine",
        payload={
            "zero_trust_enabled": new_state,
            "ttl_mode": zt.ttl_mode,
        },
    )
    return {"loaded": True, **zt.get_status()}


@app.post("/zerotrust/reload")
def reload_zerotrust_configs() -> dict[str, Any]:
    """Hot-reload Honeytoken manifest and Egress whitelist JSON without restart."""
    zt = _require_zero_trust()
    summary = zt.reload_configs()
    audit_logger.log(
        event_type="zerotrust_reloaded",
        session_id="system",
        trace_id="system",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.INFO,
        component="zero_trust_engine",
        payload=summary,
    )
    return {"status": "reloaded", **summary}


@app.get("/zerotrust/ttl/active")
def get_active_ttl_grants(
    session_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """List currently active ephemeral TTL permission grants."""
    if zero_trust_engine is None:
        return {"loaded": False, "active_count": 0, "grants": []}
    grants = zero_trust_engine.ttl_manager.list_active_grants(session_id=session_id)
    return {
        "loaded": True,
        "ttl_mode": zero_trust_engine.ttl_mode,
        "active_count": len(grants),
        "grants": grants,
    }


@app.get("/zerotrust/ttl/history")
def get_ttl_history(
    limit: int = Query(default=100, ge=1, le=500),
    session_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return chronological TTL grant lifecycle events."""
    if zero_trust_engine is None:
        return {"loaded": False, "count": 0, "history": []}
    items = zero_trust_engine.ttl_manager.list_history(
        limit=limit, session_id=session_id, status=status
    )
    return {"loaded": True, "count": len(items), "history": items}


@app.post("/zerotrust/ttl/grant")
async def issue_ttl_grant(request: TTLGrantRequest) -> dict[str, Any]:
    """Issue a scoped, second-level ephemeral TTL grant (used in strict_pre_grant & UI)."""
    zt = _require_zero_trust()
    decision = await zt.ttl_manager.grant_async(
        session_id=request.session_id,
        tool_name=request.tool_name,
        target_scope=request.target_scope,
        ttl_seconds=request.ttl_seconds,
        single_use=request.single_use,
        issued_by=request.issued_by,
        reason=request.reason,
    )
    audit_logger.log(
        event_type="ttl_grant_requested",
        session_id=request.session_id,
        trace_id=decision.grant.grant_id if decision.grant else "denied",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.INFO if decision.allowed else LogSeverity.WARN,
        component="ttl_manager",
        payload=decision.to_dict(),
    )
    if not decision.allowed:
        raise HTTPException(status_code=403, detail=decision.reason or "TTL grant denied.")
    return decision.to_dict()


@app.post("/zerotrust/ttl/{grant_id}/revoke")
def revoke_ttl_grant(
    grant_id: str,
    request: TTLRevokeRequest | None = None,
) -> dict[str, Any]:
    """Explicitly revoke an active TTL grant before expiration."""
    zt = _require_zero_trust()
    reason = request.reason if request is not None else "manual_revocation"
    revoked = zt.ttl_manager.revoke_grant(grant_id, reason=reason)
    if revoked is None:
        raise HTTPException(
            status_code=404,
            detail=f"Active TTL grant '{grant_id}' not found or already resolved.",
        )
    audit_logger.log(
        event_type="ttl_grant_revoked",
        session_id=revoked.session_id,
        trace_id=revoked.grant_id,
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.WARN,
        component="ttl_manager",
        payload=revoked.to_dict(),
    )
    return revoked.to_dict()


@app.get("/zerotrust/alerts")
def get_zerotrust_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    severity: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return Layer 3 Zero-Trust alerts feed (for Phase 7 C# SecurityDashboard)."""
    if zero_trust_engine is None:
        return {"loaded": False, "alert_count": 0, "alerts": []}
    alerts = zero_trust_engine.anomaly_tracker.list_alerts(
        limit=limit, severity=severity, session_id=session_id
    )
    return {
        "loaded": True,
        "alert_count": len(alerts),
        "alerts": alerts,
    }


@app.post("/zerotrust/alerts/ingest")
def ingest_zerotrust_alert(request: ZeroTrustAlertIngestRequest) -> dict[str, Any]:
    """Receive live alerts pushed by Egress Proxy (TB5) or Host Seccomp Monitor."""
    zt = _require_zero_trust()
    result = zt.ingest_external_alert(request.model_dump())
    sev_str = str(result["alert"].get("severity", "WARN")).upper()
    if sev_str == "CRITICAL":
        log_sev = LogSeverity.CRITICAL
    elif sev_str in ("HIGH", "WARN"):
        log_sev = LogSeverity.WARN
    else:
        log_sev = LogSeverity.INFO
    audit_logger.log(
        event_type="zero_trust_alert_ingested",
        session_id=request.session_id,
        trace_id=request.trace_id,
        step_index=0,
        boundary="TB5" if request.source == "egress_proxy" else "TB4",
        severity=log_sev,
        component=request.source,
        payload=result,
    )
    return result


@app.get("/zerotrust/syscalls")
def get_seccomp_syscalls(
    limit: int = Query(default=100, ge=1, le=500),
    container_name: str | None = Query(default=None),
    high_risk_only: bool = Query(default=False),
) -> dict[str, Any]:
    """Return recent Seccomp syscall activity for Phase 7 Dashboard monitoring."""
    if zero_trust_engine is None:
        return {"loaded": False, "syscall_count": 0, "syscalls": []}
    syscalls = zero_trust_engine.anomaly_tracker.list_syscalls(
        limit=limit,
        container_name=container_name,
        high_risk_only=high_risk_only,
    )
    return {
        "loaded": True,
        "syscall_count": len(syscalls),
        "directive": zero_trust_engine.anomaly_tracker.get_containment_directive(
            container_name
        ),
        "syscalls": syscalls,
    }


@app.post("/zerotrust/syscalls/ingest")
def ingest_seccomp_syscalls(request: SyscallIngestRequest) -> dict[str, Any]:
    """Receive micro-batched Seccomp audit events from Parrot OS host monitor."""
    zt = _require_zero_trust()
    result = zt.ingest_syscalls(
        request.events,
        container_name=request.container_name,
    )
    state = str(result.get("state", "normal")).lower()
    if state != "normal":
        log_sev = (
            LogSeverity.CRITICAL if state == "quarantine" else LogSeverity.WARN
        )
        audit_logger.log(
            event_type="seccomp_anomaly_detected",
            session_id=f"container:{result['container_name']}",
            trace_id="seccomp-host",
            step_index=0,
            boundary="TB5",
            severity=log_sev,
            component="seccomp_anomaly_tracker",
            payload=result,
        )
    return result


@app.get("/zerotrust/anomaly/status")
def get_anomaly_status(
    container_name: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return current container containment directive and tracked session anomaly states."""
    if zero_trust_engine is None:
        return {"loaded": False, "status": None, "sessions": []}
    return {
        "loaded": True,
        "status": zero_trust_engine.anomaly_tracker.get_status(),
        "directive": zero_trust_engine.anomaly_tracker.get_containment_directive(
            container_name
        ),
        "sessions": zero_trust_engine.anomaly_tracker.list_sessions(),
    }


@app.post("/zerotrust/anomaly/reset")
def reset_anomaly_state(request: AnomalyResetRequest) -> dict[str, Any]:
    """Operator recovery endpoint clearing session and/or container quarantine."""
    zt = _require_zero_trust()
    result: dict[str, Any] = {"status": "reset"}
    if request.session_id:
        result["session"] = zt.reset_session(request.session_id)
    if request.container_name or not request.session_id:
        result["container"] = zt.reset_container(request.container_name)
    audit_logger.log(
        event_type="zero_trust_quarantine_reset",
        session_id=request.session_id or "system",
        trace_id="operator-reset",
        step_index=0,
        boundary="TB4",
        severity=LogSeverity.INFO,
        component="zero_trust_engine",
        payload=result,
    )
    return result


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
    if zero_trust_engine is not None:
        zero_trust_engine.complete_call(
            request.call_id,
            succeeded=(response.status == ToolExecutionStatus.OK),
        )
        l3_record = zero_trust_engine.pop_record(request.call_id)
    else:
        l3_record = None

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

    is_l3_critical = (
        l3_record is not None
        and l3_record.enabled
        and (l3_record.leak_detected or l3_record.anomaly_state == "quarantine")
    )
    is_l2_critical = (
        response.status == ToolExecutionStatus.BLOCKED
        and l2_record is not None
        and l2_record.risk_level == "critical"
    )
    if response.status == ToolExecutionStatus.BLOCKED and (is_l3_critical or is_l2_critical):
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
    if l3_record is not None:
        exec_payload.update(l3_record.to_audit_payload())

    if (
        l3_record is not None
        and l3_record.enabled
        and not l3_record.allowed
        and response.status == ToolExecutionStatus.BLOCKED
    ):
        exec_component = "zero_trust_engine"
    elif (
        l2_record is not None
        and l2_record.enabled
        and response.status
        in (ToolExecutionStatus.BLOCKED, ToolExecutionStatus.PENDING_APPROVAL)
    ):
        exec_component = "tool_interceptor"
    else:
        exec_component = "tool_executor"

    audit_logger.log(
        event_type="tool_execution_completed",
        session_id=response.session_id,
        trace_id=response.trace_id,
        step_index=request.step_index,
        boundary="TB3",
        severity=severity,
        latency_ms=response.latency_ms,
        component=exec_component,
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
