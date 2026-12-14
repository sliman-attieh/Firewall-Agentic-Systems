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

from fastapi import FastAPI, Query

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

app = FastAPI(
    title="Zero-Trust Cognitive Firewall - Guard Tool Gateway",
    version="0.2.0-phase2",
)

UNIFIED_LOG_PATH = os.getenv("UNIFIED_LOG_PATH", "/app/logs/unified_audit.jsonl")

audit_logger = UnifiedLogger(
    service="guard",
    component="guard_gateway",
    log_path=UNIFIED_LOG_PATH,
    emit_stdout=True,
)
tool_executor = ToolExecutor()
source_tagger = SourceTagger()


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return Guard container health, phase status, and active boundary configuration."""
    return {
        "status": "ok",
        "service": "guard",
        "zone": "Zone 3 - Trusted Security Core",
        "phase": "task-2-core-agent",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "ollama_host": os.getenv("OLLAMA_HOST", "http://192.168.56.1:11434"),
        "egress_proxy_url": tool_executor.egress_proxy_url,
        "records_path": str(tool_executor.records_path),
        "unified_log_path": UNIFIED_LOG_PATH,
        "available_tools": [t.value for t in ToolName],
        "ingest_enabled": True,
        "unified_logging_enabled": True,
    }


@app.post("/ingest", response_model=IngestResponse)
def ingest_external_content(request: IngestRequest) -> IngestResponse:
    """
    Trust Boundary TB1 entry point: tag untrusted external content (web, email, file)
    with provenance metadata and a deterministic taint_tag before passing it across TB2.
    """
    response = source_tagger.ingest(request)
    tagged = response.tagged_content

    severity = (
        LogSeverity.WARN
        if response.decision in (IngestDecision.BLOCK, IngestDecision.SANITIZE)
        else LogSeverity.INFO
    )
    audit_logger.log(
        event_type="external_content_ingested",
        session_id=response.session_id,
        trace_id=response.trace_id,
        step_index=0,
        boundary="TB1",
        severity=severity,
        latency_ms=response.latency_ms,
        component="source_tagger",
        payload={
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
        },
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
