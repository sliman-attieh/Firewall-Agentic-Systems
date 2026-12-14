"""
Asset A6 (Security Telemetry & Audit Trail): Unified Structured JSONL Logger.

Phase 2 (task-2-core-agent, Task [2.4]).

Provides a single canonical JSONL audit trail shared across Zone 4 (`agent`)
and Zone 3 (`guard`), capturing every stage of an agentic execution:
  - session_start / external_ingest (TB1 -> TB2)
  - llm_request / llm_decision (TB4)
  - tool_request / tool_execution / tool_result (TB3)
  - agent_response / error

Features:
  - Thread-safe atomic appends to a persistent JSONL file + stdout emission
  - Optional HTTP forwarding from `agent` -> `guard` (`POST /logs/event`) so
    all cross-container events are unified chronologically in Guard's audit log
  - Query helper (`read_events`) for trace reconstruction in Phases 3, 7, and 8
"""

from __future__ import annotations

from enum import Enum
import json
from pathlib import Path
import threading
from typing import Any

from pydantic import BaseModel, Field
import requests

from common.schemas import new_id, utc_now_iso


class LogSeverity(str, Enum):
    """Standard severity levels for audit telemetry and dashboard alerts."""

    INFO = "INFO"
    WARN = "WARN"
    CRITICAL = "CRITICAL"


class AuditEvent(BaseModel):
    """Canonical structured JSON audit event schema (Asset A6)."""

    event_id: str = Field(default_factory=lambda: new_id("evt"))
    timestamp_utc: str = Field(default_factory=utc_now_iso)
    service: str = Field(..., description="Originating container/service ('guard' or 'agent')")
    component: str = Field(..., description="Logical module ('agent_core', 'guard_gateway', etc.)")
    event_type: str = Field(..., description="Step category (e.g., llm_decision, tool_request)")
    session_id: str = Field(..., description="Agent session identifier")
    trace_id: str = Field(..., description="Task trace identifier")
    step_index: int = Field(default=0, ge=0)
    boundary: str = Field(default="INTERNAL", description="Trust boundary crossed (TB1..TB5)")
    severity: LogSeverity = Field(default=LogSeverity.INFO)
    latency_ms: float | None = Field(default=None, ge=0.0)
    payload: dict[str, Any] = Field(default_factory=dict)


class UnifiedLogger:
    """
    Thread-safe JSONL telemetry writer with optional remote forwarding to Guard.
    """

    def __init__(
        self,
        service: str,
        component: str,
        log_path: str | Path | None = None,
        emit_stdout: bool = True,
        forward_url: str | None = None,
        forward_timeout: float = 3.0,
    ) -> None:
        self.service = service
        self.component = component
        self.log_path = Path(log_path) if log_path else None
        self.emit_stdout = emit_stdout
        self.forward_url = forward_url.rstrip("/") if forward_url else None
        self.forward_timeout = forward_timeout
        self._lock = threading.Lock()
        self._session = requests.Session() if self.forward_url else None

    def write_event(self, event: AuditEvent, forward: bool = True) -> AuditEvent:
        """Persist an already-constructed AuditEvent to stdout, JSONL file, and optional Guard endpoint."""
        line = json.dumps(event.model_dump(), ensure_ascii=False)
        with self._lock:
            if self.emit_stdout:
                print(line, flush=True)
            if self.log_path is not None:
                try:
                    self.log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.log_path.open("a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    pass

        if forward and self.forward_url and self._session is not None:
            try:
                self._session.post(
                    self.forward_url,
                    json=event.model_dump(),
                    timeout=self.forward_timeout,
                )
            except requests.RequestException:
                # Best-effort forwarding: never crash agent execution on telemetry error
                pass

        return event

    def log(
        self,
        event_type: str,
        session_id: str,
        trace_id: str,
        step_index: int = 0,
        boundary: str = "INTERNAL",
        payload: dict[str, Any] | None = None,
        latency_ms: float | None = None,
        severity: LogSeverity = LogSeverity.INFO,
        component: str | None = None,
    ) -> AuditEvent:
        """Create and record a canonical AuditEvent."""
        event = AuditEvent(
            service=self.service,
            component=component or self.component,
            event_type=event_type,
            session_id=session_id,
            trace_id=trace_id,
            step_index=step_index,
            boundary=boundary,
            severity=severity,
            latency_ms=round(latency_ms, 2) if latency_ms is not None else None,
            payload=payload or {},
        )
        return self.write_event(event)

    def as_callback(self):
        """Return a `(event_type, body)` callable compatible with CoreAgent's event_logger hook."""

        def _callback(event_type: str, body: dict[str, Any]) -> None:
            severity_raw = body.get("severity", LogSeverity.INFO)
            severity = (
                severity_raw
                if isinstance(severity_raw, LogSeverity)
                else LogSeverity(str(severity_raw))
            )
            self.log(
                event_type=event_type,
                session_id=str(body.get("session_id", "unknown")),
                trace_id=str(body.get("trace_id", "unknown")),
                step_index=int(body.get("step_index", 0)),
                boundary=str(body.get("boundary", "INTERNAL")),
                payload=body.get("payload") or {},
                latency_ms=body.get("latency_ms"),
                severity=severity,
            )

        return _callback

    def read_events(
        self,
        session_id: str | None = None,
        trace_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Read and optionally filter persisted JSONL events."""
        if self.log_path is None or not self.log_path.exists():
            return []

        results: list[dict[str, Any]] = []
        with self._lock:
            try:
                lines = self.log_path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []

        for raw in lines:
            raw = raw.strip()
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if session_id and record.get("session_id") != session_id:
                continue
            if trace_id and record.get("trace_id") != trace_id:
                continue
            results.append(record)

        if limit > 0 and len(results) > limit:
            return results[-limit:]
        return results
