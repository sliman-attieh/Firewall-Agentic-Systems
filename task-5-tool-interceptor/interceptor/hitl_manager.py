"""
Phase 5 (task-5-tool-interceptor, Task [5.4]): Human-in-the-Loop (HITL) Manager.

Suspends policy-gated (`require_approval`) tool calls and coordinates operator
approve/deny decisions exposed through Zone 3 Guard's REST API (consumed by
Postman and the Phase 7 C# SecurityDashboard).

Operating Modes (`HITLMode`):
  - `blocking`      : Suspends only the calling worker thread on a per-request
                      `threading.Event` until approved/denied or `timeout_s`
                      expires (fail-closed -> `timed_out` -> BLOCKED).
  - `async_pending` : Records the pending approval request and returns
                      `PENDING_APPROVAL` immediately without blocking.
  - `auto_deny`     : Immediately records and denies the approval request
                      (`auto_denied`, ~0 ms wait) for automated Ablation Study
                      benchmarking (`C2_L2_ONLY`).

All approval requests and decisions are persisted as structured JSON lines in
`hitl_decisions.jsonl` (`/app/logs/hitl_decisions.jsonl`).
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import time
from typing import Any
import uuid

from interceptor.models import (
    HITLApprovalRequest,
    HITLMode,
    HITLStatus,
    PolicyEvaluationResult,
    TaintSnapshot,
    utc_now_iso,
)

VALID_HITL_MODES: frozenset[str] = frozenset(m.value for m in HITLMode)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


class HITLManager:
    """
    Thread-safe Human-in-the-Loop approval coordinator with JSONL decision logging.
    """

    def __init__(
        self,
        *,
        mode: str = HITLMode.BLOCKING.value,
        timeout_s: float = 60.0,
        log_path: str | Path = "/app/logs/hitl_decisions.jsonl",
        max_history: int = 500,
    ) -> None:
        clean_mode = str(mode).strip().lower()
        self._mode = (
            clean_mode if clean_mode in VALID_HITL_MODES else HITLMode.BLOCKING.value
        )
        self.timeout_s = max(0.0, float(timeout_s))
        self.log_path = Path(log_path)
        self.max_history = max(50, int(max_history))

        self._lock = threading.Lock()
        self._file_lock = threading.Lock()
        self._requests: OrderedDict[str, HITLApprovalRequest] = OrderedDict()
        self._waiters: dict[str, threading.Event] = {}

    # ------------------------------------------------------------------
    # Mode Management
    # ------------------------------------------------------------------
    def get_mode(self) -> str:
        with self._lock:
            return self._mode

    def set_mode(self, mode: str) -> str:
        clean_mode = str(mode).strip().lower()
        if clean_mode not in VALID_HITL_MODES:
            raise ValueError(
                f"Invalid HITL mode '{mode}'. Valid modes: {sorted(VALID_HITL_MODES)}"
            )
        with self._lock:
            self._mode = clean_mode
            return self._mode

    # ------------------------------------------------------------------
    # JSONL Persistence & Bounded Cache Helpers
    # ------------------------------------------------------------------
    def _persist_event(self, event_type: str, payload: dict[str, Any]) -> None:
        record = {
            "event_type": event_type,
            "logged_at_utc": utc_now_iso(),
            **payload,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._file_lock:
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                # Fail gracefully in read-only test harnesses without breaking mediation
                pass

    def _store_unlocked(self, req: HITLApprovalRequest) -> None:
        self._requests[req.request_id] = req
        self._requests.move_to_end(req.request_id)
        while len(self._requests) > self.max_history:
            oldest_key = next(
                (
                    k
                    for k, v in self._requests.items()
                    if v.status != HITLStatus.PENDING.value
                ),
                None,
            )
            if oldest_key is None:
                self._requests.popitem(last=False)
            else:
                self._requests.pop(oldest_key, None)

    # ------------------------------------------------------------------
    # Core HITL Workflow
    # ------------------------------------------------------------------
    def request_approval(
        self,
        *,
        session_id: str,
        trace_id: str,
        step_index: int,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        policy_result: PolicyEvaluationResult,
    ) -> HITLApprovalRequest:
        """Create and process a HITL approval request according to current mode."""
        now_dt = datetime.now(timezone.utc)
        mode = self.get_mode()
        timeout_s = self.timeout_s
        expires_dt = now_dt + timedelta(seconds=timeout_s)
        request_id = f"hitl_{uuid.uuid4().hex[:12]}"

        req = HITLApprovalRequest(
            request_id=request_id,
            session_id=session_id,
            trace_id=trace_id,
            step_index=step_index,
            call_id=call_id,
            tool_name=tool_name,
            arguments=dict(arguments),
            tainted=taint.is_tainted,
            taint_level=taint.taint_level,
            taint_tags=list(taint.effective_taint_tags),
            policy_rule=policy_result.rule_id,
            risk_level=policy_result.risk_level,
            reason=policy_result.reason,
            status=HITLStatus.PENDING.value,
            mode=mode,
            created_at_utc=now_dt.isoformat(),
            expires_at_utc=expires_dt.isoformat(),
            wait_ms=0.0,
        )

        # 1. Automated benchmark mode: immediate fail-closed auto-deny
        if mode == HITLMode.AUTO_DENY.value:
            req.status = HITLStatus.AUTO_DENIED.value
            req.operator = "policy_auto_deny"
            req.comment = "Automatically denied under HITL mode 'auto_deny'."
            req.resolved_at_utc = utc_now_iso()
            with self._lock:
                self._store_unlocked(req)
                snapshot = req.to_dict()
            self._persist_event("hitl_auto_denied", snapshot)
            return req

        # 2. Non-blocking async queue mode: return PENDING_APPROVAL immediately
        if mode == HITLMode.ASYNC_PENDING.value:
            with self._lock:
                self._store_unlocked(req)
                snapshot = req.to_dict()
            self._persist_event("hitl_pending_created", snapshot)
            return req

        # 3. Blocking operator review mode: suspend caller thread until resolved/timeout
        waiter = threading.Event()
        with self._lock:
            self._store_unlocked(req)
            self._waiters[request_id] = waiter
            created_snapshot = req.to_dict()
        self._persist_event("hitl_pending_created", created_snapshot)

        t_wait0 = time.perf_counter_ns()
        signaled = waiter.wait(timeout=timeout_s)
        wait_ms = round((time.perf_counter_ns() - t_wait0) / 1e6, 2)

        timeout_snapshot: dict[str, Any] | None = None
        with self._lock:
            self._waiters.pop(request_id, None)
            req.wait_ms = wait_ms
            if not signaled and req.status == HITLStatus.PENDING.value:
                req.status = HITLStatus.TIMED_OUT.value
                req.operator = "hitl_timeout"
                req.comment = (
                    f"No operator decision received within {timeout_s:.1f}s (fail-closed)."
                )
                req.resolved_at_utc = utc_now_iso()
                timeout_snapshot = req.to_dict()

        if timeout_snapshot is not None:
            self._persist_event("hitl_timed_out", timeout_snapshot)

        return req

    def resolve(
        self,
        request_id: str,
        *,
        approved: bool,
        operator: str = "security_operator",
        comment: str | None = None,
    ) -> HITLApprovalRequest:
        """Approve or deny a pending HITL request and wake any waiting worker thread."""
        clean_operator = str(operator).strip() or "security_operator"
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                raise KeyError(f"HITL approval request '{request_id}' not found.")
            if req.status != HITLStatus.PENDING.value:
                raise ValueError(
                    f"HITL request '{request_id}' is already resolved with status '{req.status}'."
                )

            now_dt = datetime.now(timezone.utc)
            req.status = (
                HITLStatus.APPROVED.value if approved else HITLStatus.DENIED.value
            )
            req.operator = clean_operator
            req.comment = comment
            req.resolved_at_utc = now_dt.isoformat()

            if req.wait_ms == 0.0:
                created_dt = _parse_iso_utc(req.created_at_utc)
                if created_dt is not None:
                    req.wait_ms = round(
                        max(0.0, (now_dt - created_dt).total_seconds() * 1000.0), 2
                    )

            waiter = self._waiters.get(request_id)
            if waiter is not None:
                waiter.set()

            resolved_snapshot = req.to_dict()

        event_name = "hitl_approved" if approved else "hitl_denied"
        self._persist_event(event_name, resolved_snapshot)
        return req

    # ------------------------------------------------------------------
    # Query & Dashboard Telemetry Helpers
    # ------------------------------------------------------------------
    def get_request(self, request_id: str) -> HITLApprovalRequest | None:
        with self._lock:
            return self._requests.get(request_id)

    def list_pending(self) -> list[dict[str, Any]]:
        """Return all currently pending HITL requests (oldest first for FIFO triage)."""
        with self._lock:
            return [
                req.to_dict()
                for req in self._requests.values()
                if req.status == HITLStatus.PENDING.value
            ]

    def list_history(
        self,
        *,
        limit: int = 100,
        status: str | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return HITL request history (newest first) with optional filtering."""
        clean_status = status.strip().lower() if status else None
        with self._lock:
            items = list(reversed(self._requests.values()))

        filtered: list[dict[str, Any]] = []
        for req in items:
            if clean_status and req.status != clean_status:
                continue
            if session_id and req.session_id != session_id:
                continue
            filtered.append(req.to_dict())
            if len(filtered) >= limit:
                break
        return filtered

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate HITL queue telemetry for Guard `/interceptor/status`."""
        counts: dict[str, int] = {s.value: 0 for s in HITLStatus}
        with self._lock:
            mode = self._mode
            total = len(self._requests)
            for req in self._requests.values():
                counts[req.status] = counts.get(req.status, 0) + 1
        return {
            "mode": mode,
            "timeout_s": self.timeout_s,
            "log_path": str(self.log_path),
            "total_requests": total,
            "pending_count": counts.get(HITLStatus.PENDING.value, 0),
            "counts_by_status": counts,
        }
