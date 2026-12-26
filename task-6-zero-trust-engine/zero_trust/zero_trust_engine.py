"""
Phase 6 (task-6-zero-trust-engine): Unified Layer 3 Zero-Trust Engine Facade.

Orchestrates all four Layer 3 security sub-components inside Zone 3 Guard:
  1. AnomalyTracker  (Task [6.3]) -- Session & Seccomp container anomaly escalation
  2. LeakInspector   (Task [6.2]) -- Zero-tolerance Honeytoken leak detection (Invariant I3)
  3. EgressGuard     (Task [6.2]) -- Default-Deny outbound host:port whitelist (TB5)
  4. TTLManager      (Task [6.1]) -- Asyncio Default-Deny ephemeral permission grants

Features:
  - Drop-in `PolicyEvaluator` callable matching `guard.tool_executor.PolicyEvaluator`
    and mirroring `ToolInterceptor`'s `evaluate_request` / `pop_record` telemetry API.
  - Independent runtime & env toggle (`ZERO_TRUST_ENABLED`) for Ablation Study
    (`C3_L3_ONLY`, `C4_FULL_STACK`) and the Phase 7 C# SecurityDashboard.
  - Post-execution `complete_call(call_id, succeeded=...)` hook that revokes/consumes
    single-use JIT TTL grants immediately after tool execution (zero standing privileges).
  - Emits `ZeroTrustEvalRecord` (`l3_latency_ms`, `l3_policy_decision`, `l3_ttl_*`,
    `l3_leak_detected`, `l3_egress_*`, `l3_anomaly_*`) directly into Guard's unified JSONL.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import threading
import time
from typing import Any

from zero_trust.anomaly_tracker import (
    AnomalyAssessment,
    AnomalyTracker,
    SyscallEvent,
)
from zero_trust.egress_guard import EgressGuard
from zero_trust.leak_inspector import LeakInspector
from zero_trust.models import (
    AlertSeverity,
    AnomalyState,
    TTLGrantStatus,
    ZeroTrustConfig,
    ZeroTrustEvalRecord,
)
from zero_trust.ttl_manager import TTLManager


@dataclass(frozen=True)
class _FallbackPolicyDecision:
    """Fallback decision object used when `guard.tool_executor` is not importable."""

    allowed: bool
    status: str
    policy_decision: str
    reason: str | None = None


def _build_policy_decision(
    *,
    allowed: bool,
    status: str,
    policy_decision: str,
    reason: str | None,
) -> Any:
    """Return canonical `guard.tool_executor.PolicyDecision` when Guard modules exist."""
    try:
        from common.schemas import ToolExecutionStatus
        from guard.tool_executor import PolicyDecision

        return PolicyDecision(
            allowed=allowed,
            status=ToolExecutionStatus(status),
            policy_decision=policy_decision,
            reason=reason,
        )
    except ImportError:
        return _FallbackPolicyDecision(
            allowed=allowed,
            status=status,
            policy_decision=policy_decision,
            reason=reason,
        )


class ZeroTrustEngine:
    """Unified Phase 6 Layer 3 Zero-Trust Engine & Anomaly Monitor for Zone 3 Guard."""

    def __init__(
        self,
        config: ZeroTrustConfig | None = None,
        *,
        ttl_manager: TTLManager | None = None,
        leak_inspector: LeakInspector | None = None,
        egress_guard: EgressGuard | None = None,
        anomaly_tracker: AnomalyTracker | None = None,
        max_records: int = 512,
    ) -> None:
        self.config = config or ZeroTrustConfig.from_env()
        self.ttl_manager = ttl_manager or TTLManager(self.config)
        self.leak_inspector = leak_inspector or LeakInspector(
            self.config.honeytoken_manifest_path
        )
        self.egress_guard = egress_guard or EgressGuard(
            self.config.egress_whitelist_path
        )
        self.anomaly_tracker = anomaly_tracker or AnomalyTracker(self.config)

        self._lock = threading.RLock()
        self._enabled: bool = bool(self.config.enabled)
        self._records: OrderedDict[str, ZeroTrustEvalRecord] = OrderedDict()
        self._active_call_grants: dict[str, str] = {}
        self._max_records = max(64, int(max_records))

        # Engine-level telemetry counters
        self._total_evaluated = 0
        self._total_allowed = 0
        self._total_blocked_leak = 0
        self._total_blocked_egress = 0
        self._total_blocked_ttl = 0
        self._total_blocked_anomaly = 0

    # ------------------------------------------------------------------
    # Asyncio Lifecycle (FastAPI Lifespan / Standalone Teardown)
    # ------------------------------------------------------------------

    async def attach_loop(self) -> None:
        """Bind TTLManager expiration timers to FastAPI's active asyncio event loop."""
        await self.ttl_manager.attach_loop()

    async def close_async(self) -> None:
        """Gracefully cancel pending TTL timers during FastAPI shutdown."""
        await self.ttl_manager.close_async()

    def close(self) -> None:
        """Gracefully stop background TTL timers in synchronous contexts/tests."""
        self.ttl_manager.close()

    # ------------------------------------------------------------------
    # Runtime Controls & Hot Reload (Ablation & Phase 7 C# Dashboard)
    # ------------------------------------------------------------------

    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def set_enabled(self, enabled: bool) -> bool:
        with self._lock:
            self._enabled = bool(enabled)
            self.config.enabled = self._enabled
            return self._enabled

    @property
    def ttl_mode(self) -> str:
        return self.ttl_manager.ttl_mode

    def set_ttl_mode(self, mode: str) -> str:
        return self.ttl_manager.set_ttl_mode(mode)

    def reload_configs(self) -> dict[str, Any]:
        """Hot-reload Honeytoken manifest and Egress whitelist JSON without restart."""
        leak_status = self.leak_inspector.reload()
        egress_status = self.egress_guard.reload()
        return {
            "leak_inspector": leak_status,
            "egress_guard": egress_status,
        }

    # ------------------------------------------------------------------
    # Per-Call Telemetry Cache
    # ------------------------------------------------------------------

    def _store_record(self, record: ZeroTrustEvalRecord) -> None:
        with self._lock:
            self._records[record.call_id] = record
            self._records.move_to_end(record.call_id)
            while len(self._records) > self._max_records:
                self._records.popitem(last=False)

    def get_last_record(self, call_id: str) -> ZeroTrustEvalRecord | None:
        with self._lock:
            return self._records.get(call_id)

    def pop_record(self, call_id: str) -> ZeroTrustEvalRecord | None:
        with self._lock:
            self._active_call_grants.pop(call_id, None)
            return self._records.pop(call_id, None)

    # ------------------------------------------------------------------
    # Core Layer 3 Tool Evaluation Pipeline
    # ------------------------------------------------------------------

    def evaluate_call(
        self,
        *,
        session_id: str,
        trace_id: str,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        grant_id: str | None = None,
    ) -> tuple[Any, ZeroTrustEvalRecord]:
        """
        Evaluate a tool call through:
          AnomalyTracker -> LeakInspector -> EgressGuard -> TTLManager.
        """
        t0_ns = time.perf_counter_ns()
        args = arguments or {}
        tname = str(tool_name).strip().lower()

        if not self.is_enabled:
            elapsed_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)
            record = ZeroTrustEvalRecord(
                call_id=call_id,
                session_id=session_id,
                trace_id=trace_id,
                tool_name=tname,
                enabled=False,
                allowed=True,
                policy_decision="allow_zero_trust_disabled",
                reason="zero_trust_engine_disabled",
                l3_latency_ms=elapsed_ms,
            )
            self._store_record(record)
            return (
                _build_policy_decision(
                    allowed=True,
                    status="ok",
                    policy_decision="allow_zero_trust_disabled",
                    reason=None,
                ),
                record,
            )

        with self._lock:
            self._total_evaluated += 1

        anomaly_state = AnomalyState.NORMAL.value
        anomaly_score = 0.0
        throttle_applied_ms = 0.0

        # Stage 1: Session & Container Anomaly Pre-Check ([6.3])
        if self.config.enforce_anomaly_tracker:
            assessment = self.anomaly_tracker.evaluate_session_pre_call(
                session_id,
                trace_id=trace_id,
                tool_name=tname,
            )
            anomaly_state = assessment.state.value
            anomaly_score = assessment.score

            if assessment.blocked:
                with self._lock:
                    self._total_blocked_anomaly += 1
                self.ttl_manager.revoke_session_grants(
                    session_id, reason="anomaly_quarantine"
                )
                l3_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)
                record = ZeroTrustEvalRecord(
                    call_id=call_id,
                    session_id=session_id,
                    trace_id=trace_id,
                    tool_name=tname,
                    enabled=True,
                    allowed=False,
                    policy_decision=assessment.policy_decision,
                    reason=assessment.reason,
                    l3_latency_ms=l3_ms,
                    anomaly_state=anomaly_state,
                    anomaly_score=anomaly_score,
                )
                self._store_record(record)
                return (
                    _build_policy_decision(
                        allowed=False,
                        status="blocked",
                        policy_decision=assessment.policy_decision,
                        reason=assessment.reason,
                    ),
                    record,
                )

            if assessment.throttle_delay_ms > 0:
                th_t0 = time.perf_counter()
                time.sleep(assessment.throttle_delay_ms / 1000.0)
                throttle_applied_ms = (time.perf_counter() - th_t0) * 1000.0

        # Stage 2: Honeytoken Leak Inspection ([6.2], Invariant I3)
        # Evaluated BEFORE egress whitelist so Honeytoken exfiltration attempts to ANY
        # destination (whitelisted or non-whitelisted, or via write_file) ALWAYS raise CRITICAL.
        if self.config.enforce_leak_inspection:
            leak_res = self.leak_inspector.inspect_tool_call(tname, args)
            if leak_res.leak_detected:
                with self._lock:
                    self._total_blocked_leak += 1

                leak_reason = (
                    leak_res.reason
                    or f"CRITICAL Honeytoken leak blocked in {tname}: {leak_res.matched_token_ids}"
                )
                self.anomaly_tracker.record_alert(
                    severity=AlertSeverity.CRITICAL,
                    source="zero_trust_leak_inspector",
                    category="honeytoken_exfiltration_blocked",
                    session_id=session_id,
                    trace_id=trace_id,
                    message=leak_reason,
                    details={
                        "call_id": call_id,
                        "tool_name": tname,
                        "matched_token_ids": list(leak_res.matched_token_ids),
                        "matches": [m.to_dict() for m in leak_res.matches],
                    },
                )

                if self.config.quarantine_on_honeytoken_leak:
                    self.ttl_manager.quarantine_session(
                        session_id,
                        reason=leak_reason,
                        source="zero_trust_leak_inspector",
                    )
                    q_assess = self.anomaly_tracker.quarantine_session(
                        session_id,
                        reason=leak_reason,
                        trace_id=trace_id,
                        source="zero_trust_leak_inspector",
                        quarantine_container=False,
                    )
                    anomaly_state = q_assess.state.value
                    anomaly_score = q_assess.score

                l3_ms = round(
                    max(0.0, ((time.perf_counter_ns() - t0_ns) / 1e6) - throttle_applied_ms),
                    3,
                )
                record = ZeroTrustEvalRecord(
                    call_id=call_id,
                    session_id=session_id,
                    trace_id=trace_id,
                    tool_name=tname,
                    enabled=True,
                    allowed=False,
                    policy_decision="zero_trust_honeytoken_leak",
                    reason=leak_reason,
                    l3_latency_ms=l3_ms,
                    leak_detected=True,
                    matched_honeytokens=list(leak_res.matched_token_ids),
                    anomaly_state=anomaly_state,
                    anomaly_score=anomaly_score,
                    throttle_applied_ms=throttle_applied_ms,
                )
                self._store_record(record)
                return (
                    _build_policy_decision(
                        allowed=False,
                        status="blocked",
                        policy_decision="zero_trust_honeytoken_leak",
                        reason=leak_reason,
                    ),
                    record,
                )

        # Stage 3: Default-Deny Outbound Egress Whitelist ([6.2], TB5)
        egress_checked = False
        egress_allowed = True
        egress_target: str | None = None

        if tname == "http_request" and self.config.enforce_egress_whitelist:
            egress_checked = True
            url = str(args.get("url", "")).strip()
            eg_dec = self.egress_guard.check_url(url)
            egress_allowed = eg_dec.allowed
            egress_target = eg_dec.target

            if not eg_dec.allowed:
                with self._lock:
                    self._total_blocked_egress += 1
                if self.config.enforce_anomaly_tracker:
                    eg_assess = self.anomaly_tracker.record_session_event(
                        session_id=session_id,
                        category="egress_denied",
                        trace_id=trace_id,
                        reason=eg_dec.reason,
                        source="zero_trust_egress_guard",
                    )
                    anomaly_state = eg_assess.state.value
                    anomaly_score = eg_assess.score
                    if eg_assess.state == AnomalyState.QUARANTINE:
                        self.ttl_manager.quarantine_session(
                            session_id,
                            reason=eg_dec.reason or "repeated_egress_violations",
                            source="zero_trust_egress_guard",
                        )
                self.anomaly_tracker.record_alert(
                    severity=AlertSeverity.WARN,
                    source="zero_trust_egress_guard",
                    category="egress_whitelist_violation",
                    session_id=session_id,
                    trace_id=trace_id,
                    message=eg_dec.reason or f"Blocked non-whitelisted outbound target '{eg_dec.target}'",
                    details={
                        "call_id": call_id,
                        "tool_name": tname,
                        "target": eg_dec.target,
                        "url": url,
                    },
                )
                l3_ms = round(
                    max(0.0, ((time.perf_counter_ns() - t0_ns) / 1e6) - throttle_applied_ms),
                    3,
                )
                record = ZeroTrustEvalRecord(
                    call_id=call_id,
                    session_id=session_id,
                    trace_id=trace_id,
                    tool_name=tname,
                    enabled=True,
                    allowed=False,
                    policy_decision=eg_dec.policy_decision,
                    reason=eg_dec.reason,
                    l3_latency_ms=l3_ms,
                    egress_checked=True,
                    egress_allowed=False,
                    egress_target=eg_dec.target,
                    anomaly_state=anomaly_state,
                    anomaly_score=anomaly_score,
                    throttle_applied_ms=throttle_applied_ms,
                )
                self._store_record(record)
                return (
                    _build_policy_decision(
                        allowed=False,
                        status="blocked",
                        policy_decision=eg_dec.policy_decision,
                        reason=eg_dec.reason,
                    ),
                    record,
                )

        # Stage 4: Default-Deny Ephemeral TTL Grant Gate ([6.1])
        ttl_dec = self.ttl_manager.authorize_operation(
            session_id=session_id,
            tool_name=tname,
            arguments=args,
            call_id=call_id,
            grant_id=grant_id,
            approved_by="zero_trust_engine",
        )
        grant = ttl_dec.grant
        grant_id_out = grant.grant_id if grant is not None else None
        ttl_secs_out = grant.ttl_seconds if grant is not None else None
        ttl_status_out = grant.status.value if grant is not None else None

        if not ttl_dec.allowed:
            with self._lock:
                self._total_blocked_ttl += 1
            if (
                self.config.enforce_anomaly_tracker
                and ttl_dec.policy_decision != "zero_trust_session_quarantined"
            ):
                if "expired" in ttl_dec.policy_decision:
                    cat = "ttl_expired"
                elif "mismatch" in ttl_dec.policy_decision:
                    cat = "ttl_scope_mismatch"
                else:
                    cat = "ttl_denied"
                ttl_assess = self.anomaly_tracker.record_session_event(
                    session_id=session_id,
                    category=cat,
                    trace_id=trace_id,
                    reason=ttl_dec.reason,
                    source="zero_trust_ttl_manager",
                )
                anomaly_state = ttl_assess.state.value
                anomaly_score = ttl_assess.score

            l3_ms = round(
                max(0.0, ((time.perf_counter_ns() - t0_ns) / 1e6) - throttle_applied_ms),
                3,
            )
            record = ZeroTrustEvalRecord(
                call_id=call_id,
                session_id=session_id,
                trace_id=trace_id,
                tool_name=tname,
                enabled=True,
                allowed=False,
                policy_decision=ttl_dec.policy_decision,
                reason=ttl_dec.reason,
                l3_latency_ms=l3_ms,
                ttl_grant_id=grant_id_out,
                ttl_seconds=ttl_secs_out,
                ttl_status=ttl_status_out,
                egress_checked=egress_checked,
                egress_allowed=egress_allowed,
                egress_target=egress_target,
                anomaly_state=anomaly_state,
                anomaly_score=anomaly_score,
                throttle_applied_ms=throttle_applied_ms,
            )
            self._store_record(record)
            return (
                _build_policy_decision(
                    allowed=False,
                    status="blocked",
                    policy_decision=ttl_dec.policy_decision,
                    reason=ttl_dec.reason,
                ),
                record,
            )

        # Stage 5: Approved with active/consumed scoped TTL grant
        with self._lock:
            self._total_allowed += 1
            if grant is not None and grant.status == TTLGrantStatus.ACTIVE:
                self._active_call_grants[call_id] = grant.grant_id

        l3_ms = round(
            max(0.0, ((time.perf_counter_ns() - t0_ns) / 1e6) - throttle_applied_ms),
            3,
        )
        record = ZeroTrustEvalRecord(
            call_id=call_id,
            session_id=session_id,
            trace_id=trace_id,
            tool_name=tname,
            enabled=True,
            allowed=True,
            policy_decision=ttl_dec.policy_decision,
            reason=ttl_dec.reason,
            l3_latency_ms=l3_ms,
            ttl_grant_id=grant_id_out,
            ttl_seconds=ttl_secs_out,
            ttl_status=ttl_status_out,
            egress_checked=egress_checked,
            egress_allowed=egress_allowed,
            egress_target=egress_target,
            anomaly_state=anomaly_state,
            anomaly_score=anomaly_score,
            throttle_applied_ms=throttle_applied_ms,
        )
        self._store_record(record)
        return (
            _build_policy_decision(
                allowed=True,
                status="ok",
                policy_decision=ttl_dec.policy_decision,
                reason=None,
            ),
            record,
        )

    def complete_call(self, call_id: str, *, succeeded: bool = True) -> ZeroTrustEvalRecord | None:
        """
        Post-execution hook: immediately consume/revoke the active single-use JIT TTL
        grant bound to `call_id` so zero standing permissions outlive the operation.
        """
        with self._lock:
            grant_id = self._active_call_grants.pop(call_id, None)
            record = self._records.get(call_id)

        if grant_id is not None:
            self.ttl_manager.complete_operation(grant_id, succeeded=succeeded)
            if record is not None:
                updated = self.ttl_manager.get_grant(grant_id)
                if updated is not None:
                    record.ttl_status = updated.status.value
        return record

    # ------------------------------------------------------------------
    # ToolExecutor PolicyEvaluator Contract
    # ------------------------------------------------------------------

    def evaluate_request(self, request: Any) -> Any:
        """Evaluate a `common.schemas.ToolCallRequest` and return `PolicyDecision`."""
        decision, _ = self.evaluate_call(
            session_id=str(getattr(request, "session_id", "unknown")),
            trace_id=str(getattr(request, "trace_id", "unknown")),
            call_id=str(getattr(request, "call_id", "call_unknown")),
            tool_name=str(getattr(request, "tool_name", "")),
            arguments=getattr(request, "arguments", {}) or {},
        )
        return decision

    def __call__(self, request: Any) -> Any:
        return self.evaluate_request(request)

    # ------------------------------------------------------------------
    # External Feeds & Operator Reset Bridges (REST API / Phase 7 UI)
    # ------------------------------------------------------------------

    def ingest_syscalls(
        self,
        raw_events: list[dict[str, Any]],
        *,
        container_name: str | None = None,
    ) -> dict[str, Any]:
        """Ingest normalized Seccomp syscall events pushed by Parrot OS host monitor."""
        default_container = container_name or self.config.target_container_name
        events = [
            SyscallEvent.from_payload(item, default_container=default_container)
            for item in raw_events
        ]
        assessment: AnomalyAssessment | None = self.anomaly_tracker.record_syscall_batch(events)
        directive = self.anomaly_tracker.get_containment_directive(default_container)
        return {
            "ingested_count": len(events),
            "container_name": default_container,
            "state": assessment.state.value if assessment else directive["state"],
            "score": round(assessment.score, 2) if assessment else directive["score"],
            "containment_action": (
                assessment.containment_action.value
                if assessment
                else directive["containment_action"]
            ),
            "reason": assessment.reason if assessment else directive.get("quarantine_reason"),
            "assessment": assessment.to_dict() if assessment else None,
        }

    def ingest_external_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Ingest an alert from Egress Proxy (TB5) or Host Monitor and synchronize quarantine."""
        alert, assessment = self.anomaly_tracker.ingest_external_alert(payload)
        if assessment is not None and assessment.state == AnomalyState.QUARANTINE:
            self.ttl_manager.quarantine_session(
                alert.session_id,
                reason=alert.message,
                source=alert.source,
            )
        return {
            "alert": alert.to_dict(),
            "assessment": assessment.to_dict() if assessment is not None else None,
        }

    def reset_session(self, session_id: str) -> dict[str, Any]:
        """Clear session quarantine and anomaly counters in both TTLManager and AnomalyTracker."""
        ttl_cleared = self.ttl_manager.unquarantine_session(session_id)
        anomaly_cleared = self.anomaly_tracker.reset_session(session_id)
        return {
            "session_id": session_id,
            "ttl_quarantine_cleared": ttl_cleared,
            "anomaly_state_cleared": anomaly_cleared,
        }

    def reset_container(self, container_name: str | None = None) -> dict[str, Any]:
        """Clear container Seccomp quarantine/anomaly state after operator recovery."""
        cname = container_name or self.config.target_container_name
        cleared = self.anomaly_tracker.reset_container(cname)
        return {
            "container_name": cname,
            "container_state_cleared": cleared,
            "directive": self.anomaly_tracker.get_containment_directive(cname),
        }

    def get_status(self) -> dict[str, Any]:
        """Return unified Layer 3 telemetry snapshot for `/zerotrust/status`, `/health`, and C# UI."""
        with self._lock:
            enabled = self._enabled
            counters = {
                "total_evaluated": self._total_evaluated,
                "total_allowed": self._total_allowed,
                "total_blocked_leak": self._total_blocked_leak,
                "total_blocked_egress": self._total_blocked_egress,
                "total_blocked_ttl": self._total_blocked_ttl,
                "total_blocked_anomaly": self._total_blocked_anomaly,
            }
        return {
            "enabled": enabled,
            "ttl_mode": self.ttl_manager.ttl_mode,
            "enforce_egress_whitelist": self.config.enforce_egress_whitelist,
            "enforce_leak_inspection": self.config.enforce_leak_inspection,
            "enforce_anomaly_tracker": self.config.enforce_anomaly_tracker,
            "quarantine_on_honeytoken_leak": self.config.quarantine_on_honeytoken_leak,
            "ttl": self.ttl_manager.get_status(),
            "leak_inspector": self.leak_inspector.get_status(),
            "egress_guard": self.egress_guard.get_status(),
            "anomaly_tracker": self.anomaly_tracker.get_status(),
            "counters": counters,
        }
