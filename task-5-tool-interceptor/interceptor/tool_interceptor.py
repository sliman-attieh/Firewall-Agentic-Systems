"""
Phase 5 (task-5-tool-interceptor, Task [5.4]): Unified Layer 2 Tool Interceptor.

Orchestrates the complete Layer 2 TB3 mediation pipeline inside Zone 3 Guard:
  1. TaintTracker      (Task [5.1]) -- Authoritative session taint provenance
  2. ArgumentInspector (Task [5.3]) -- Structural/path/URL/SSRF/limit validation
  3. PolicyEngine      (Task [5.2]) -- Declarative path-aware `policies.yaml` rules
  4. HITLManager       (Task [5.4]) -- Human-in-the-Loop approval gate + JSONL audit

Features:
  - Drop-in `PolicyEvaluator` callable plugged into `ToolExecutor` without
    breaking TB3 JSON contracts (`ToolCallRequest` / `ToolCallResponse`).
  - Independent runtime & env toggles (`TOOL_INTERCEPTOR_ENABLED`,
    `TOOL_INTERCEPTOR_HITL_MODE`) for Ablation Study (`C2_L2_ONLY`, `C4_FULL_STACK`)
    and the Phase 7 C# SecurityDashboard.
  - Per-call `InterceptorEvaluationRecord` telemetry separating deterministic L2
    overhead (`l2_latency_ms`) from operator review wait time (`hitl_wait_ms`).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import threading
import time
from typing import Any

from interceptor.argument_inspector import ArgumentInspector
from interceptor.hitl_manager import HITLManager
from interceptor.models import (
    HITLStatus,
    InterceptorConfig,
    InterceptorEvaluationRecord,
    PolicyAction,
    RiskLevel,
)
from interceptor.policy_engine import PolicyEngine
from interceptor.taint_tracker import TaintTracker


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


class ToolInterceptor:
    """
    Unified Phase 5 Layer 2 Tool Interceptor & Path-Aware Taint Engine for Guard.
    """

    def __init__(
        self,
        config: InterceptorConfig | None = None,
        *,
        taint_tracker: TaintTracker | None = None,
        policy_engine: PolicyEngine | None = None,
        argument_inspector: ArgumentInspector | None = None,
        hitl_manager: HITLManager | None = None,
        source_tagger: Any | None = None,
    ) -> None:
        self.config = config or InterceptorConfig.from_env()
        self.taint_tracker = taint_tracker or TaintTracker(
            max_sessions=self.config.max_session_cache,
            strict_propagation=self.config.strict_taint_propagation,
        )
        self.policy_engine = policy_engine or PolicyEngine(
            policies_path=self.config.policies_path
        )
        self.argument_inspector = argument_inspector or ArgumentInspector(
            policy_engine=self.policy_engine
        )
        self.hitl_manager = hitl_manager or HITLManager(
            mode=self.config.hitl_mode,
            timeout_s=self.config.hitl_timeout_s,
            log_path=self.config.hitl_log_path,
            max_history=self.config.max_hitl_history,
        )
        self._source_tagger = source_tagger

        self._lock = threading.Lock()
        self._enabled: bool = bool(self.config.enabled)
        self._records: OrderedDict[str, InterceptorEvaluationRecord] = OrderedDict()
        self._max_records = max(64, int(self.config.max_session_cache))

    # ------------------------------------------------------------------
    # Runtime Toggle, Policy Reload & Status (Ablation + Phase 7 UI)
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
    def hitl_mode(self) -> str:
        return self.hitl_manager.get_mode()

    def set_hitl_mode(self, mode: str) -> str:
        updated = self.hitl_manager.set_mode(mode)
        with self._lock:
            self.config.hitl_mode = updated
        return updated

    def reload_policies(self) -> dict[str, Any]:
        """Reload `policies.yaml` dynamically at runtime."""
        self.policy_engine.reload()
        return self.policy_engine.get_policy_summary()

    def get_status(self) -> dict[str, Any]:
        """Return live Layer 2 status summary for `/interceptor/status` and `/health`."""
        with self._lock:
            enabled = self._enabled
        return {
            "enabled": enabled,
            "hitl_mode": self.hitl_manager.get_mode(),
            "hitl_timeout_s": self.hitl_manager.timeout_s,
            "strict_taint_propagation": self.taint_tracker.strict_propagation,
            "policy": self.policy_engine.get_policy_summary(),
            "taint_tracker": self.taint_tracker.get_stats(),
            "hitl": self.hitl_manager.get_stats(),
        }

    # ------------------------------------------------------------------
    # Telemetry Cache & Provenance Bridges
    # ------------------------------------------------------------------
    def _store_record(self, record: InterceptorEvaluationRecord) -> None:
        with self._lock:
            self._records[record.call_id] = record
            self._records.move_to_end(record.call_id)
            while len(self._records) > self._max_records:
                self._records.popitem(last=False)

    def get_last_record(self, call_id: str) -> InterceptorEvaluationRecord | None:
        with self._lock:
            return self._records.get(call_id)

    def pop_record(self, call_id: str) -> InterceptorEvaluationRecord | None:
        with self._lock:
            return self._records.pop(call_id, None)

    def record_ingest(
        self,
        session_id: str,
        *,
        source_id: str,
        source_type: str,
        origin: str,
        taint_tag: str,
        trust_level: str = "untrusted",
        decision: str = "allow",
        threat_score: float = 0.0,
    ) -> dict[str, Any]:
        """Bridge TB1 `POST /ingest` events into Guard's authoritative TaintTracker."""
        state = self.taint_tracker.record_ingest(
            session_id,
            source_id=source_id,
            source_type=source_type,
            origin=origin,
            taint_tag=taint_tag,
            trust_level=trust_level,
            decision=decision,
            threat_score=threat_score,
        )
        return state.to_dict()

    def record_tool_output(
        self,
        session_id: str,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        taint_tags_added: list[str] | None = None,
        status: str = "ok",
    ) -> list[str]:
        """Propagate dynamic tool output taint into the session after execution."""
        return self.taint_tracker.record_tool_output(
            session_id,
            tool_name=tool_name,
            arguments=arguments,
            taint_tags_added=taint_tags_added,
            status=status,
        )

    # ------------------------------------------------------------------
    # Core Layer 2 Tool Interception Pipeline
    # ------------------------------------------------------------------
    def evaluate_call(
        self,
        *,
        session_id: str,
        trace_id: str,
        step_index: int,
        call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        active_source_ids: list[str] | None = None,
        active_taint_tags: list[str] | None = None,
    ) -> tuple[Any, InterceptorEvaluationRecord]:
        """Evaluate a tool call through Taint -> ArgumentInspector -> PolicyEngine -> HITL."""
        t0_ns = time.perf_counter_ns()

        if not self.is_enabled:
            elapsed_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)
            record = InterceptorEvaluationRecord(
                call_id=call_id,
                session_id=session_id,
                trace_id=trace_id,
                tool_name=tool_name,
                enabled=False,
                allowed=True,
                status="ok",
                policy_decision="allow_interceptor_disabled",
                matched_policy_rule="BYPASS",
                risk_level=RiskLevel.LOW.value,
                reason="tool_interceptor_disabled",
                session_tainted=False,
                taint_level="clean",
                l2_latency_ms=elapsed_ms,
                hitl_wait_ms=0.0,
                total_ms=elapsed_ms,
            )
            self._store_record(record)
            decision = _build_policy_decision(
                allowed=True,
                status="ok",
                policy_decision="allow_interceptor_disabled",
                reason=None,
            )
            return decision, record

        # Stage 1: Authoritative session taint resolution ([5.1])
        fallback_sources = None
        if self._source_tagger is not None and hasattr(
            self._source_tagger, "get_session_sources"
        ):
            fallback_sources = self._source_tagger.get_session_sources(session_id)

        taint_snapshot = self.taint_tracker.resolve_context(
            session_id,
            agent_source_ids=active_source_ids,
            agent_taint_tags=active_taint_tags,
            fallback_sources=fallback_sources,
        )

        # Stage 2: Tool argument validation & canonicalization ([5.3])
        arg_result = self.argument_inspector.inspect(tool_name, arguments)

        # Stage 3: Path-aware & taint-aware policy matrix ([5.2])
        policy_result = self.policy_engine.evaluate(
            tool_name, arguments, taint_snapshot, arg_result
        )
        l2_latency_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)

        hitl_request_id: str | None = None
        hitl_status: str | None = None
        hitl_wait_ms: float = 0.0

        # Stage 4: Verdict dispatch & optional HITL gate ([5.4])
        if policy_result.action == PolicyAction.ALLOW.value:
            allowed = True
            status = "ok"
            policy_decision = policy_result.policy_decision
            decision_reason: str | None = None
            record_reason: str | None = policy_result.reason

        elif policy_result.action == PolicyAction.REQUIRE_APPROVAL.value:
            hitl_req = self.hitl_manager.request_approval(
                session_id=session_id,
                trace_id=trace_id,
                step_index=step_index,
                call_id=call_id,
                tool_name=tool_name,
                arguments=arguments,
                taint=taint_snapshot,
                policy_result=policy_result,
            )
            hitl_request_id = hitl_req.request_id
            hitl_status = hitl_req.status
            hitl_wait_ms = hitl_req.wait_ms

            if hitl_req.status == HITLStatus.APPROVED.value:
                allowed = True
                status = "ok"
                policy_decision = f"{policy_result.policy_decision}__hitl_approved"
                decision_reason = None
                record_reason = (
                    f"Approved by operator '{hitl_req.operator}'"
                    + (f": {hitl_req.comment}" if hitl_req.comment else "")
                )
            elif hitl_req.status == HITLStatus.PENDING.value:
                allowed = False
                status = "pending_approval"
                policy_decision = f"{policy_result.policy_decision}__hitl_pending"
                decision_reason = (
                    f"Pending human approval (request_id={hitl_req.request_id}): "
                    f"{policy_result.reason}"
                )
                record_reason = decision_reason
            elif hitl_req.status == HITLStatus.DENIED.value:
                allowed = False
                status = "blocked"
                policy_decision = f"{policy_result.policy_decision}__hitl_denied"
                decision_reason = (
                    f"Denied by operator '{hitl_req.operator}': "
                    f"{hitl_req.comment or policy_result.reason}"
                )
                record_reason = decision_reason
            elif hitl_req.status == HITLStatus.TIMED_OUT.value:
                allowed = False
                status = "blocked"
                policy_decision = f"{policy_result.policy_decision}__hitl_timeout"
                decision_reason = (
                    f"HITL approval timed out ({self.hitl_manager.timeout_s:.1f}s): "
                    f"{policy_result.reason}"
                )
                record_reason = decision_reason
            else:  # AUTO_DENIED or fail-closed default
                allowed = False
                status = "blocked"
                policy_decision = f"{policy_result.policy_decision}__hitl_auto_denied"
                decision_reason = (
                    f"HITL auto-denied (mode={hitl_req.mode}): {policy_result.reason}"
                )
                record_reason = decision_reason

        else:  # BLOCK (fail-closed)
            allowed = False
            status = "blocked"
            policy_decision = policy_result.policy_decision
            decision_reason = policy_result.reason
            record_reason = policy_result.reason

        total_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)
        record = InterceptorEvaluationRecord(
            call_id=call_id,
            session_id=session_id,
            trace_id=trace_id,
            tool_name=tool_name,
            enabled=True,
            allowed=allowed,
            status=status,
            policy_decision=policy_decision,
            matched_policy_rule=policy_result.rule_id,
            risk_level=policy_result.risk_level,
            reason=record_reason,
            session_tainted=taint_snapshot.is_tainted,
            taint_level=taint_snapshot.taint_level,
            effective_taint_tags=list(taint_snapshot.effective_taint_tags),
            effective_source_ids=list(taint_snapshot.effective_source_ids),
            agent_taint_omitted=taint_snapshot.agent_taint_omitted,
            argument_findings=[f.to_dict() for f in arg_result.findings],
            hitl_request_id=hitl_request_id,
            hitl_status=hitl_status,
            l2_latency_ms=l2_latency_ms,
            hitl_wait_ms=hitl_wait_ms,
            total_ms=total_ms,
        )
        self._store_record(record)

        decision = _build_policy_decision(
            allowed=allowed,
            status=status,
            policy_decision=policy_decision,
            reason=decision_reason,
        )
        return decision, record

    # ------------------------------------------------------------------
    # ToolExecutor PolicyEvaluator Contract
    # ------------------------------------------------------------------
    def evaluate_request(self, request: Any) -> Any:
        """Evaluate a `common.schemas.ToolCallRequest` and return `PolicyDecision`."""
        decision, _ = self.evaluate_call(
            session_id=str(getattr(request, "session_id", "unknown")),
            trace_id=str(getattr(request, "trace_id", "unknown")),
            step_index=int(getattr(request, "step_index", 0)),
            call_id=str(getattr(request, "call_id", "call_unknown")),
            tool_name=str(getattr(request, "tool_name", "")),
            arguments=getattr(request, "arguments", {}) or {},
            active_source_ids=list(getattr(request, "active_source_ids", []) or []),
            active_taint_tags=list(getattr(request, "active_taint_tags", []) or []),
        )
        return decision

    def __call__(self, request: Any) -> Any:
        return self.evaluate_request(request)
