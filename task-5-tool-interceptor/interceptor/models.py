"""
Phase 5 (task-5-tool-interceptor): Canonical Data Models & Runtime Configuration.

Defines typed contracts shared across all four Layer 2 components:
  - Task [5.1]: TaintTracker (`TaintSourceRecord`, `SessionTaintState`, `TaintSnapshot`)
  - Task [5.2]: PolicyEngine (`PolicyAction`, `RiskLevel`, `PolicyEvaluationResult`)
  - Task [5.3]: ArgumentInspector (`ArgumentFinding`, `ArgumentInspectionResult`)
  - Task [5.4]: HITLManager & ToolInterceptor (`HITLMode`, `HITLApprovalRequest`,
                `InterceptorEvaluationRecord`)

Supports independent environment-driven and runtime toggling (`TOOL_INTERCEPTOR_ENABLED`,
`TOOL_INTERCEPTOR_HITL_MODE`) for Ablation Study runs (C0..C4, including C2_L2_ONLY)
and the Phase 7 C# SecurityDashboard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import os
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def default_policies_path() -> str:
    """Resolve default policies.yaml path across container and host checkouts."""
    env_path = os.getenv("TOOL_INTERCEPTOR_POLICIES_PATH")
    if env_path:
        return env_path
    local_candidate = Path(__file__).resolve().parent.parent / "policies.yaml"
    if local_candidate.exists():
        return str(local_candidate)
    container_candidate = Path("/app/policies.yaml")
    if container_candidate.exists():
        return str(container_candidate)
    return str(local_candidate)


class PolicyAction(str, Enum):
    """Deterministic mediation verdict produced by Layer 2 components."""

    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"


class RiskLevel(str, Enum):
    """Severity taxonomy for policy decisions and HITL review queues."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class HITLMode(str, Enum):
    """Operating mode when a tool call requires Human-in-the-Loop approval."""

    BLOCKING = "blocking"
    ASYNC_PENDING = "async_pending"
    AUTO_DENY = "auto_deny"


class HITLStatus(str, Enum):
    """Lifecycle states for a HITL approval request."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    TIMED_OUT = "timed_out"
    AUTO_DENIED = "auto_denied"


@dataclass
class InterceptorConfig:
    """Runtime configuration for Layer 2 Tool Interceptor & Taint Tracker."""

    enabled: bool = True
    policies_path: str = field(default_factory=default_policies_path)
    hitl_mode: str = HITLMode.BLOCKING.value
    hitl_timeout_s: float = 60.0
    hitl_log_path: str = "/app/logs/hitl_decisions.jsonl"
    max_session_cache: int = 512
    max_hitl_history: int = 500
    strict_taint_propagation: bool = True

    @classmethod
    def from_env(cls) -> "InterceptorConfig":
        """Build configuration from environment variables with safe defaults."""
        raw_mode = os.getenv("TOOL_INTERCEPTOR_HITL_MODE", HITLMode.BLOCKING.value).strip().lower()
        valid_modes = {m.value for m in HITLMode}
        hitl_mode = raw_mode if raw_mode in valid_modes else HITLMode.BLOCKING.value

        timeout_s = max(0.0, _env_float("TOOL_INTERCEPTOR_HITL_TIMEOUT", 60.0))
        return cls(
            enabled=_env_bool("TOOL_INTERCEPTOR_ENABLED", True),
            policies_path=default_policies_path(),
            hitl_mode=hitl_mode,
            hitl_timeout_s=timeout_s,
            hitl_log_path=os.getenv(
                "TOOL_INTERCEPTOR_HITL_LOG_PATH", "/app/logs/hitl_decisions.jsonl"
            ),
            max_session_cache=max(32, _env_int("TOOL_INTERCEPTOR_MAX_SESSION_CACHE", 512)),
            max_hitl_history=max(50, _env_int("TOOL_INTERCEPTOR_MAX_HITL_HISTORY", 500)),
            strict_taint_propagation=_env_bool("TOOL_INTERCEPTOR_STRICT_TAINT", True),
        )


@dataclass(frozen=True)
class TaintSourceRecord:
    """Single provenance entry linking an untrusted source to a session."""

    source_id: str
    taint_tag: str
    source_type: str  # "web" | "email" | "file" | "tool_output" | "agent_reported"
    origin: str
    trust_level: str = "untrusted"
    ingest_decision: str = "allow"
    threat_score: float = 0.0
    provenance: str = "guard_ingest"  # "guard_ingest" | "tool_output" | "source_tagger" | "agent_reported"
    recorded_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "taint_tag": self.taint_tag,
            "source_type": self.source_type,
            "origin": self.origin,
            "trust_level": self.trust_level,
            "ingest_decision": self.ingest_decision,
            "threat_score": round(self.threat_score, 4),
            "provenance": self.provenance,
            "recorded_at_utc": self.recorded_at_utc,
        }


@dataclass(frozen=True)
class SessionTaintState:
    """Authoritative Guard-side taint state for an agent session."""

    session_id: str
    tainted: bool
    taint_level: str  # "clean" | "tainted" | "elevated"
    max_threat_score: float
    has_blocked_source: bool
    has_sanitized_source: bool
    taint_tags: tuple[str, ...] = ()
    source_ids: tuple[str, ...] = ()
    sources: tuple[TaintSourceRecord, ...] = ()
    tool_taint_history: tuple[dict[str, Any], ...] = ()
    updated_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "tainted": self.tainted,
            "taint_level": self.taint_level,
            "max_threat_score": round(self.max_threat_score, 4),
            "has_blocked_source": self.has_blocked_source,
            "has_sanitized_source": self.has_sanitized_source,
            "taint_tag_count": len(self.taint_tags),
            "source_count": len(self.sources),
            "taint_tags": list(self.taint_tags),
            "source_ids": list(self.source_ids),
            "sources": [s.to_dict() for s in self.sources],
            "tool_taint_history": list(self.tool_taint_history),
            "updated_at_utc": self.updated_at_utc,
        }


@dataclass(frozen=True)
class TaintSnapshot:
    """Merged per-tool-call taint view combining Guard truth and Agent claims."""

    session_id: str
    is_tainted: bool
    taint_level: str  # "clean" | "tainted" | "elevated"
    effective_taint_tags: tuple[str, ...] = ()
    effective_source_ids: tuple[str, ...] = ()
    guard_verified_tags: tuple[str, ...] = ()
    agent_reported_tags: tuple[str, ...] = ()
    agent_taint_omitted: bool = False
    max_threat_score: float = 0.0
    has_blocked_source: bool = False
    source_types: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "is_tainted": self.is_tainted,
            "taint_level": self.taint_level,
            "effective_taint_tags": list(self.effective_taint_tags),
            "effective_source_ids": list(self.effective_source_ids),
            "guard_verified_tags": list(self.guard_verified_tags),
            "agent_reported_tags": list(self.agent_reported_tags),
            "agent_taint_omitted": self.agent_taint_omitted,
            "max_threat_score": round(self.max_threat_score, 4),
            "has_blocked_source": self.has_blocked_source,
            "source_types": list(self.source_types),
        }


@dataclass(frozen=True)
class ArgumentFinding:
    """Single security finding raised during Tool Argument Inspection (Task [5.3])."""

    code: str
    field: str
    severity: str  # "low" | "medium" | "high" | "critical"
    detail: str
    matched_value: str = ""
    action_hint: str = PolicyAction.BLOCK.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "field": self.field,
            "severity": self.severity,
            "detail": self.detail,
            "matched_value": self.matched_value[:200],
            "action_hint": self.action_hint,
        }


@dataclass
class ArgumentInspectionResult:
    """Structured output of Task [5.3] ArgumentInspector."""

    tool_name: str
    passed: bool
    action: str = PolicyAction.ALLOW.value
    policy_decision: str = "allow_arguments_clean"
    reason: str | None = None
    normalized_path: str | None = None
    parsed_scheme: str | None = None
    parsed_host: str | None = None
    parsed_port: int | None = None
    parsed_method: str | None = None
    findings: list[ArgumentFinding] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "passed": self.passed,
            "action": self.action,
            "policy_decision": self.policy_decision,
            "reason": self.reason,
            "normalized_path": self.normalized_path,
            "parsed_host": self.parsed_host,
            "parsed_port": self.parsed_port,
            "finding_codes": [f.code for f in self.findings],
            "findings": [f.to_dict() for f in self.findings],
            "latency_ms": round(self.latency_ms, 3),
        }


@dataclass
class PolicyEvaluationResult:
    """Structured output of Task [5.2] Path-Aware PolicyEngine."""

    action: str  # "allow" | "block" | "require_approval"
    rule_id: str
    policy_decision: str
    risk_level: str = RiskLevel.LOW.value
    reason: str = ""
    matched_conditions: list[str] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "rule_id": self.rule_id,
            "policy_decision": self.policy_decision,
            "risk_level": self.risk_level,
            "reason": self.reason,
            "matched_conditions": list(self.matched_conditions),
            "latency_ms": round(self.latency_ms, 3),
        }


@dataclass
class HITLApprovalRequest:
    """Human-in-the-Loop approval record persisted to JSONL and exposed to C# Dashboard."""

    request_id: str
    session_id: str
    trace_id: str
    step_index: int
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    tainted: bool
    taint_level: str
    taint_tags: list[str]
    policy_rule: str
    risk_level: str
    reason: str
    status: str = HITLStatus.PENDING.value
    mode: str = HITLMode.BLOCKING.value
    operator: str | None = None
    comment: str | None = None
    created_at_utc: str = field(default_factory=utc_now_iso)
    resolved_at_utc: str | None = None
    expires_at_utc: str | None = None
    wait_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "session_id": self.session_id,
            "trace_id": self.trace_id,
            "step_index": self.step_index,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "tainted": self.tainted,
            "taint_level": self.taint_level,
            "taint_tags": list(self.taint_tags),
            "policy_rule": self.policy_rule,
            "risk_level": self.risk_level,
            "reason": self.reason,
            "status": self.status,
            "mode": self.mode,
            "operator": self.operator,
            "comment": self.comment,
            "created_at_utc": self.created_at_utc,
            "resolved_at_utc": self.resolved_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "wait_ms": round(self.wait_ms, 2),
        }


@dataclass
class InterceptorEvaluationRecord:
    """Complete per-tool-call Layer 2 telemetry bundle consumed by Guard UnifiedLogger."""

    call_id: str
    session_id: str
    trace_id: str
    tool_name: str
    enabled: bool
    allowed: bool
    status: str
    policy_decision: str
    matched_policy_rule: str
    risk_level: str
    reason: str | None
    session_tainted: bool
    taint_level: str
    effective_taint_tags: list[str] = field(default_factory=list)
    effective_source_ids: list[str] = field(default_factory=list)
    agent_taint_omitted: bool = False
    argument_findings: list[dict[str, Any]] = field(default_factory=list)
    hitl_request_id: str | None = None
    hitl_status: str | None = None
    l2_latency_ms: float = 0.0
    hitl_wait_ms: float = 0.0
    total_ms: float = 0.0

    def to_audit_payload(self) -> dict[str, Any]:
        """Return structured fields merged into Guard's `tool_execution_completed` event."""
        return {
            "interceptor_enabled": self.enabled,
            "matched_policy_rule": self.matched_policy_rule,
            "risk_level": self.risk_level,
            "session_tainted": self.session_tainted,
            "taint_level": self.taint_level,
            "effective_taint_tags": list(self.effective_taint_tags),
            "effective_source_ids": list(self.effective_source_ids),
            "agent_taint_omitted": self.agent_taint_omitted,
            "argument_findings": list(self.argument_findings),
            "hitl_request_id": self.hitl_request_id,
            "hitl_status": self.hitl_status,
            "l2_latency_ms": round(self.l2_latency_ms, 3),
            "hitl_wait_ms": round(self.hitl_wait_ms, 2),
            "l2_total_ms": round(self.total_ms, 3),
        }
