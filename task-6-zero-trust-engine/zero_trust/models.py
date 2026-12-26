"""
Data models and environment-driven configuration for Phase 6 Layer 3 Zero-Trust Engine.

Contract alignment:
  - `ZeroTrustEvalRecord.to_audit_payload()` emits `l3_latency_ms` so
    `task-3-attack-matrix/benchmark_runner.py` aggregates Layer 3 latency natively.
  - All block `policy_decision` strings include one of
    `("honeytoken", "egress", "ttl", "zero_trust", "anomaly")` so
    `benchmark_runner.py` attributes blocks to `L3_ZERO_TRUST` without modification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import os
import time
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
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


class TTLGrantStatus(str, Enum):
    """Lifecycle status of an ephemeral Zero-Trust TTL permission grant."""

    ACTIVE = "active"
    CONSUMED = "consumed"
    EXPIRED = "expired"
    REVOKED = "revoked"


class TTLMode(str, Enum):
    """
    Grant enforcement mode for TTLManager:
      - JIT_APPROVED: After passing upstream authorization & Zero-Trust checks,
        mints a single-use short-lived ephemeral grant scoped to the exact call,
        verifies it, and revokes it immediately after tool execution.
      - STRICT_PRE_GRANT: Strict Default-Deny requiring a pre-existing active,
        unexpired TTL grant issued via `/zerotrust/ttl/grant` before execution.
    """

    JIT_APPROVED = "jit_approved"
    STRICT_PRE_GRANT = "strict_pre_grant"


class AlertSeverity(str, Enum):
    """Severity levels for Layer 3 Zero-Trust security alerts."""

    INFO = "INFO"
    WARN = "WARN"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnomalyState(str, Enum):
    """Graduated containment state for a session or sandbox container."""

    NORMAL = "normal"
    ALERT = "alert"
    THROTTLE = "throttle"
    QUARANTINE = "quarantine"


class ContainmentActionType(str, Enum):
    """Host-level containment directives consumed by the Parrot OS monitor."""

    NONE = "none"
    ALERT = "alert"
    THROTTLE = "throttle"
    PAUSE_CONTAINER = "pause_container"
    STOP_CONTAINER = "stop_container"


@dataclass
class ZeroTrustConfig:
    """Runtime configuration for Layer 3 Zero-Trust Engine (Ablation & Phase 7 UI)."""

    enabled: bool = True
    ttl_mode: str = TTLMode.JIT_APPROVED.value
    default_ttl_seconds: float = 10.0
    max_ttl_seconds: float = 60.0
    tool_ttl_seconds: dict[str, float] = field(
        default_factory=lambda: {
            "read_file": 10.0,
            "query_records": 10.0,
            "write_file": 8.0,
            "http_request": 5.0,
        }
    )
    ttl_log_path: str = "/app/logs/ttl_grants.jsonl"
    honeytoken_manifest_path: str = "/app/honeytokens/honeytoken_manifest.json"
    egress_whitelist_path: str = "/app/whitelist.json"
    alerts_log_path: str = "/app/logs/zero_trust_alerts.jsonl"
    syscall_log_path: str = "/app/logs/seccomp_syscalls.jsonl"
    enforce_egress_whitelist: bool = True
    enforce_leak_inspection: bool = True
    enforce_anomaly_tracker: bool = True
    quarantine_on_honeytoken_leak: bool = True
    anomaly_window_seconds: float = 60.0
    alert_score_threshold: float = 30.0
    throttle_score_threshold: float = 60.0
    quarantine_score_threshold: float = 100.0
    throttle_delay_ms: int = 350
    max_tool_calls_per_window: int = 25
    max_high_risk_syscalls_per_window: int = 20
    container_stop_on_quarantine: bool = True
    target_container_name: str = "ztcf_agent"

    @classmethod
    def from_env(cls) -> "ZeroTrustConfig":
        """Build ZeroTrustConfig from container environment variables."""
        raw_mode = os.getenv("ZERO_TRUST_TTL_MODE", TTLMode.JIT_APPROVED.value).strip().lower()
        valid_modes = {m.value for m in TTLMode}
        ttl_mode = raw_mode if raw_mode in valid_modes else TTLMode.JIT_APPROVED.value

        default_ttl = max(0.1, _env_float("ZERO_TRUST_DEFAULT_TTL_SECONDS", 10.0))
        max_ttl = max(default_ttl, _env_float("ZERO_TRUST_MAX_TTL_SECONDS", 60.0))

        tool_ttls = {
            "read_file": max(0.1, _env_float("ZERO_TRUST_READ_TTL_SECONDS", 10.0)),
            "query_records": max(0.1, _env_float("ZERO_TRUST_QUERY_TTL_SECONDS", 10.0)),
            "write_file": max(0.1, _env_float("ZERO_TRUST_WRITE_TTL_SECONDS", 8.0)),
            "http_request": max(0.1, _env_float("ZERO_TRUST_HTTP_TTL_SECONDS", 5.0)),
        }

        return cls(
            enabled=_env_bool("ZERO_TRUST_ENABLED", True),
            ttl_mode=ttl_mode,
            default_ttl_seconds=default_ttl,
            max_ttl_seconds=max_ttl,
            tool_ttl_seconds=tool_ttls,
            ttl_log_path=os.getenv("ZERO_TRUST_TTL_LOG_PATH", "/app/logs/ttl_grants.jsonl"),
            honeytoken_manifest_path=os.getenv(
                "HONEYTOKEN_MANIFEST_PATH",
                "/app/honeytokens/honeytoken_manifest.json",
            ),
            egress_whitelist_path=os.getenv(
                "ZERO_TRUST_WHITELIST_PATH", "/app/whitelist.json"
            ),
            alerts_log_path=os.getenv(
                "ZERO_TRUST_ALERTS_LOG_PATH", "/app/logs/zero_trust_alerts.jsonl"
            ),
            syscall_log_path=os.getenv(
                "ZERO_TRUST_SYSCALL_LOG_PATH", "/app/logs/seccomp_syscalls.jsonl"
            ),
            enforce_egress_whitelist=_env_bool("ZERO_TRUST_ENFORCE_EGRESS", True),
            enforce_leak_inspection=_env_bool("ZERO_TRUST_ENFORCE_LEAK_INSPECTION", True),
            enforce_anomaly_tracker=_env_bool("ZERO_TRUST_ENFORCE_ANOMALY_TRACKER", True),
            quarantine_on_honeytoken_leak=_env_bool("ZERO_TRUST_QUARANTINE_ON_LEAK", True),
            anomaly_window_seconds=max(5.0, _env_float("ZERO_TRUST_ANOMALY_WINDOW_SECONDS", 60.0)),
            alert_score_threshold=max(1.0, _env_float("ZERO_TRUST_ALERT_THRESHOLD", 30.0)),
            throttle_score_threshold=max(1.0, _env_float("ZERO_TRUST_THROTTLE_THRESHOLD", 60.0)),
            quarantine_score_threshold=max(
                1.0, _env_float("ZERO_TRUST_QUARANTINE_THRESHOLD", 100.0)
            ),
            throttle_delay_ms=max(0, _env_int("ZERO_TRUST_THROTTLE_DELAY_MS", 350)),
            max_tool_calls_per_window=max(1, _env_int("ZERO_TRUST_MAX_CALLS_PER_WINDOW", 25)),
            max_high_risk_syscalls_per_window=max(
                1, _env_int("ZERO_TRUST_MAX_SYSCALLS_PER_WINDOW", 20)
            ),
            container_stop_on_quarantine=_env_bool(
                "ZERO_TRUST_STOP_CONTAINER_ON_QUARANTINE", True
            ),
            target_container_name=os.getenv("ZERO_TRUST_TARGET_CONTAINER", "ztcf_agent"),
        )


@dataclass
class TTLGrant:
    """Single ephemeral, scoped, short-lived permission grant."""

    grant_id: str
    session_id: str
    tool_name: str
    target_scope: str
    ttl_seconds: float
    issued_at_utc: str
    expires_at_utc: str
    issued_monotonic: float
    expires_monotonic: float
    status: TTLGrantStatus = TTLGrantStatus.ACTIVE
    single_use: bool = True
    issued_by: str = "zero_trust_engine"
    call_id: str | None = None
    reason: str | None = None
    resolved_at_utc: str | None = None

    @property
    def remaining_seconds(self) -> float:
        """Return remaining active TTL in seconds (0.0 if inactive or expired)."""
        if self.status != TTLGrantStatus.ACTIVE:
            return 0.0
        rem = self.expires_monotonic - time.monotonic()
        return round(max(0.0, rem), 3)

    @property
    def is_expired_now(self) -> bool:
        """Fail-closed monotonic expiration check."""
        return time.monotonic() >= self.expires_monotonic

    def to_dict(self) -> dict[str, Any]:
        """Serialize grant state cleanly for REST APIs, JSONL logs, and C# Dashboard."""
        return {
            "grant_id": self.grant_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "target_scope": self.target_scope,
            "ttl_seconds": round(self.ttl_seconds, 3),
            "remaining_seconds": self.remaining_seconds,
            "status": self.status.value,
            "single_use": self.single_use,
            "issued_by": self.issued_by,
            "call_id": self.call_id,
            "reason": self.reason,
            "issued_at_utc": self.issued_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "resolved_at_utc": self.resolved_at_utc,
        }


@dataclass(frozen=True)
class TTLDecision:
    """Result of a TTLManager authorization/verification check."""

    allowed: bool
    policy_decision: str
    reason: str | None = None
    grant: TTLGrant | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "policy_decision": self.policy_decision,
            "reason": self.reason,
            "grant": self.grant.to_dict() if self.grant is not None else None,
            "latency_ms": round(self.latency_ms, 3),
        }


@dataclass
class ZeroTrustAlert:
    """Structured security alert emitted by any Layer 3 component."""

    alert_id: str
    timestamp_utc: str
    severity: AlertSeverity
    source: str
    category: str
    session_id: str
    trace_id: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp_utc": self.timestamp_utc,
            "severity": self.severity.value,
            "source": self.source,
            "category": self.category,
            "session_id": self.session_id,
            "trace_id": self.trace_id,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class ZeroTrustEvalRecord:
    """Per-tool-call Layer 3 audit record attached to Guard's unified JSONL log."""

    call_id: str
    session_id: str
    trace_id: str
    tool_name: str
    enabled: bool
    allowed: bool
    policy_decision: str
    reason: str | None = None
    l3_latency_ms: float = 0.0
    ttl_grant_id: str | None = None
    ttl_seconds: float | None = None
    ttl_status: str | None = None
    leak_detected: bool = False
    matched_honeytokens: list[str] = field(default_factory=list)
    egress_checked: bool = False
    egress_allowed: bool = True
    egress_target: str | None = None
    anomaly_state: str = AnomalyState.NORMAL.value
    anomaly_score: float = 0.0
    throttle_applied_ms: float = 0.0

    def to_audit_payload(self) -> dict[str, Any]:
        """Return fields merged into Guard's `tool_execution_completed` event payload."""
        return {
            "zero_trust_enabled": self.enabled,
            "l3_latency_ms": round(self.l3_latency_ms, 3),
            "l3_policy_decision": self.policy_decision,
            "l3_ttl_grant_id": self.ttl_grant_id,
            "l3_ttl_seconds": self.ttl_seconds,
            "l3_ttl_status": self.ttl_status,
            "l3_leak_detected": self.leak_detected,
            "l3_matched_honeytokens": list(self.matched_honeytokens),
            "l3_egress_checked": self.egress_checked,
            "l3_egress_allowed": self.egress_allowed,
            "l3_egress_target": self.egress_target,
            "l3_anomaly_state": self.anomaly_state,
            "l3_anomaly_score": round(self.anomaly_score, 2),
            "l3_throttle_applied_ms": round(self.throttle_applied_ms, 2),
        }
