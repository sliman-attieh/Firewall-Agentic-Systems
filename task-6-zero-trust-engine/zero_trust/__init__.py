"""
Phase 6 (task-6-zero-trust-engine): Layer 3 Zero-Trust Engine & Anomaly Monitor.

Sub-components:
  - [6.1] TTLManager (`ttl_manager.py`): Asyncio Default-Deny ephemeral permission grants
  - [6.2] LeakInspector & EgressGuard (`leak_inspector.py`, `egress_guard.py`)
  - [6.3] AnomalyTracker (`anomaly_tracker.py`): Seccomp syscall & session anomaly escalation
  - Facade: ZeroTrustEngine (`zero_trust_engine.py`)
"""

from zero_trust.anomaly_tracker import (
    AnomalyAssessment,
    AnomalyTracker,
    SyscallEvent,
    parse_seccomp_audit_line,
)
from zero_trust.egress_guard import EgressDecision, EgressGuard, WhitelistEntry
from zero_trust.leak_inspector import LeakInspectionResult, LeakInspector, LeakMatch
from zero_trust.models import (
    AlertSeverity,
    AnomalyState,
    ContainmentActionType,
    TTLDecision,
    TTLGrant,
    TTLGrantStatus,
    TTLMode,
    ZeroTrustAlert,
    ZeroTrustConfig,
    ZeroTrustEvalRecord,
)
from zero_trust.ttl_manager import TTLManager, normalize_tool_scope
from zero_trust.zero_trust_engine import ZeroTrustEngine

__all__ = [
    "AlertSeverity",
    "AnomalyAssessment",
    "AnomalyState",
    "AnomalyTracker",
    "ContainmentActionType",
    "EgressDecision",
    "EgressGuard",
    "LeakInspectionResult",
    "LeakInspector",
    "LeakMatch",
    "SyscallEvent",
    "TTLDecision",
    "TTLGrant",
    "TTLGrantStatus",
    "TTLManager",
    "TTLMode",
    "WhitelistEntry",
    "ZeroTrustAlert",
    "ZeroTrustConfig",
    "ZeroTrustEngine",
    "ZeroTrustEvalRecord",
    "normalize_tool_scope",
    "parse_seccomp_audit_line",
]
