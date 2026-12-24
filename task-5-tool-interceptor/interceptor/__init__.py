"""
Phase 5 (task-5-tool-interceptor): Layer 2 Tool Interceptor & Path-Aware Taint Tracking.

Exports modular Layer 2 components cleanly for Zone 3 Guard and unit/integration tests.
"""

from interceptor.argument_inspector import ArgumentInspector
from interceptor.hitl_manager import HITLManager
from interceptor.models import (
    ArgumentFinding,
    ArgumentInspectionResult,
    HITLApprovalRequest,
    HITLMode,
    HITLStatus,
    InterceptorConfig,
    InterceptorEvaluationRecord,
    PolicyAction,
    PolicyEvaluationResult,
    RiskLevel,
    SessionTaintState,
    TaintSnapshot,
    TaintSourceRecord,
)
from interceptor.policy_engine import PolicyEngine
from interceptor.taint_tracker import TaintTracker
from interceptor.tool_interceptor import ToolInterceptor

__all__ = [
    "ArgumentFinding",
    "ArgumentInspectionResult",
    "ArgumentInspector",
    "HITLApprovalRequest",
    "HITLManager",
    "HITLMode",
    "HITLStatus",
    "InterceptorConfig",
    "InterceptorEvaluationRecord",
    "PolicyAction",
    "PolicyEngine",
    "PolicyEvaluationResult",
    "RiskLevel",
    "SessionTaintState",
    "TaintSnapshot",
    "TaintSourceRecord",
    "TaintTracker",
    "ToolInterceptor",
]
