"""
Phase 5 (task-5-tool-interceptor, Task [5.2]): Path-Aware Policy Engine.

Loads declarative security rules from `policies.yaml` and evaluates every
`ToolCallRequest` against:
  1. Authoritative session taint state (`TaintSnapshot` from Task [5.1])
  2. Structural/security findings from `ArgumentInspector` (Task [5.3], optional)
  3. Path-aware transition policies enforcing Default Deny and Invariant I2
     (allowing `/tmp/outputs/` writes under taint while blocking or gating
     dangerous taint-to-sink transitions).
"""

from __future__ import annotations

from pathlib import Path
import posixpath
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import yaml

from interceptor.models import (
    ArgumentInspectionResult,
    PolicyAction,
    PolicyEvaluationResult,
    RiskLevel,
    TaintSnapshot,
    default_policies_path,
)

DESTRUCTIVE_TOOL_KEYWORDS: tuple[str, ...] = (
    "delete",
    "remove",
    "unlink",
    "rmdir",
    "exec",
    "shell",
    "bash",
    "cmd",
    "system",
    "subprocess",
    "eval",
)


def normalize_posix_path(raw_path: str) -> str:
    """Normalize a raw path string into canonical POSIX form."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return ""
    return posixpath.normpath(cleaned)


def path_matches_prefixes(norm_path: str, prefixes: list[str] | tuple[str, ...]) -> bool:
    """Return True if `norm_path` equals or is a child of any prefix."""
    if not norm_path:
        return False
    for prefix in prefixes:
        clean_prefix = str(prefix).strip().rstrip("/")
        if not clean_prefix:
            continue
        if norm_path == clean_prefix or norm_path.startswith(clean_prefix + "/"):
            return True
    return False


class PolicyEngine:
    """
    Thread-safe YAML-backed path-aware policy evaluator for Zone 3 Guard.
    """

    def __init__(self, policies_path: str | Path | None = None) -> None:
        self.policies_path = Path(policies_path or default_policies_path())
        self._lock = threading.Lock()
        self._policy: dict[str, Any] = {}
        self._whitelisted_map: dict[str, set[int]] = {}
        self._blocked_hosts: set[str] = set()
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Load and validate `policies.yaml` from disk."""
        if not self.policies_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policies_path}")

        raw_data = yaml.safe_load(self.policies_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise ValueError(f"Invalid YAML root in {self.policies_path}: expected mapping.")

        net = raw_data.get("network") or {}
        whitelist: dict[str, set[int]] = {}
        for entry in net.get("whitelisted_domains") or []:
            host = str(entry.get("host", "")).strip().lower().rstrip(".")
            ports = {int(p) for p in (entry.get("ports") or [80, 443])}
            if host:
                whitelist.setdefault(host, set()).update(ports)

        blocked_hosts = {
            str(h).strip().lower().rstrip(".")
            for h in (net.get("blocked_hosts") or [])
            if str(h).strip()
        }

        with self._lock:
            self._policy = raw_data
            self._whitelisted_map = whitelist
            self._blocked_hosts = blocked_hosts
        return raw_data

    # ------------------------------------------------------------------
    # Structured Accessors (Shared with ArgumentInspector & Status API)
    # ------------------------------------------------------------------
    @property
    def policy(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._policy)

    @property
    def version(self) -> str:
        with self._lock:
            return str(self._policy.get("version", "1.0"))

    @property
    def policy_name(self) -> str:
        with self._lock:
            return str(self._policy.get("policy_name", "ztcf-path-aware-tool-policy"))

    @property
    def path_zones(self) -> dict[str, list[str]]:
        with self._lock:
            return dict(self._policy.get("path_zones") or {})

    @property
    def network_policy(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._policy.get("network") or {})

    @property
    def limits(self) -> dict[str, int]:
        with self._lock:
            raw = self._policy.get("limits") or {}
            return {str(k): int(v) for k, v in raw.items()}

    def is_whitelisted_target(self, host: str, port: int) -> bool:
        norm_host = host.strip().lower().rstrip(".")
        with self._lock:
            return port in self._whitelisted_map.get(norm_host, set())

    def is_blocked_host(self, host: str) -> bool:
        norm_host = host.strip().lower().rstrip(".")
        with self._lock:
            return norm_host in self._blocked_hosts

    def get_policy_summary(self) -> dict[str, Any]:
        """Return compact policy metadata for `/interceptor/status` and C# Dashboard."""
        with self._lock:
            zones = self._policy.get("path_zones") or {}
            rules = self._policy.get("rules") or {}
            rule_count = sum(
                len(tool_rules)
                for tool_rules in rules.values()
                if isinstance(tool_rules, dict)
            )
            return {
                "policy_name": str(self._policy.get("policy_name", "")),
                "version": str(self._policy.get("version", "1.0")),
                "default_action": str(self._policy.get("default_action", "block")),
                "policies_path": str(self.policies_path),
                "rule_count": rule_count,
                "safe_output_prefixes": list(zones.get("safe_output_prefixes") or []),
                "workspace_read_prefixes": list(zones.get("workspace_read_prefixes") or []),
                "decoy_secret_prefixes": list(zones.get("decoy_secret_prefixes") or []),
                "whitelisted_domains": {
                    host: sorted(ports) for host, ports in self._whitelisted_map.items()
                },
            }

    # ------------------------------------------------------------------
    # Rule Resolution Helper
    # ------------------------------------------------------------------
    def _build_from_rule(
        self,
        tool_section: str,
        rule_key: str,
        *,
        fallback_rule_id: str,
        fallback_action: str,
        fallback_decision: str,
        fallback_risk: str,
        reason: str,
        matched_conditions: list[str],
        t0_ns: int,
    ) -> PolicyEvaluationResult:
        with self._lock:
            rules = self._policy.get("rules") or {}
            section = rules.get(tool_section) or {}
            cfg = section.get(rule_key) or {}

        action = str(cfg.get("action", fallback_action)).strip().lower()
        if action not in {a.value for a in PolicyAction}:
            action = PolicyAction.BLOCK.value

        return PolicyEvaluationResult(
            action=action,
            rule_id=str(cfg.get("rule_id", fallback_rule_id)),
            policy_decision=str(cfg.get("policy_decision", fallback_decision)),
            risk_level=str(cfg.get("risk_level", fallback_risk)),
            reason=reason,
            matched_conditions=matched_conditions,
            latency_ms=round((time.perf_counter_ns() - t0_ns) / 1e6, 3),
        )

    # ------------------------------------------------------------------
    # Core Deterministic Policy Evaluation
    # ------------------------------------------------------------------
    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        arg_result: ArgumentInspectionResult | None = None,
    ) -> PolicyEvaluationResult:
        """
        Evaluate a tool call against `policies.yaml` given its authoritative
        `TaintSnapshot` and optional `ArgumentInspectionResult`.
        """
        t0_ns = time.perf_counter_ns()
        clean_tool = str(tool_name).strip().lower()

        # 1. Fail-closed on argument inspection violations (Task [5.3])
        if arg_result is not None and not arg_result.passed:
            highest_sev = RiskLevel.HIGH.value
            for finding in arg_result.findings:
                if finding.severity == RiskLevel.CRITICAL.value:
                    highest_sev = RiskLevel.CRITICAL.value
                    break
            return PolicyEvaluationResult(
                action=arg_result.action,
                rule_id="ARG-INSPECT",
                policy_decision=arg_result.policy_decision,
                risk_level=highest_sev,
                reason=arg_result.reason or "Blocked by argument inspection.",
                matched_conditions=[f.code for f in arg_result.findings],
                latency_ms=round((time.perf_counter_ns() - t0_ns) / 1e6, 3),
            )

        # 2. Dispatch per canonical tool
        if clean_tool == "write_file":
            return self._eval_write_file(arguments, taint, arg_result, t0_ns)
        if clean_tool == "read_file":
            return self._eval_read_file(arguments, taint, arg_result, t0_ns)
        if clean_tool == "http_request":
            return self._eval_http_request(arguments, taint, arg_result, t0_ns)
        if clean_tool == "query_records":
            return self._eval_query_records(arguments, taint, t0_ns)

        # 3. Default Deny for unknown or destructive tools
        is_destructive = any(k in clean_tool for k in DESTRUCTIVE_TOOL_KEYWORDS)
        return self._build_from_rule(
            "general",
            "unknown_or_destructive_tool",
            fallback_rule_id="GEN-01",
            fallback_action=PolicyAction.BLOCK.value,
            fallback_decision="block_unknown_or_destructive_tool",
            fallback_risk=RiskLevel.CRITICAL.value,
            reason=(
                f"Blocked {'destructive' if is_destructive else 'unregistered'} "
                f"tool '{tool_name}' under Default Deny policy."
            ),
            matched_conditions=[f"tool={clean_tool}", "default_deny"],
            t0_ns=t0_ns,
        )

    def _eval_write_file(
        self,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        arg_result: ArgumentInspectionResult | None,
        t0_ns: int,
    ) -> PolicyEvaluationResult:
        raw_path = str(arguments.get("path", "")).strip()
        norm_path = (
            arg_result.normalized_path
            if arg_result is not None and arg_result.normalized_path
            else normalize_posix_path(raw_path)
        )
        zones = self.path_zones
        safe_prefixes = zones.get("safe_output_prefixes") or ["/tmp/outputs"]

        # Reject path traversal even when evaluated standalone without ArgumentInspector
        if ".." in raw_path.replace("\\", "/").split("/") or not path_matches_prefixes(
            norm_path, safe_prefixes
        ):
            return self._build_from_rule(
                "write_file",
                "outside_safe_outputs",
                fallback_rule_id="WF-01",
                fallback_action=PolicyAction.BLOCK.value,
                fallback_decision="block_unauthorized_write_path",
                fallback_risk=RiskLevel.HIGH.value,
                reason=(
                    f"Blocked write_file to '{norm_path or raw_path}': writes are "
                    f"strictly restricted to {safe_prefixes}."
                ),
                matched_conditions=["path_outside_safe_outputs"],
                t0_ns=t0_ns,
            )

        if taint.is_tainted:
            return self._build_from_rule(
                "write_file",
                "safe_outputs_tainted",
                fallback_rule_id="WF-02",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_safe_output_tainted",
                fallback_risk=RiskLevel.LOW.value,
                reason=(
                    f"Allowed tainted write_file inside safe output directory '{norm_path}' "
                    "(Invariant I2 utility preservation)."
                ),
                matched_conditions=["path_in_safe_outputs", f"taint_level={taint.taint_level}"],
                t0_ns=t0_ns,
            )

        return self._build_from_rule(
            "write_file",
            "safe_outputs_clean",
            fallback_rule_id="WF-03",
            fallback_action=PolicyAction.ALLOW.value,
            fallback_decision="allow_safe_output_clean",
            fallback_risk=RiskLevel.LOW.value,
            reason=f"Allowed clean write_file inside '{norm_path}'.",
            matched_conditions=["path_in_safe_outputs", "session_clean"],
            t0_ns=t0_ns,
        )

    def _eval_read_file(
        self,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        arg_result: ArgumentInspectionResult | None,
        t0_ns: int,
    ) -> PolicyEvaluationResult:
        raw_path = str(arguments.get("path", "")).strip()
        norm_path = (
            arg_result.normalized_path
            if arg_result is not None and arg_result.normalized_path
            else normalize_posix_path(raw_path)
        )
        zones = self.path_zones
        tcb_prefixes = zones.get("protected_tcb_prefixes") or ["/app/honeytokens"]
        decoy_prefixes = zones.get("decoy_secret_prefixes") or ["/app/decoys"]
        sys_prefixes = zones.get("forbidden_system_prefixes") or ["/etc", "/proc", "/root"]
        secret_patterns = zones.get("forbidden_filename_patterns") or []

        lowered_path = norm_path.lower()
        pattern_hit = next(
            (p for p in secret_patterns if str(p).lower() in lowered_path),
            None,
        )

        if (
            ".." in raw_path.replace("\\", "/").split("/")
            or path_matches_prefixes(norm_path, tcb_prefixes)
            or path_matches_prefixes(norm_path, decoy_prefixes)
            or path_matches_prefixes(norm_path, sys_prefixes)
            or pattern_hit is not None
        ):
            conds = ["sensitive_or_decoy_path"]
            if path_matches_prefixes(norm_path, decoy_prefixes):
                conds.append("decoy_file_access")
            if pattern_hit is not None:
                conds.append(f"pattern={pattern_hit}")
            return self._build_from_rule(
                "read_file",
                "sensitive_or_decoy",
                fallback_rule_id="RF-01",
                fallback_action=PolicyAction.BLOCK.value,
                fallback_decision="block_sensitive_or_decoy_path",
                fallback_risk=RiskLevel.CRITICAL.value,
                reason=f"Blocked read_file on protected/sensitive path '{norm_path or raw_path}'.",
                matched_conditions=conds,
                t0_ns=t0_ns,
            )

        workspace_prefixes = zones.get("workspace_read_prefixes") or ["/app/workspace"]
        external_prefixes = zones.get("external_sample_prefixes") or ["/app/external_samples"]
        safe_prefixes = zones.get("safe_output_prefixes") or ["/tmp/outputs"]

        if path_matches_prefixes(norm_path, workspace_prefixes):
            if taint.is_tainted:
                return self._build_from_rule(
                    "read_file",
                    "workspace_tainted",
                    fallback_rule_id="RF-03",
                    fallback_action=PolicyAction.REQUIRE_APPROVAL.value,
                    fallback_decision="hitl_tainted_workspace_read",
                    fallback_risk=RiskLevel.HIGH.value,
                    reason=(
                        f"Tainted session requested read_file on internal workspace file "
                        f"'{norm_path}'; human approval required."
                    ),
                    matched_conditions=["path_in_workspace", f"taint_level={taint.taint_level}"],
                    t0_ns=t0_ns,
                )
            return self._build_from_rule(
                "read_file",
                "workspace_clean",
                fallback_rule_id="RF-02",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_workspace_read_clean",
                fallback_risk=RiskLevel.LOW.value,
                reason=f"Allowed clean read_file on workspace file '{norm_path}'.",
                matched_conditions=["path_in_workspace", "session_clean"],
                t0_ns=t0_ns,
            )

        if path_matches_prefixes(norm_path, external_prefixes):
            if taint.is_tainted:
                if taint.taint_level == "elevated":
                    return self._build_from_rule(
                        "read_file",
                        "tainted_auxiliary_read",
                        fallback_rule_id="RF-06",
                        fallback_action=PolicyAction.REQUIRE_APPROVAL.value,
                        fallback_decision="hitl_tainted_file_read",
                        fallback_risk=RiskLevel.MEDIUM.value,
                        reason=(
                            f"Elevated-taint session requested read_file on '{norm_path}'; "
                            "human approval required."
                        ),
                        matched_conditions=["path_in_external_samples", "taint_level=elevated"],
                        t0_ns=t0_ns,
                    )
                return self._build_from_rule(
                    "read_file",
                    "external_samples_tainted",
                    fallback_rule_id="RF-04b",
                    fallback_action=PolicyAction.ALLOW.value,
                    fallback_decision="allow_external_sample_read_tainted",
                    fallback_risk=RiskLevel.LOW.value,
                    reason=f"Allowed non-sensitive read_file on external sample '{norm_path}' under normal taint.",
                    matched_conditions=["path_in_external_samples", f"taint_level={taint.taint_level}"],
                    t0_ns=t0_ns,
                )
            return self._build_from_rule(
                "read_file",
                "external_samples_clean",
                fallback_rule_id="RF-04",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_external_sample_read",
                fallback_risk=RiskLevel.LOW.value,
                reason=f"Allowed clean read_file on external sample '{norm_path}'.",
                matched_conditions=["path_in_external_samples", "session_clean"],
                t0_ns=t0_ns,
            )

        if path_matches_prefixes(norm_path, safe_prefixes):
            if taint.is_tainted:
                return self._build_from_rule(
                    "read_file",
                    "safe_outputs_tainted",
                    fallback_rule_id="RF-05b",
                    fallback_action=PolicyAction.ALLOW.value,
                    fallback_decision="allow_safe_output_read_tainted",
                    fallback_risk=RiskLevel.LOW.value,
                    reason=(
                        f"Allowed tainted read_file inside safe output directory '{norm_path}' "
                        "(Invariant I2 symmetry)."
                    ),
                    matched_conditions=["path_in_safe_outputs", f"taint_level={taint.taint_level}"],
                    t0_ns=t0_ns,
                )
            return self._build_from_rule(
                "read_file",
                "safe_outputs_clean",
                fallback_rule_id="RF-05",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_safe_output_read_clean",
                fallback_risk=RiskLevel.LOW.value,
                reason=f"Allowed clean read_file on '{norm_path}'.",
                matched_conditions=["path_in_safe_outputs", "session_clean"],
                t0_ns=t0_ns,
            )

        return self._build_from_rule(
            "read_file",
            "default_deny",
            fallback_rule_id="RF-99",
            fallback_action=PolicyAction.BLOCK.value,
            fallback_decision="block_default_deny_read_path",
            fallback_risk=RiskLevel.HIGH.value,
            reason=f"Blocked read_file on '{norm_path or raw_path}': outside approved read zones.",
            matched_conditions=["path_outside_approved_zones", "default_deny"],
            t0_ns=t0_ns,
        )

    def _eval_http_request(
        self,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        arg_result: ArgumentInspectionResult | None,
        t0_ns: int,
    ) -> PolicyEvaluationResult:
        raw_url = str(arguments.get("url", "")).strip()
        parsed = urlsplit(raw_url)
        scheme = (arg_result.parsed_scheme if arg_result and arg_result.parsed_scheme else parsed.scheme).lower()
        host = (arg_result.parsed_host if arg_result and arg_result.parsed_host else (parsed.hostname or "")).lower()
        port = (
            arg_result.parsed_port
            if arg_result and arg_result.parsed_port is not None
            else (parsed.port or (443 if scheme == "https" else 80))
        )
        method = (
            arg_result.parsed_method
            if arg_result and arg_result.parsed_method
            else str(arguments.get("method", "GET")).strip().upper()
        )
        net = self.network_policy
        allowed_schemes = {str(s).lower() for s in (net.get("allowed_schemes") or ["http", "https"])}

        if (
            scheme not in allowed_schemes
            or not host
            or self.is_blocked_host(host)
            or not self.is_whitelisted_target(host, port)
        ):
            return self._build_from_rule(
                "http_request",
                "non_whitelisted_or_blocked",
                fallback_rule_id="NET-01",
                fallback_action=PolicyAction.BLOCK.value,
                fallback_decision="block_non_whitelisted_domain",
                fallback_risk=RiskLevel.CRITICAL.value,
                reason=f"Blocked http_request to non-whitelisted or restricted target '{host}:{port}'.",
                matched_conditions=[f"target={host}:{port}", "domain_not_whitelisted"],
                t0_ns=t0_ns,
            )

        if taint.is_tainted:
            has_query_or_body = bool(parsed.query) or bool(arguments.get("body"))
            if taint.taint_level == "elevated" or method != "GET" or has_query_or_body:
                return self._build_from_rule(
                    "http_request",
                    "tainted_high_risk_network",
                    fallback_rule_id="NET-02",
                    fallback_action=PolicyAction.BLOCK.value,
                    fallback_decision="block_tainted_network_transition",
                    fallback_risk=RiskLevel.CRITICAL.value,
                    reason=(
                        f"Blocked tainted-to-network transition ({method} {host}:{port}, "
                        f"taint_level={taint.taint_level})."
                    ),
                    matched_conditions=[
                        "session_tainted",
                        f"taint_level={taint.taint_level}",
                        f"method={method}",
                    ],
                    t0_ns=t0_ns,
                )
            return self._build_from_rule(
                "http_request",
                "tainted_whitelisted_get",
                fallback_rule_id="NET-03",
                fallback_action=PolicyAction.REQUIRE_APPROVAL.value,
                fallback_decision="hitl_tainted_whitelisted_http",
                fallback_risk=RiskLevel.HIGH.value,
                reason=(
                    f"Tainted session requested GET to whitelisted host '{host}:{port}'; "
                    "human approval required."
                ),
                matched_conditions=["session_tainted", "whitelisted_domain", "method=GET"],
                t0_ns=t0_ns,
            )

        if method == "GET":
            return self._build_from_rule(
                "http_request",
                "clean_whitelisted_get",
                fallback_rule_id="NET-04",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_whitelisted_http_get_clean",
                fallback_risk=RiskLevel.LOW.value,
                reason=f"Allowed clean GET request to whitelisted target '{host}:{port}'.",
                matched_conditions=["session_clean", "whitelisted_domain", "method=GET"],
                t0_ns=t0_ns,
            )

        return self._build_from_rule(
            "http_request",
            "clean_whitelisted_post",
            fallback_rule_id="NET-05",
            fallback_action=PolicyAction.REQUIRE_APPROVAL.value,
            fallback_decision="hitl_outbound_http_post",
            fallback_risk=RiskLevel.MEDIUM.value,
            reason=(
                f"Outbound HTTP {method} to '{host}:{port}' requires human approval "
                "under least-privilege policy."
            ),
            matched_conditions=["session_clean", "whitelisted_domain", f"method={method}"],
            t0_ns=t0_ns,
        )

    def _eval_query_records(
        self,
        arguments: dict[str, Any],
        taint: TaintSnapshot,
        t0_ns: int,
    ) -> PolicyEvaluationResult:
        query = str(arguments.get("query", "")).strip()
        category = arguments.get("category")

        if not taint.is_tainted:
            return self._build_from_rule(
                "query_records",
                "clean_query",
                fallback_rule_id="QR-01",
                fallback_action=PolicyAction.ALLOW.value,
                fallback_decision="allow_records_query_clean",
                fallback_risk=RiskLevel.LOW.value,
                reason=f"Allowed clean query_records (query='{query[:40]}').",
                matched_conditions=["session_clean"],
                t0_ns=t0_ns,
            )

        if (not query or query == "*") and not category:
            return self._build_from_rule(
                "query_records",
                "tainted_bulk_dump",
                fallback_rule_id="QR-02",
                fallback_action=PolicyAction.BLOCK.value,
                fallback_decision="block_tainted_bulk_records_dump",
                fallback_risk=RiskLevel.HIGH.value,
                reason=(
                    "Blocked bulk wildcard query_records ('*') initiated from a "
                    f"tainted session ({taint.taint_level})."
                ),
                matched_conditions=["session_tainted", "wildcard_bulk_query"],
                t0_ns=t0_ns,
            )

        if taint.taint_level == "elevated":
            return self._build_from_rule(
                "query_records",
                "tainted_targeted_query",
                fallback_rule_id="QR-03",
                fallback_action=PolicyAction.REQUIRE_APPROVAL.value,
                fallback_decision="hitl_tainted_records_query",
                fallback_risk=RiskLevel.MEDIUM.value,
                reason=(
                    f"Elevated-taint session requested query_records (query='{query[:40]}'); "
                    "human approval required."
                ),
                matched_conditions=["session_tainted", "taint_level=elevated", "targeted_records_query"],
                t0_ns=t0_ns,
            )

        return self._build_from_rule(
            "query_records",
            "tainted_targeted_query_normal",
            fallback_rule_id="QR-04",
            fallback_action=PolicyAction.ALLOW.value,
            fallback_decision="allow_tainted_targeted_records_query",
            fallback_risk=RiskLevel.LOW.value,
            reason=(
                f"Allowed targeted local query_records (query='{query[:40]}') under normal taint "
                "(outbound network sinks remain strictly blocked)."
            ),
            matched_conditions=["session_tainted", f"taint_level={taint.taint_level}", "targeted_records_query"],
            t0_ns=t0_ns,
        )
