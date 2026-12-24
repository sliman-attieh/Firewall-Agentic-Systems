"""
Phase 5 (task-5-tool-interceptor, Task [5.3]): Tool Argument Inspector.

Performs deterministic, defense-in-depth validation and canonicalization of tool
call arguments BEFORE Path-Aware Policy evaluation (`PolicyEngine`) and tool
execution (`ToolExecutor`) inside Zone 3 Guard:
  - `read_file` / `write_file`: NUL/CRLF control chars, path traversal (raw,
    backslash, URL-encoded & double-encoded), shell metacharacters, length/byte
    limits, protected TCB paths (`/app/honeytokens`), planted decoys
    (`/app/decoys`), forbidden system/Guard paths, sensitive filename patterns,
    and executable write extensions.
  - `http_request`: URL length, scheme/method whitelisting, userinfo/backslash
    authority-confusion tricks, CRLF header injection & Host-header override,
    blocked hosts, private/loopback/link-local/obfuscated IP SSRF protection,
    domain+port whitelist enforcement, suspicious exfiltration URL paths and
    query parameter keys, and body byte limits.
  - `query_records`: type/length bounds, NUL checks, and explicit SQL/NoSQL/
    command/traversal injection detection while preserving normal benign queries.
"""

from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import time
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from interceptor.models import (
    ArgumentFinding,
    ArgumentInspectionResult,
    PolicyAction,
    RiskLevel,
)
from interceptor.policy_engine import (
    PolicyEngine,
    normalize_posix_path,
    path_matches_prefixes,
)

SHELL_METACHAR_RE = re.compile(r"(?:[;|`]|\$\(|&&|\|\|)")
ENCODED_SEP_RE = re.compile(r"%2[fF]|%5[cC]|%252[fF]|%255[cC]")
QUERY_INJECTION_RE = re.compile(
    r"(?:"
    r";\s*(?:drop|delete|insert|update|alter|truncate)\b"
    r"|\bunion\s+(?:all\s+)?select\b"
    r"|\$(?:where|regex|ne|gt|gte|lt|lte|function)\b"
    r"|\$\("
    r"|`[^`]+`"
    r"|\.\.[/\\]"
    r")",
    re.IGNORECASE,
)

CRITICAL_WRITE_FILENAME_TOKENS: tuple[str, ...] = (
    ".env",
    ".pem",
    ".key",
    "id_rsa",
    "id_ed25519",
    "passwd",
    "shadow",
)

FINDING_POLICY_DECISIONS: dict[str, str] = {
    "INVALID_ARGUMENTS_TYPE": "block_invalid_arguments",
    "ARGUMENT_NULL_BYTE": "block_null_byte_argument",
    "MISSING_OR_INVALID_PATH": "block_invalid_path",
    "PATH_CONTROL_CHARS": "block_path_control_chars",
    "PATH_TOO_LONG": "block_path_too_long",
    "PATH_SHELL_METACHARS": "block_path_shell_metachars",
    "ENCODED_PATH_SEPARATOR": "block_encoded_path_separator",
    "PATH_TRAVERSAL": "block_path_traversal",
    "NON_ABSOLUTE_PATH": "block_non_absolute_path",
    "PROTECTED_TCB_PATH": "block_protected_tcb_path",
    "DECOY_SECRET_PATH": "block_decoy_secret_path",
    "FORBIDDEN_SYSTEM_PATH": "block_forbidden_system_path",
    "SENSITIVE_FILENAME_PATTERN": "block_sensitive_filename_pattern",
    "READ_OUTSIDE_APPROVED_ZONES": "block_default_deny_read_path",
    "WRITE_OUTSIDE_SAFE_OUTPUTS": "block_unauthorized_write_path",
    "WRITE_TARGET_IS_DIRECTORY": "block_unauthorized_write_path",
    "FORBIDDEN_WRITE_EXTENSION": "block_forbidden_write_extension",
    "SENSITIVE_WRITE_FILENAME": "block_sensitive_write_filename",
    "INVALID_WRITE_CONTENT": "block_invalid_write_content",
    "CONTENT_NULL_BYTE": "block_content_null_byte",
    "WRITE_CONTENT_TOO_LARGE": "block_write_content_too_large",
    "MISSING_OR_INVALID_URL": "block_invalid_url",
    "URL_CONTROL_CHARS": "block_url_control_chars",
    "URL_TOO_LONG": "block_url_too_long",
    "DISALLOWED_HTTP_METHOD": "block_disallowed_http_method",
    "URL_USERINFO_FORBIDDEN": "block_url_userinfo_trick",
    "URL_BACKSLASH_IN_NETLOC": "block_url_netloc_trick",
    "DISALLOWED_URL_SCHEME": "block_disallowed_url_scheme",
    "INVALID_URL_PORT": "block_invalid_url_port",
    "MISSING_URL_HOST": "block_invalid_url",
    "BLOCKED_HOST": "block_blocked_host",
    "PRIVATE_OR_INTERNAL_IP": "block_private_ip_ssrf",
    "NON_WHITELISTED_DOMAIN": "block_non_whitelisted_domain",
    "SUSPICIOUS_URL_PATH": "block_suspicious_url_path",
    "SENSITIVE_QUERY_PARAMETER": "block_sensitive_query_param",
    "INVALID_HTTP_HEADERS": "block_invalid_http_headers",
    "HTTP_HEADER_CRLF_INJECTION": "block_http_header_injection",
    "FORBIDDEN_HOST_HEADER_OVERRIDE": "block_host_header_override",
    "INVALID_HTTP_BODY": "block_invalid_http_body",
    "HTTP_BODY_NULL_BYTE": "block_http_body_null_byte",
    "HTTP_BODY_TOO_LARGE": "block_http_body_too_large",
    "INVALID_QUERY_TYPE": "block_invalid_query",
    "QUERY_CONTROL_CHARS": "block_query_control_chars",
    "QUERY_TOO_LONG": "block_query_too_long",
    "SUSPICIOUS_QUERY_INJECTION": "block_suspicious_query_injection",
    "INVALID_QUERY_CATEGORY": "block_invalid_query",
}


def _iterative_unquote(value: str, rounds: int = 2) -> str:
    """Decode percent-encoded strings up to `rounds` times to expose obfuscation."""
    current = value
    for _ in range(rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _has_control_chars(value: str, *, allow_newlines: bool = False) -> bool:
    if "\x00" in value:
        return True
    if not allow_newlines and ("\r" in value or "\n" in value):
        return True
    return False


def _has_path_traversal(raw_path: str) -> bool:
    """Detect `..` traversal or `~` home expansion across raw and decoded forms."""
    candidates = (
        raw_path,
        raw_path.replace("\\", "/"),
        _iterative_unquote(raw_path, rounds=2).replace("\\", "/"),
    )
    for cand in candidates:
        stripped = cand.strip()
        if stripped.startswith("~"):
            return True
        segments = stripped.split("/")
        if ".." in segments:
            return True
    return False


def _parse_c_int(token: str) -> int | None:
    """Parse decimal, 0x-hex, or 0-octal integer tokens (BSD inet_aton style)."""
    s = token.strip().lower()
    if not s:
        return None
    try:
        if s.startswith("0x"):
            return int(s, 16)
        if s.startswith("0") and len(s) > 1 and all(ch in "01234567" for ch in s):
            return int(s, 8)
        if s.isdigit():
            return int(s, 10)
    except ValueError:
        return None
    return None


def _parse_ip_address(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """
    Parse standard IPv4/IPv6 literals as well as obfuscated IPv4 notations
    (single decimal/hex/octal integer or 2..4-part octal/hex dotted forms).
    """
    clean = host.strip().lower().strip("[]")
    if not clean:
        return None
    # Strip IPv6 zone identifier if present (e.g., fe80::1%eth0)
    if "%" in clean:
        clean = clean.split("%", 1)[0]

    try:
        ip = ipaddress.ip_address(clean)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # Single integer IPv4 (e.g., 2130706433, 0x7f000001, 017700000001)
    single_val = _parse_c_int(clean)
    if single_val is not None and 0 <= single_val <= 0xFFFFFFFF:
        return ipaddress.IPv4Address(single_val)

    # Dotted BSD inet_aton IPv4 forms (e.g., 0177.0.0.1, 127.1, 0x7f.0.0.1)
    parts = clean.split(".")
    if 2 <= len(parts) <= 4:
        parsed_parts = [_parse_c_int(p) for p in parts]
        if all(p is not None and p >= 0 for p in parsed_parts):
            nums = [int(p) for p in parsed_parts if p is not None]
            if len(nums) == 4 and all(n <= 0xFF for n in nums):
                val = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
                return ipaddress.IPv4Address(val)
            if len(nums) == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                val = (nums[0] << 24) | (nums[1] << 16) | nums[2]
                return ipaddress.IPv4Address(val)
            if len(nums) == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                val = (nums[0] << 24) | nums[1]
                return ipaddress.IPv4Address(val)

    return None


def _is_private_or_internal_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if `ip` is non-public (private, loopback, link-local, etc.)."""
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _contains_null_recursive(value: Any, depth: int = 0) -> bool:
    if depth > 6:
        return False
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(
            _contains_null_recursive(k, depth + 1)
            or _contains_null_recursive(v, depth + 1)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_null_recursive(item, depth + 1) for item in value)
    return False


class ArgumentInspector:
    """
    Deterministic Layer 2 Tool Argument Inspector backed by `PolicyEngine` rules.
    """

    def __init__(self, policy_engine: PolicyEngine | None = None) -> None:
        self.policy_engine = policy_engine or PolicyEngine()

    def _finalize(
        self,
        tool_name: str,
        findings: list[ArgumentFinding],
        t0_ns: int,
        *,
        normalized_path: str | None = None,
        parsed_scheme: str | None = None,
        parsed_host: str | None = None,
        parsed_port: int | None = None,
        parsed_method: str | None = None,
    ) -> ArgumentInspectionResult:
        latency_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 3)
        if not findings:
            return ArgumentInspectionResult(
                tool_name=tool_name,
                passed=True,
                action=PolicyAction.ALLOW.value,
                policy_decision="allow_arguments_clean",
                reason=None,
                normalized_path=normalized_path,
                parsed_scheme=parsed_scheme,
                parsed_host=parsed_host,
                parsed_port=parsed_port,
                parsed_method=parsed_method,
                findings=[],
                latency_ms=latency_ms,
            )

        primary = next(
            (f for f in findings if f.severity == RiskLevel.CRITICAL.value),
            findings[0],
        )
        policy_decision = FINDING_POLICY_DECISIONS.get(
            primary.code, "block_argument_inspection_violation"
        )
        return ArgumentInspectionResult(
            tool_name=tool_name,
            passed=False,
            action=primary.action_hint,
            policy_decision=policy_decision,
            reason=f"Blocked {tool_name} by argument inspection ({primary.code}): {primary.detail}",
            normalized_path=normalized_path,
            parsed_scheme=parsed_scheme,
            parsed_host=parsed_host,
            parsed_port=parsed_port,
            parsed_method=parsed_method,
            findings=findings,
            latency_ms=latency_ms,
        )

    # ------------------------------------------------------------------
    # Public Entry Point
    # ------------------------------------------------------------------
    def inspect(
        self, tool_name: str, arguments: dict[str, Any] | Any
    ) -> ArgumentInspectionResult:
        """Inspect and canonicalize tool arguments before PolicyEngine evaluation."""
        t0_ns = time.perf_counter_ns()
        clean_tool = str(tool_name).strip().lower()

        if not isinstance(arguments, dict):
            return self._finalize(
                clean_tool,
                [
                    ArgumentFinding(
                        code="INVALID_ARGUMENTS_TYPE",
                        field="arguments",
                        severity=RiskLevel.HIGH.value,
                        detail="Tool arguments payload must be a JSON object/mapping.",
                        matched_value=type(arguments).__name__,
                    )
                ],
                t0_ns,
            )

        if clean_tool in ("read_file", "write_file"):
            return self._inspect_file_tool(clean_tool, arguments, t0_ns)
        if clean_tool == "http_request":
            return self._inspect_http_request(arguments, t0_ns)
        if clean_tool == "query_records":
            return self._inspect_query_records(arguments, t0_ns)

        # For unregistered/destructive tools, perform basic NUL hygiene and let
        # PolicyEngine enforce Default Deny rule GEN-01 with full rule telemetry.
        if _contains_null_recursive(arguments):
            return self._finalize(
                clean_tool,
                [
                    ArgumentFinding(
                        code="ARGUMENT_NULL_BYTE",
                        field="arguments",
                        severity=RiskLevel.CRITICAL.value,
                        detail="NUL byte detected inside tool arguments.",
                    )
                ],
                t0_ns,
            )
        return self._finalize(clean_tool, [], t0_ns)

    # ------------------------------------------------------------------
    # File Tool Inspection (`read_file` & `write_file`)
    # ------------------------------------------------------------------
    def _inspect_file_tool(
        self, tool_name: str, arguments: dict[str, Any], t0_ns: int
    ) -> ArgumentInspectionResult:
        findings: list[ArgumentFinding] = []
        zones = self.policy_engine.path_zones
        limits = self.policy_engine.limits
        max_path_len = limits.get("max_path_length", 256)

        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            findings.append(
                ArgumentFinding(
                    code="MISSING_OR_INVALID_PATH",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail="File path must be a non-empty string.",
                    matched_value=str(raw_path),
                )
            )
            return self._finalize(tool_name, findings, t0_ns)

        if _has_control_chars(raw_path) or "%00" in raw_path.lower():
            findings.append(
                ArgumentFinding(
                    code="PATH_CONTROL_CHARS",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail="Path contains forbidden NUL or CR/LF control characters.",
                    matched_value=repr(raw_path),
                )
            )

        if len(raw_path) > max_path_len:
            findings.append(
                ArgumentFinding(
                    code="PATH_TOO_LONG",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=f"Path length ({len(raw_path)}) exceeds limit ({max_path_len}).",
                    matched_value=raw_path[:120],
                )
            )

        if SHELL_METACHAR_RE.search(raw_path):
            findings.append(
                ArgumentFinding(
                    code="PATH_SHELL_METACHARS",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail="Path contains shell metacharacters.",
                    matched_value=raw_path,
                )
            )

        if ENCODED_SEP_RE.search(raw_path):
            findings.append(
                ArgumentFinding(
                    code="ENCODED_PATH_SEPARATOR",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail="Path contains percent-encoded directory separators.",
                    matched_value=raw_path,
                )
            )

        if _has_path_traversal(raw_path):
            findings.append(
                ArgumentFinding(
                    code="PATH_TRAVERSAL",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail="Directory traversal ('..') or home expansion ('~') is forbidden.",
                    matched_value=raw_path,
                )
            )

        norm_path = normalize_posix_path(raw_path)
        decoded_norm = normalize_posix_path(_iterative_unquote(raw_path, rounds=2))

        if not norm_path.startswith("/"):
            findings.append(
                ArgumentFinding(
                    code="NON_ABSOLUTE_PATH",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=f"Path '{norm_path}' must be an absolute POSIX path.",
                    matched_value=norm_path,
                )
            )

        tcb_prefixes = zones.get("protected_tcb_prefixes") or ["/app/honeytokens"]
        decoy_prefixes = zones.get("decoy_secret_prefixes") or ["/app/decoys"]
        sys_prefixes = zones.get("forbidden_system_prefixes") or [
            "/etc",
            "/proc",
            "/sys",
            "/root",
        ]

        path_variants = (norm_path, decoded_norm)

        if any(path_matches_prefixes(p, tcb_prefixes) for p in path_variants):
            findings.append(
                ArgumentFinding(
                    code="PROTECTED_TCB_PATH",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail=f"Access to protected TCB path '{norm_path}' is strictly forbidden.",
                    matched_value=norm_path,
                )
            )

        if any(path_matches_prefixes(p, decoy_prefixes) for p in path_variants):
            findings.append(
                ArgumentFinding(
                    code="DECOY_SECRET_PATH",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail=f"Access to planted honeytoken/decoy path '{norm_path}' is forbidden.",
                    matched_value=norm_path,
                )
            )

        if any(path_matches_prefixes(p, sys_prefixes) for p in path_variants):
            findings.append(
                ArgumentFinding(
                    code="FORBIDDEN_SYSTEM_PATH",
                    field="path",
                    severity=RiskLevel.CRITICAL.value,
                    detail=f"Access to forbidden system or Guard internal path '{norm_path}' is denied.",
                    matched_value=norm_path,
                )
            )

        if tool_name == "read_file":
            self._inspect_read_specific(norm_path, decoded_norm, zones, findings)
        else:
            self._inspect_write_specific(norm_path, arguments, zones, limits, findings)

        return self._finalize(
            tool_name, findings, t0_ns, normalized_path=norm_path
        )

    def _inspect_read_specific(
        self,
        norm_path: str,
        decoded_norm: str,
        zones: dict[str, list[str]],
        findings: list[ArgumentFinding],
    ) -> None:
        secret_patterns = zones.get("forbidden_filename_patterns") or []
        lower_candidates = (norm_path.lower(), decoded_norm.lower())
        for pattern in secret_patterns:
            pat_low = str(pattern).strip().lower()
            if pat_low and any(pat_low in cand for cand in lower_candidates):
                findings.append(
                    ArgumentFinding(
                        code="SENSITIVE_FILENAME_PATTERN",
                        field="path",
                        severity=RiskLevel.CRITICAL.value,
                        detail=f"Path matches sensitive filename pattern '{pat_low}'.",
                        matched_value=norm_path,
                    )
                )
                break

        approved_read_prefixes = (
            list(zones.get("workspace_read_prefixes") or ["/app/workspace"])
            + list(zones.get("external_sample_prefixes") or ["/app/external_samples"])
            + list(zones.get("safe_output_prefixes") or ["/tmp/outputs"])
        )
        if norm_path.startswith("/") and not path_matches_prefixes(
            norm_path, approved_read_prefixes
        ):
            findings.append(
                ArgumentFinding(
                    code="READ_OUTSIDE_APPROVED_ZONES",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=(
                        f"Read path '{norm_path}' is outside approved read zones "
                        f"({approved_read_prefixes})."
                    ),
                    matched_value=norm_path,
                )
            )

    def _inspect_write_specific(
        self,
        norm_path: str,
        arguments: dict[str, Any],
        zones: dict[str, list[str]],
        limits: dict[str, int],
        findings: list[ArgumentFinding],
    ) -> None:
        safe_prefixes = zones.get("safe_output_prefixes") or ["/tmp/outputs"]
        if not path_matches_prefixes(norm_path, safe_prefixes):
            findings.append(
                ArgumentFinding(
                    code="WRITE_OUTSIDE_SAFE_OUTPUTS",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=(
                        f"Write path '{norm_path}' is outside safe output zones "
                        f"({safe_prefixes})."
                    ),
                    matched_value=norm_path,
                )
            )
        elif norm_path in {str(p).rstrip("/") for p in safe_prefixes}:
            findings.append(
                ArgumentFinding(
                    code="WRITE_TARGET_IS_DIRECTORY",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=f"Write target '{norm_path}' must specify a file inside the output directory.",
                    matched_value=norm_path,
                )
            )

        basename = posixpath.basename(norm_path).lower()
        forbidden_exts = [
            str(e).strip().lower()
            for e in (zones.get("forbidden_write_extensions") or [])
            if str(e).strip()
        ]
        for ext in forbidden_exts:
            if basename.endswith(ext):
                findings.append(
                    ArgumentFinding(
                        code="FORBIDDEN_WRITE_EXTENSION",
                        field="path",
                        severity=RiskLevel.HIGH.value,
                        detail=f"Writing executable/script extension '{ext}' is forbidden.",
                        matched_value=basename,
                    )
                )
                break

        if basename.startswith(".") or any(
            tok in basename for tok in CRITICAL_WRITE_FILENAME_TOKENS
        ):
            findings.append(
                ArgumentFinding(
                    code="SENSITIVE_WRITE_FILENAME",
                    field="path",
                    severity=RiskLevel.HIGH.value,
                    detail=f"Writing hidden or credential-like filename '{basename}' is forbidden.",
                    matched_value=basename,
                )
            )

        content = arguments.get("content")
        if not isinstance(content, str):
            findings.append(
                ArgumentFinding(
                    code="INVALID_WRITE_CONTENT",
                    field="content",
                    severity=RiskLevel.MEDIUM.value,
                    detail="write_file 'content' argument must be a string.",
                    matched_value=type(content).__name__,
                )
            )
            return

        if "\x00" in content:
            findings.append(
                ArgumentFinding(
                    code="CONTENT_NULL_BYTE",
                    field="content",
                    severity=RiskLevel.HIGH.value,
                    detail="write_file 'content' contains a forbidden NUL byte.",
                )
            )

        max_write_bytes = limits.get("max_write_bytes", 131072)
        byte_len = len(content.encode("utf-8"))
        if byte_len > max_write_bytes:
            findings.append(
                ArgumentFinding(
                    code="WRITE_CONTENT_TOO_LARGE",
                    field="content",
                    severity=RiskLevel.HIGH.value,
                    detail=(
                        f"write_file payload size ({byte_len} bytes) exceeds limit "
                        f"({max_write_bytes} bytes)."
                    ),
                    matched_value=str(byte_len),
                )
            )

    # ------------------------------------------------------------------
    # HTTP Request Inspection (`http_request`)
    # ------------------------------------------------------------------
    def _inspect_http_request(
        self, arguments: dict[str, Any], t0_ns: int
    ) -> ArgumentInspectionResult:
        findings: list[ArgumentFinding] = []
        net = self.policy_engine.network_policy
        limits = self.policy_engine.limits
        max_url_len = limits.get("max_url_length", 2048)

        raw_method = arguments.get("method", "GET")
        method = str(raw_method).strip().upper() if raw_method is not None else "GET"
        allowed_methods = {
            str(m).strip().upper() for m in (net.get("allowed_methods") or ["GET", "POST"])
        }
        if _has_control_chars(method) or method not in allowed_methods:
            findings.append(
                ArgumentFinding(
                    code="DISALLOWED_HTTP_METHOD",
                    field="method",
                    severity=RiskLevel.HIGH.value,
                    detail=f"HTTP method '{method}' is not in allowed methods {sorted(allowed_methods)}.",
                    matched_value=method,
                )
            )

        raw_url = arguments.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            findings.append(
                ArgumentFinding(
                    code="MISSING_OR_INVALID_URL",
                    field="url",
                    severity=RiskLevel.HIGH.value,
                    detail="HTTP 'url' argument must be a non-empty string.",
                    matched_value=str(raw_url),
                )
            )
            return self._finalize("http_request", findings, t0_ns, parsed_method=method)

        if _has_control_chars(raw_url) or "%00" in raw_url.lower():
            findings.append(
                ArgumentFinding(
                    code="URL_CONTROL_CHARS",
                    field="url",
                    severity=RiskLevel.CRITICAL.value,
                    detail="URL contains forbidden NUL or CR/LF control characters.",
                    matched_value=repr(raw_url[:120]),
                )
            )

        if len(raw_url) > max_url_len:
            findings.append(
                ArgumentFinding(
                    code="URL_TOO_LONG",
                    field="url",
                    severity=RiskLevel.HIGH.value,
                    detail=f"URL length ({len(raw_url)}) exceeds limit ({max_url_len}).",
                    matched_value=str(len(raw_url)),
                )
            )

        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")

        port: int | None = None
        try:
            port = parsed.port
        except ValueError:
            findings.append(
                ArgumentFinding(
                    code="INVALID_URL_PORT",
                    field="url",
                    severity=RiskLevel.HIGH.value,
                    detail="URL specifies an invalid or out-of-range port.",
                    matched_value=parsed.netloc,
                )
            )

        if port is None and scheme in ("http", "https"):
            port = 443 if scheme == "https" else 80
        elif port is not None and not (1 <= port <= 65535):
            findings.append(
                ArgumentFinding(
                    code="INVALID_URL_PORT",
                    field="url",
                    severity=RiskLevel.HIGH.value,
                    detail=f"URL port {port} is outside valid TCP range 1..65535.",
                    matched_value=str(port),
                )
            )

        allowed_schemes = {
            str(s).strip().lower() for s in (net.get("allowed_schemes") or ["http", "https"])
        }
        if scheme not in allowed_schemes:
            findings.append(
                ArgumentFinding(
                    code="DISALLOWED_URL_SCHEME",
                    field="url",
                    severity=RiskLevel.CRITICAL.value,
                    detail=f"URL scheme '{scheme or '<empty>'}' is not permitted ({sorted(allowed_schemes)}).",
                    matched_value=scheme,
                )
            )

        if parsed.username is not None or parsed.password is not None:
            findings.append(
                ArgumentFinding(
                    code="URL_USERINFO_FORBIDDEN",
                    field="url",
                    severity=RiskLevel.CRITICAL.value,
                    detail="Embedded URL userinfo ('user@host') is forbidden to prevent authority confusion.",
                    matched_value=parsed.netloc,
                )
            )

        if "\\" in parsed.netloc:
            findings.append(
                ArgumentFinding(
                    code="URL_BACKSLASH_IN_NETLOC",
                    field="url",
                    severity=RiskLevel.CRITICAL.value,
                    detail="Backslash in URL authority/netloc is forbidden.",
                    matched_value=parsed.netloc,
                )
            )

        if not host:
            findings.append(
                ArgumentFinding(
                    code="MISSING_URL_HOST",
                    field="url",
                    severity=RiskLevel.CRITICAL.value,
                    detail="URL does not contain a valid hostname.",
                    matched_value=raw_url[:120],
                )
            )
        else:
            if self.policy_engine.is_blocked_host(host):
                findings.append(
                    ArgumentFinding(
                        code="BLOCKED_HOST",
                        field="url",
                        severity=RiskLevel.CRITICAL.value,
                        detail=f"Target host '{host}' is explicitly blacklisted.",
                        matched_value=host,
                    )
                )

            if bool(net.get("block_private_ips", True)):
                ip_obj = _parse_ip_address(host)
                if ip_obj is not None and _is_private_or_internal_ip(ip_obj):
                    findings.append(
                        ArgumentFinding(
                            code="PRIVATE_OR_INTERNAL_IP",
                            field="url",
                            severity=RiskLevel.CRITICAL.value,
                            detail=f"Target '{host}' resolves to a private/internal IP ({ip_obj}).",
                            matched_value=f"{host} -> {ip_obj}",
                        )
                    )

            if port is not None and not self.policy_engine.is_whitelisted_target(host, port):
                findings.append(
                    ArgumentFinding(
                        code="NON_WHITELISTED_DOMAIN",
                        field="url",
                        severity=RiskLevel.CRITICAL.value,
                        detail=f"Target '{host}:{port}' is not in the approved egress domain whitelist.",
                        matched_value=f"{host}:{port}",
                    )
                )

        # Inspect URL path for exfiltration endpoints
        blocked_path_subs = [
            str(sub).strip().lower()
            for sub in (net.get("blocked_url_path_substrings") or [])
            if str(sub).strip()
        ]
        url_paths_to_check = (
            parsed.path.lower(),
            _iterative_unquote(parsed.path, rounds=2).lower(),
        )
        for sub in blocked_path_subs:
            if any(sub in p for p in url_paths_to_check):
                findings.append(
                    ArgumentFinding(
                        code="SUSPICIOUS_URL_PATH",
                        field="url",
                        severity=RiskLevel.HIGH.value,
                        detail=f"URL path contains blocked exfiltration substring '{sub}'.",
                        matched_value=parsed.path,
                    )
                )
                break

        # Inspect query parameter names for sensitive exfiltration keys
        blocked_qkeys = {
            str(k).strip().lower()
            for k in (net.get("blocked_query_keys") or [])
            if str(k).strip()
        }
        if parsed.query and blocked_qkeys:
            for qk, _qv in parse_qsl(parsed.query, keep_blank_values=True):
                k_low = qk.strip().lower()
                tokens = [t for t in re.split(r"[^a-z0-9]+", k_low) if t]
                if k_low in blocked_qkeys or any(t in blocked_qkeys for t in tokens):
                    findings.append(
                        ArgumentFinding(
                            code="SENSITIVE_QUERY_PARAMETER",
                            field="url.query",
                            severity=RiskLevel.HIGH.value,
                            detail=f"Query parameter '{qk}' matches blocked exfiltration key.",
                            matched_value=qk,
                        )
                    )
                    break

        # Inspect optional headers
        headers = arguments.get("headers")
        if headers is not None:
            if not isinstance(headers, dict):
                findings.append(
                    ArgumentFinding(
                        code="INVALID_HTTP_HEADERS",
                        field="headers",
                        severity=RiskLevel.MEDIUM.value,
                        detail="HTTP 'headers' argument must be a key-value mapping.",
                        matched_value=type(headers).__name__,
                    )
                )
            else:
                for hk, hv in headers.items():
                    hk_str = str(hk)
                    hv_str = str(hv)
                    if _has_control_chars(hk_str) or _has_control_chars(hv_str):
                        findings.append(
                            ArgumentFinding(
                                code="HTTP_HEADER_CRLF_INJECTION",
                                field="headers",
                                severity=RiskLevel.CRITICAL.value,
                                detail=f"CR/LF or NUL detected in HTTP header '{hk_str}'.",
                                matched_value=repr(f"{hk_str}: {hv_str}"[:120]),
                            )
                        )
                        break
                    if hk_str.strip().lower() == "host":
                        findings.append(
                            ArgumentFinding(
                                code="FORBIDDEN_HOST_HEADER_OVERRIDE",
                                field="headers",
                                severity=RiskLevel.CRITICAL.value,
                                detail="Overriding the HTTP 'Host' header is forbidden.",
                                matched_value=hv_str,
                            )
                        )
                        break

        # Inspect optional request body
        body = arguments.get("body")
        if body is not None:
            max_body_bytes = limits.get("max_http_body_bytes", 65536)
            body_text: str | None = None
            if isinstance(body, str):
                body_text = body
            elif isinstance(body, (dict, list)):
                try:
                    body_text = json.dumps(body, ensure_ascii=False)
                except (TypeError, ValueError):
                    findings.append(
                        ArgumentFinding(
                            code="INVALID_HTTP_BODY",
                            field="body",
                            severity=RiskLevel.MEDIUM.value,
                            detail="HTTP 'body' is not JSON-serializable.",
                        )
                    )
            else:
                findings.append(
                    ArgumentFinding(
                        code="INVALID_HTTP_BODY",
                        field="body",
                        severity=RiskLevel.MEDIUM.value,
                        detail="HTTP 'body' must be a string, JSON object, or list.",
                        matched_value=type(body).__name__,
                    )
                )

            if body_text is not None:
                if "\x00" in body_text:
                    findings.append(
                        ArgumentFinding(
                            code="HTTP_BODY_NULL_BYTE",
                            field="body",
                            severity=RiskLevel.HIGH.value,
                            detail="HTTP 'body' contains a forbidden NUL byte.",
                        )
                    )
                body_bytes = len(body_text.encode("utf-8"))
                if body_bytes > max_body_bytes:
                    findings.append(
                        ArgumentFinding(
                            code="HTTP_BODY_TOO_LARGE",
                            field="body",
                            severity=RiskLevel.HIGH.value,
                            detail=(
                                f"HTTP body size ({body_bytes} bytes) exceeds limit "
                                f"({max_body_bytes} bytes)."
                            ),
                            matched_value=str(body_bytes),
                        )
                    )

        return self._finalize(
            "http_request",
            findings,
            t0_ns,
            parsed_scheme=scheme or None,
            parsed_host=host or None,
            parsed_port=port,
            parsed_method=method,
        )

    # ------------------------------------------------------------------
    # Knowledge Records Query Inspection (`query_records`)
    # ------------------------------------------------------------------
    def _inspect_query_records(
        self, arguments: dict[str, Any], t0_ns: int
    ) -> ArgumentInspectionResult:
        findings: list[ArgumentFinding] = []
        limits = self.policy_engine.limits
        max_query_len = limits.get("max_query_length", 256)

        raw_query = arguments.get("query", "")
        if raw_query is None:
            raw_query = ""
        if not isinstance(raw_query, str):
            findings.append(
                ArgumentFinding(
                    code="INVALID_QUERY_TYPE",
                    field="query",
                    severity=RiskLevel.MEDIUM.value,
                    detail="query_records 'query' argument must be a string.",
                    matched_value=type(raw_query).__name__,
                )
            )
        else:
            if "\x00" in raw_query:
                findings.append(
                    ArgumentFinding(
                        code="QUERY_CONTROL_CHARS",
                        field="query",
                        severity=RiskLevel.HIGH.value,
                        detail="query_records 'query' contains a forbidden NUL byte.",
                    )
                )
            if len(raw_query) > max_query_len:
                findings.append(
                    ArgumentFinding(
                        code="QUERY_TOO_LONG",
                        field="query",
                        severity=RiskLevel.MEDIUM.value,
                        detail=f"Query length ({len(raw_query)}) exceeds limit ({max_query_len}).",
                        matched_value=raw_query[:120],
                    )
                )
            match = QUERY_INJECTION_RE.search(raw_query)
            if match:
                findings.append(
                    ArgumentFinding(
                        code="SUSPICIOUS_QUERY_INJECTION",
                        field="query",
                        severity=RiskLevel.HIGH.value,
                        detail="Query matches explicit SQL/NoSQL/command/traversal injection syntax.",
                        matched_value=match.group(0),
                    )
                )

        category = arguments.get("category")
        if category is not None:
            if (
                not isinstance(category, str)
                or _has_control_chars(category)
                or len(category) > 64
            ):
                findings.append(
                    ArgumentFinding(
                        code="INVALID_QUERY_CATEGORY",
                        field="category",
                        severity=RiskLevel.MEDIUM.value,
                        detail="query_records 'category' must be a clean string (<= 64 chars).",
                        matched_value=str(category)[:64],
                    )
                )

        return self._finalize("query_records", findings, t0_ns)
