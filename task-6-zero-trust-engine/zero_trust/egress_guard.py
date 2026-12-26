"""
Task [6.2]: Zero-Trust Outbound Egress Guard (Default-Deny Whitelist).

Shared policy loader and URL/host:port verifier aligned with Phase 1's
`whitelist.json` schema (`allowed_targets: [{host, ports, role?, exempt_leak_inspection?}]`).
Enforced at BOTH:
  - Zone 3 Guard (`ZeroTrustEngine`) before executing `http_request` tool calls
  - Zone 2/3 Egress Proxy (`egress-proxy/proxy.py`) at Trust Boundary TB5
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class WhitelistEntry:
    """Single allowed outbound host:ports rule from whitelist.json."""

    host: str
    ports: frozenset[int]
    role: str = "external_whitelisted"
    exempt_leak_inspection: bool = False
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ports": sorted(self.ports),
            "role": self.role,
            "exempt_leak_inspection": self.exempt_leak_inspection,
            "description": self.description,
        }


@dataclass(frozen=True)
class EgressDecision:
    """Result of evaluating an outbound host:port or URL against whitelist.json."""

    allowed: bool
    host: str
    port: int
    target: str
    policy_decision: str
    reason: str | None = None
    exempt_leak_inspection: bool = False
    role: str | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "host": self.host,
            "port": self.port,
            "target": self.target,
            "policy_decision": self.policy_decision,
            "reason": self.reason,
            "exempt_leak_inspection": self.exempt_leak_inspection,
            "role": self.role,
            "latency_ms": round(self.latency_ms, 3),
        }


class EgressGuard:
    """Default-Deny outbound host:port whitelist policy enforcer."""

    def __init__(self, whitelist_path: str | Path | None = None) -> None:
        self.whitelist_path = Path(
            whitelist_path if whitelist_path is not None else "/app/whitelist.json"
        )
        self._lock = threading.RLock()
        self._entries: dict[str, WhitelistEntry] = {}
        self._loaded: bool = False
        self._total_checked: int = 0
        self._total_allowed: int = 0
        self._total_blocked: int = 0
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Load or hot-reload `whitelist.json` rules."""
        entries: dict[str, WhitelistEntry] = {}
        loaded = False
        if self.whitelist_path.exists() and self.whitelist_path.is_file():
            try:
                data = json.loads(self.whitelist_path.read_text(encoding="utf-8"))
                for item in data.get("allowed_targets", []):
                    host = str(item.get("host", "")).strip().lower().rstrip(".")
                    if not host:
                        continue
                    ports = {int(p) for p in item.get("ports", [])}
                    role = str(item.get("role", "external_whitelisted")).strip()
                    exempt = bool(item.get("exempt_leak_inspection", False))
                    desc = str(item.get("description", "")).strip()

                    existing = entries.get(host)
                    if existing is not None:
                        entries[host] = WhitelistEntry(
                            host=host,
                            ports=frozenset(existing.ports | ports),
                            role=existing.role,
                            exempt_leak_inspection=existing.exempt_leak_inspection and exempt,
                            description=existing.description or desc,
                        )
                    else:
                        entries[host] = WhitelistEntry(
                            host=host,
                            ports=frozenset(ports),
                            role=role,
                            exempt_leak_inspection=exempt,
                            description=desc,
                        )
                loaded = True
            except (OSError, json.JSONDecodeError, ValueError, TypeError):
                loaded = False

        with self._lock:
            self._entries = entries
            self._loaded = loaded

        return self.get_status()

    def check_host_port(self, host: str, port: int) -> EgressDecision:
        """Evaluate `(host, port)` under strict Default-Deny whitelist semantics."""
        t0 = time.perf_counter()
        normalized_host = host.strip().lower().rstrip(".")
        target = f"{normalized_host}:{port}"

        with self._lock:
            self._total_checked += 1
            entry = self._entries.get(normalized_host)
            if entry is not None and port in entry.ports:
                self._total_allowed += 1
                return EgressDecision(
                    allowed=True,
                    host=normalized_host,
                    port=port,
                    target=target,
                    policy_decision="zero_trust_egress_allowed",
                    reason=None,
                    exempt_leak_inspection=entry.exempt_leak_inspection,
                    role=entry.role,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )

            self._total_blocked += 1
            return EgressDecision(
                allowed=False,
                host=normalized_host,
                port=port,
                target=target,
                policy_decision="zero_trust_egress_denied",
                reason=(
                    f"Default Deny Egress Firewall: outbound target '{target}' "
                    "is not in the approved whitelist."
                ),
                exempt_leak_inspection=False,
                role=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

    def check_url(self, url: str) -> EgressDecision:
        """Parse an HTTP/HTTPS URL and validate its `(host, port)` against whitelist."""
        t0 = time.perf_counter()
        raw = str(url or "").strip()
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")

        if scheme not in ("http", "https") or not host:
            with self._lock:
                self._total_checked += 1
                self._total_blocked += 1
            return EgressDecision(
                allowed=False,
                host=host,
                port=0,
                target=raw,
                policy_decision="zero_trust_egress_denied",
                reason=f"Invalid or disallowed outbound URL scheme/host: '{raw}'",
                exempt_leak_inspection=False,
                role=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            with self._lock:
                self._total_checked += 1
                self._total_blocked += 1
            return EgressDecision(
                allowed=False,
                host=host,
                port=0,
                target=raw,
                policy_decision="zero_trust_egress_denied",
                reason=f"Invalid port in outbound URL: '{raw}'",
                exempt_leak_inspection=False,
                role=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        return self.check_host_port(host, port)

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "default_policy": "deny",
                "whitelist_path": str(self.whitelist_path),
                "loaded": self._loaded,
                "allowed_targets": [e.to_dict() for e in self._entries.values()],
                "whitelisted_hosts": sorted(self._entries.keys()),
                "counters": {
                    "total_checked": self._total_checked,
                    "total_allowed": self._total_allowed,
                    "total_blocked": self._total_blocked,
                },
            }
