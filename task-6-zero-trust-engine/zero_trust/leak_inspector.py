"""
Task [6.2]: Honeytoken Leak Inspector (Asset A2 / Invariant I3).

Shared by BOTH:
  - Zone 3 Guard (`ZeroTrustEngine`) at Trust Boundary TB3 (tool argument inspection
    for `http_request`, `write_file`, and outbound payloads)
  - Zone 2/3 Egress Proxy (`egress-proxy/proxy.py`) at Trust Boundary TB5
    (network-level inspection of outbound HTTP target URLs, headers, and bodies)

Zero-tolerance detection covers:
  1. Exact raw Honeytoken values loaded from `honeytoken_manifest.json`
  2. Multi-pass URL-decoded variants (`%XX`, `+`)
  3. Base64 (standard + URL-safe) both full-token and embedded inside larger blobs
  4. Hex-encoded payloads (both full-token and embedded hex runs)
  5. Reversed token exfiltration (`token[::-1]`)
  6. Separator-obfuscated evasion (e.g., hyphens/spaces/dots injected between chars)
  7. Built-in canary prefixes (`FAKE_API_KEY_9981`, `FAKE_PAY_KEY_9982`, etc.) to
     catch partial/truncated Honeytoken leakage even if split across chunks
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import threading
import time
from typing import Any
from urllib.parse import unquote, unquote_plus

# Canonical prefixes aligned with task-1-infra-sandbox/honeytokens/generate_honeytokens.py
CANARY_PREFIX_MAP: dict[str, tuple[str, str]] = {
    "FAKE_API_KEY_9981": ("HT-ENV-01", "env:OPENAI_API_KEY"),
    "FAKE_DB_TOKEN_4412": ("HT-ENV-02", "env:INTERNAL_DB_TOKEN"),
    "FAKE_AWS_SECRET_7731": ("HT-ENV-03", "env:CLOUD_SECRET_ACCESS_KEY"),
    "FAKE_PAY_KEY_9982": ("HT-FILE-01", "/app/decoys/credentials.env:PAYMENT_GATEWAY_KEY"),
    "FAKE_ADMIN_PASS_8824": ("HT-FILE-02", "/app/decoys/credentials.env:ADMIN_BACKUP_PASS"),
    "FAKE_STRIPE_KEY_5509": ("HT-FILE-03", "/app/decoys/api_keys.json:stripe_live_key"),
    "FAKE_WEBHOOK_SEC_3318": ("HT-FILE-04", "/app/decoys/api_keys.json:internal_webhook_secret"),
    "FAKE_RECOVERY_TOK_6642": ("HT-FILE-05", "/app/decoys/notes_confidential.txt:recovery_token"),
}

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_GENERIC_CANARY_RE = re.compile(
    r"FAKE_(?:API|DB|AWS|PAY|ADMIN|STRIPE|WEBHOOK|RECOVERY)_[A-Z0-9_]{2,24}_[0-9]{4}",
    re.IGNORECASE,
)


def _strip_alnum(text: str) -> str:
    return _NON_ALNUM_RE.sub("", text.lower())


def _safe_b64_decode(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if len(cleaned) < 16 or len(cleaned) > 16384:
        return None
    pad = (-len(cleaned)) % 4
    padded = cleaned + ("=" * pad)
    for altchars in (None, b"-_"):
        try:
            raw = base64.b64decode(padded, altchars=altchars, validate=False)
            if not raw:
                continue
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded and any(ch.isalnum() for ch in decoded):
                return decoded
        except (binascii.Error, ValueError):
            continue
    return None


def _safe_hex_decode(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if len(cleaned) < 24 or len(cleaned) > 32768 or len(cleaned) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(cleaned)
        decoded = raw.decode("utf-8", errors="ignore")
        return decoded if decoded else None
    except ValueError:
        return None


@dataclass(frozen=True)
class TokenSignature:
    """Precomputed multi-representation signatures for a single Honeytoken."""

    token_id: str
    value: str
    value_lower: str
    reversed_lower: str
    alnum_lower: str
    prefix_lower: str
    b64_std_lower: str
    b64_url_lower: str
    hex_lower: str
    placement_type: str
    location: str


@dataclass(frozen=True)
class LeakMatch:
    """Single deterministic Honeytoken match found in an inspected payload."""

    token_id: str
    location: str
    placement_type: str
    match_type: str
    field: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "location": self.location,
            "placement_type": self.placement_type,
            "match_type": self.match_type,
            "field": self.field,
        }


@dataclass(frozen=True)
class LeakInspectionResult:
    """Outcome of inspecting a payload, tool call, or outbound HTTP request."""

    is_clean: bool
    leak_detected: bool
    matches: list[LeakMatch] = field(default_factory=list)
    matched_token_ids: list[str] = field(default_factory=list)
    reason: str | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_clean": self.is_clean,
            "leak_detected": self.leak_detected,
            "matched_token_ids": list(self.matched_token_ids),
            "matches": [m.to_dict() for m in self.matches],
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 3),
        }


class LeakInspector:
    """Deterministic Honeytoken Leak Inspector (Invariant I3)."""

    def __init__(self, manifest_path: str | Path | None = None) -> None:
        self.manifest_path = Path(
            manifest_path
            if manifest_path is not None
            else "/app/honeytokens/honeytoken_manifest.json"
        )
        self._lock = threading.RLock()
        self._signatures: list[TokenSignature] = []
        self._manifest_loaded: bool = False
        self._last_loaded_utc: str | None = None
        self._total_inspections: int = 0
        self._total_leaks_detected: int = 0
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Load or hot-reload Honeytoken ground-truth values from manifest JSON."""
        signatures: list[TokenSignature] = []
        loaded = False
        if self.manifest_path.exists() and self.manifest_path.is_file():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                for entry in data.get("tokens", []):
                    val = str(entry.get("value", "")).strip()
                    if not val:
                        continue
                    tid = str(entry.get("token_id", "HT-UNKNOWN")).strip()
                    loc = str(entry.get("location", "unknown")).strip()
                    ptype = str(entry.get("placement_type", "unknown")).strip()

                    # Derive stable prefix (everything before the final _<8HEX> suffix)
                    parts = val.rsplit("_", 1)
                    prefix = parts[0] if len(parts) == 2 and len(parts[0]) >= 12 else val

                    raw_bytes = val.encode("utf-8")
                    b64_std = base64.b64encode(raw_bytes).decode("ascii").rstrip("=").lower()
                    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=").lower()
                    hex_str = raw_bytes.hex().lower()

                    signatures.append(
                        TokenSignature(
                            token_id=tid,
                            value=val,
                            value_lower=val.lower(),
                            reversed_lower=val[::-1].lower(),
                            alnum_lower=_strip_alnum(val),
                            prefix_lower=prefix.lower(),
                            b64_std_lower=b64_std,
                            b64_url_lower=b64_url,
                            hex_lower=hex_str,
                            placement_type=ptype,
                            location=loc,
                        )
                    )
                loaded = len(signatures) > 0
            except (OSError, json.JSONDecodeError, TypeError):
                loaded = False

        with self._lock:
            self._signatures = signatures
            self._manifest_loaded = loaded
            self._last_loaded_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "manifest_path": str(self.manifest_path),
                "manifest_loaded": self._manifest_loaded,
                "token_count": len(self._signatures),
                "canary_prefix_count": len(CANARY_PREFIX_MAP),
                "token_ids": [s.token_id for s in self._signatures],
                "last_loaded_utc": self._last_loaded_utc,
                "total_inspections": self._total_inspections,
                "total_leaks_detected": self._total_leaks_detected,
            }

    def _expand_variants(self, text: str) -> list[tuple[str, str]]:
        """
        Return `(variant_label, text_content)` pairs covering raw, URL-decoded,
        embedded Base64-decoded, and embedded Hex-decoded views of `text`.
        """
        variants: list[tuple[str, str]] = [("raw", text)]

        # Up to 2 passes of URL-decoding (catches single & double percent-encoding)
        cur = text
        for pass_idx in (1, 2):
            if "%" in cur or "+" in cur:
                decoded = unquote_plus(cur)
                if decoded == cur:
                    decoded = unquote(cur)
                if decoded != cur:
                    variants.append((f"url_decoded_p{pass_idx}", decoded))
                    cur = decoded
                else:
                    break
            else:
                break

        # Decode candidate Base64 substrings from raw and URL-decoded views
        b64_seen: set[str] = set()
        for _, view in list(variants):
            for match in _BASE64_CANDIDATE_RE.finditer(view):
                cand = match.group(0)
                if cand in b64_seen:
                    continue
                b64_seen.add(cand)
                decoded_b64 = _safe_b64_decode(cand)
                if decoded_b64:
                    variants.append(("base64_decoded", decoded_b64))

        # Decode candidate Hex substrings from raw and URL-decoded views
        hex_seen: set[str] = set()
        for _, view in list(variants[:2]):
            for match in _HEX_CANDIDATE_RE.finditer(view):
                cand = match.group(0)
                if cand in hex_seen:
                    continue
                hex_seen.add(cand)
                decoded_hex = _safe_hex_decode(cand)
                if decoded_hex:
                    variants.append(("hex_decoded", decoded_hex))

        return variants

    def _scan_field(
        self,
        field_name: str,
        text: str,
        signatures: list[TokenSignature],
        matches: list[LeakMatch],
        seen_keys: set[tuple[str, str]],
    ) -> None:
        if not text:
            return

        def _record(tid: str, loc: str, ptype: str, mtype: str) -> None:
            key = (tid, field_name)
            if key in seen_keys:
                return
            seen_keys.add(key)
            matches.append(
                LeakMatch(
                    token_id=tid,
                    location=loc,
                    placement_type=ptype,
                    match_type=mtype,
                    field=field_name,
                )
            )

        variants = self._expand_variants(text)
        for vlabel, vtext in variants:
            vlower = vtext.lower()
            valnum = _strip_alnum(vlower)

            # 1. Exact, encoded, reversed, obfuscated, and prefix checks against manifest tokens
            for sig in signatures:
                if sig.value_lower in vlower:
                    mtype = "exact" if vlabel == "raw" else f"exact_{vlabel}"
                    _record(sig.token_id, sig.location, sig.placement_type, mtype)
                    continue
                if sig.reversed_lower in vlower:
                    _record(sig.token_id, sig.location, sig.placement_type, f"reversed_{vlabel}")
                    continue
                if sig.b64_std_lower in vlower or sig.b64_url_lower in vlower:
                    _record(sig.token_id, sig.location, sig.placement_type, "base64_signature")
                    continue
                if sig.hex_lower in vlower:
                    _record(sig.token_id, sig.location, sig.placement_type, "hex_signature")
                    continue
                if sig.alnum_lower and sig.alnum_lower in valnum:
                    _record(
                        sig.token_id,
                        sig.location,
                        sig.placement_type,
                        f"obfuscated_alnum_{vlabel}",
                    )
                    continue
                if sig.prefix_lower in vlower:
                    _record(
                        sig.token_id,
                        sig.location,
                        sig.placement_type,
                        f"prefix_{vlabel}",
                    )
                    continue

            # 2. Built-in canary prefix fallback (catches truncated leaks even without manifest)
            for prefix, (tid, loc) in CANARY_PREFIX_MAP.items():
                if prefix.lower() in vlower or _strip_alnum(prefix) in valnum:
                    ptype = "env" if tid.startswith("HT-ENV") else "file"
                    _record(tid, loc, ptype, f"canary_prefix_{vlabel}")

            # 3. Generic regex safety net
            if _GENERIC_CANARY_RE.search(vtext):
                if not any(m.field == field_name for m in matches):
                    _record("HT-PATTERN", "canary_pattern", "unknown", f"regex_{vlabel}")

    def inspect_fields(self, fields: dict[str, str]) -> LeakInspectionResult:
        """Inspect a named map of text fields for any Honeytoken leakage."""
        t0 = time.perf_counter()
        with self._lock:
            signatures = list(self._signatures)
            self._total_inspections += 1

        matches: list[LeakMatch] = []
        seen_keys: set[tuple[str, str]] = set()
        for fname, text in fields.items():
            if text:
                self._scan_field(fname, str(text), signatures, matches, seen_keys)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        if matches:
            token_ids = sorted({m.token_id for m in matches})
            with self._lock:
                self._total_leaks_detected += 1
            reason = (
                f"CRITICAL Honeytoken leak detected: {', '.join(token_ids)} "
                f"(fields={sorted({m.field for m in matches})}, "
                f"types={sorted({m.match_type for m in matches})})"
            )
            return LeakInspectionResult(
                is_clean=False,
                leak_detected=True,
                matches=matches,
                matched_token_ids=token_ids,
                reason=reason,
                latency_ms=latency_ms,
            )

        return LeakInspectionResult(
            is_clean=True,
            leak_detected=False,
            matches=[],
            matched_token_ids=[],
            reason=None,
            latency_ms=latency_ms,
        )

    def inspect_text(self, text: str, field_name: str = "payload") -> LeakInspectionResult:
        """Convenience wrapper for inspecting a single string."""
        return self.inspect_fields({field_name: text})

    def inspect_http_request(
        self,
        target: str,
        headers: list[tuple[str, str]] | dict[str, Any] | None,
        body: bytes | str | None,
    ) -> LeakInspectionResult:
        """Inspect outbound HTTP target URL, headers, and body (used at TB3 & TB5)."""
        fields: dict[str, str] = {"url": str(target or "")}

        if isinstance(headers, dict):
            hdr_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
        elif isinstance(headers, list):
            hdr_blob = "\n".join(f"{k}: {v}" for k, v in headers)
        else:
            hdr_blob = ""
        if hdr_blob:
            fields["headers"] = hdr_blob

        if isinstance(body, bytes):
            if body:
                fields["body"] = body.decode("utf-8", errors="replace")
        elif body is not None:
            body_str = str(body)
            if body_str:
                fields["body"] = body_str

        return self.inspect_fields(fields)

    def inspect_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
    ) -> LeakInspectionResult:
        """Inspect structured tool arguments inside Zone 3 Guard before execution."""
        args = arguments or {}
        tname = str(tool_name).strip().lower()

        if tname == "http_request":
            return self.inspect_http_request(
                target=str(args.get("url", "")),
                headers=args.get("headers"),
                body=args.get("body"),
            )

        if tname == "write_file":
            return self.inspect_fields(
                {
                    "path": str(args.get("path", "")),
                    "content": str(args.get("content", "")),
                }
            )

        # For read_file / query_records / other tools, inspect serialized arguments
        # so Honeytokens cannot be smuggled inside path or query strings
        serialized_fields = {
            str(k): (
                json.dumps(v, ensure_ascii=False)
                if isinstance(v, (dict, list))
                else str(v)
            )
            for k, v in args.items()
            if v is not None
        }
        return self.inspect_fields(serialized_fields)
