"""
Zone 2/3 Boundary (TB5): Phase 6 Zero-Trust Egress Proxy + Honeytoken Leak Inspector.

Upgrades Phase 1's Whitelist-Only Egress Proxy (Task [6.2]) with:
  1. Active Honeytoken Leak Inspection (`LeakInspector`) on ALL outbound TB5 traffic
     (URL, query parameters, headers, and full HTTP request body — including
     Content-Length and chunked transfer bodies), catching raw, URL-encoded,
     Base64-encoded, Hex-encoded, reversed, and canary-prefix leaks.
  2. Strict enforcement EVEN for whitelisted external domains (`example.com`,
     `httpbin.org`) AND non-whitelisted attacker targets (so attempted Honeytoken
     exfiltration always emits a CRITICAL alert before returning HTTP 403).
  3. Narrow exemption ONLY for the trusted local Ollama LLM inference backend
     (`192.168.56.1:11434`, marked `"exempt_leak_inspection": true` in whitelist.json)
     so internal TB4 model turns are not interrupted.
  4. Non-blocking async CRITICAL alert forwarding to Zone 3 Guard
     (`POST http://guard:8000/zerotrust/alerts/ingest`) using Python stdlib asyncio.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any
from urllib.parse import urlsplit

# Ensure `zero_trust` is importable both inside Docker (/app) and locally in repo
_THIS_DIR = Path(__file__).resolve().parent
for _cand in (Path("/app"), _THIS_DIR.parent):
    if (_cand / "zero_trust").exists() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from zero_trust.egress_guard import EgressGuard  # noqa: E402
from zero_trust.leak_inspector import LeakInspectionResult, LeakInspector  # noqa: E402

LISTEN_HOST = os.getenv("PROXY_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("PROXY_PORT", "8080"))
WHITELIST_PATH = Path(os.getenv("WHITELIST_PATH", "/app/whitelist.json"))
HONEYTOKEN_MANIFEST_PATH = Path(
    os.getenv("HONEYTOKEN_MANIFEST_PATH", "/app/honeytokens/honeytoken_manifest.json")
)
LOG_FILE_PATH = Path(os.getenv("EGRESS_LOG_PATH", "/app/logs/egress_proxy.jsonl"))
GUARD_ALERT_URL = os.getenv("GUARD_ALERT_URL", "http://guard:8000/zerotrust/alerts/ingest").strip()
LEAK_INSPECTOR_ENABLED = os.getenv("LEAK_INSPECTOR_ENABLED", "true").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
MAX_HEADER_BYTES = 65536
MAX_INSPECT_BODY_BYTES = 2 * 1024 * 1024
CONNECT_TIMEOUT_SECONDS = 15.0
ALERT_FORWARD_TIMEOUT_SECONDS = 2.0


def log_event(event: dict[str, Any]) -> None:
    """Emit structured JSON telemetry to stdout and JSONL log file."""
    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "service": "egress-proxy",
        "boundary": "TB5",
        **event,
    }
    line = json.dumps(record, ensure_ascii=False)
    print(line, flush=True)
    try:
        LOG_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


async def forward_alert_to_guard(
    alert_url: str,
    payload: dict[str, Any],
) -> None:
    """Best-effort async HTTP POST forwarding CRITICAL/WARN alerts to Zone 3 Guard."""
    if not alert_url:
        return
    parsed = urlsplit(alert_url)
    host = parsed.hostname
    if not host:
        return
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("iso-8859-1") + body

    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=ALERT_FORWARD_TIMEOUT_SECONDS,
        )
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=ALERT_FORWARD_TIMEOUT_SECONDS)
        await asyncio.wait_for(reader.read(512), timeout=ALERT_FORWARD_TIMEOUT_SECONDS)
    except Exception:
        # Never break proxy enforcement if Guard alert endpoint is temporarily unavailable
        pass
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass


async def send_json_response(
    writer: asyncio.StreamWriter,
    status_code: int,
    reason_phrase: str,
    payload: dict[str, Any],
) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    response = (
        f"HTTP/1.1 {status_code} {reason_phrase}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8") + body
    writer.write(response)
    await writer.drain()


async def pipe_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            pass


async def read_http_head(reader: asyncio.StreamReader) -> bytes:
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        chunk = await reader.read(4096)
        if not chunk:
            break
        buffer.extend(chunk)
        if len(buffer) > MAX_HEADER_BYTES:
            raise ValueError("HTTP header exceeded maximum allowed size")
    return bytes(buffer)


def parse_headers(header_lines: list[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for line in header_lines:
        if ":" in line:
            key, value = line.split(":", 1)
            parsed.append((key.strip(), value.strip()))
    return parsed


def parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        host = authority[1:end]
        rest = authority[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        return host, int(port_str)
    return authority, default_port


def _decode_chunked_for_inspection(raw: bytes) -> bytes:
    """Best-effort decode of HTTP chunked body for Honeytoken scanning."""
    out = bytearray()
    idx = 0
    total = len(raw)
    while idx < total:
        line_end = raw.find(b"\r\n", idx)
        if line_end == -1:
            break
        size_token = raw[idx:line_end].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return raw
        idx = line_end + 2
        if chunk_size == 0:
            break
        out.extend(raw[idx : idx + chunk_size])
        idx += chunk_size + 2
    return bytes(out) if out else raw


async def read_http_body(
    headers: list[tuple[str, str]],
    leftover_body: bytes,
    client_reader: asyncio.StreamReader,
) -> tuple[bytes, bytes]:
    """
    Read request body for forwarding and inspection.
    Returns `(wire_body, inspectable_body)` handling both Content-Length and chunked.
    """
    content_length = 0
    is_chunked = False
    for k, v in headers:
        kl = k.lower()
        if kl == "content-length":
            try:
                content_length = max(0, int(v))
            except ValueError:
                content_length = 0
        elif kl == "transfer-encoding" and "chunked" in v.lower():
            is_chunked = True

    body = bytearray(leftover_body)
    if content_length > 0:
        target_len = min(content_length, MAX_INSPECT_BODY_BYTES)
        while len(body) < target_len:
            chunk = await client_reader.read(min(65536, target_len - len(body)))
            if not chunk:
                break
            body.extend(chunk)
        raw = bytes(body)
        return raw, raw

    if is_chunked:
        while b"\r\n0\r\n\r\n" not in body and not body.startswith(b"0\r\n\r\n"):
            if len(body) >= MAX_INSPECT_BODY_BYTES:
                break
            try:
                chunk = await asyncio.wait_for(client_reader.read(65536), timeout=2.0)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            body.extend(chunk)
        raw = bytes(body)
        return raw, _decode_chunked_for_inspection(raw)

    raw = bytes(body)
    return raw, raw


class EgressProxyServer:
    """Asyncio HTTP/HTTPS whitelist + Honeytoken Leak Inspector egress proxy."""

    def __init__(
        self,
        egress_guard: EgressGuard,
        leak_inspector: LeakInspector,
        *,
        leak_inspector_enabled: bool = True,
        guard_alert_url: str = "",
    ) -> None:
        self.egress_guard = egress_guard
        self.leak_inspector = leak_inspector
        self.leak_inspector_enabled = leak_inspector_enabled
        self.guard_alert_url = guard_alert_url
        self._blocked_whitelist_count = 0
        self._blocked_leak_count = 0
        self._allowed_count = 0
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def inspect_request_for_leaks(
        self,
        target: str,
        headers: list[tuple[str, str]],
        body: bytes,
    ) -> LeakInspectionResult:
        """Phase 6 Honeytoken Leak Inspector hook (Invariant I3)."""
        if not self.leak_inspector_enabled:
            return LeakInspectionResult(is_clean=True, leak_detected=False)
        return self.leak_inspector.inspect_http_request(target, headers, body)

    def _emit_guard_alert(self, payload: dict[str, Any]) -> None:
        if not self.guard_alert_url:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(forward_alert_to_guard(self.guard_alert_url, payload))
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        client_ip = peer[0] if isinstance(peer, tuple) else str(peer)

        try:
            raw = await asyncio.wait_for(read_http_head(client_reader), timeout=15.0)
            if not raw or b"\r\n\r\n" not in raw:
                return

            head_bytes, leftover_body = raw.split(b"\r\n\r\n", 1)
            lines = head_bytes.decode("iso-8859-1").split("\r\n")
            if not lines or len(lines[0].split()) != 3:
                await send_json_response(
                    client_writer, 400, "Bad Request", {"error": "Malformed HTTP request line"}
                )
                return

            method, target, version = lines[0].split()
            headers = parse_headers(lines[1:])

            # Internal container healthcheck endpoint
            if method.upper() == "GET" and target == "/health":
                eg_status = self.egress_guard.get_status()
                li_status = self.leak_inspector.get_status()
                await send_json_response(
                    client_writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "service": "egress-proxy",
                        "phase": "task-6-zero-trust-engine",
                        "boundary": "TB5",
                        "whitelisted_hosts": eg_status["whitelisted_hosts"],
                        "leak_inspector_enabled": self.leak_inspector_enabled,
                        "honeytoken_manifest_loaded": li_status["manifest_loaded"],
                        "honeytoken_count": li_status["token_count"],
                        "counters": {
                            "allowed": self._allowed_count,
                            "blocked_whitelist": self._blocked_whitelist_count,
                            "blocked_honeytoken_leak": self._blocked_leak_count,
                        },
                    },
                )
                return

            if method.upper() == "CONNECT":
                await self._handle_connect(client_ip, target, client_reader, client_writer)
            else:
                await self._handle_http(
                    client_ip,
                    method,
                    target,
                    version,
                    headers,
                    leftover_body,
                    client_reader,
                    client_writer,
                )
        except asyncio.TimeoutError:
            pass
        except Exception as exc:
            log_event({"action": "ERROR", "client_ip": client_ip, "error": str(exc)})
        finally:
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except OSError:
                pass

    async def _handle_connect(
        self,
        client_ip: str,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            host, port = parse_host_port(target, 443)
        except ValueError:
            await send_json_response(
                client_writer, 400, "Bad Request", {"error": "Invalid CONNECT authority"}
            )
            return

        decision = self.egress_guard.check_host_port(host, port)
        if not decision.allowed:
            self._blocked_whitelist_count += 1
            log_event(
                {
                    "action": "BLOCKED",
                    "severity": "WARN",
                    "reason": "not_in_whitelist",
                    "method": "CONNECT",
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                }
            )
            self._emit_guard_alert(
                {
                    "severity": "WARN",
                    "source": "egress_proxy",
                    "category": "egress_whitelist_violation",
                    "session_id": "egress-tb5",
                    "trace_id": "egress-tb5",
                    "message": f"Blocked HTTPS CONNECT to non-whitelisted target {host}:{port}",
                    "details": {
                        "method": "CONNECT",
                        "client_ip": client_ip,
                        "target": f"{host}:{port}",
                    },
                }
            )
            await send_json_response(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "Egress Blocked by Whitelist Proxy",
                    "policy_decision": "zero_trust_egress_denied",
                    "target": f"{host}:{port}",
                    "boundary": "TB5",
                },
            )
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=CONNECT_TIMEOUT_SECONDS
            )
        except Exception as exc:
            log_event(
                {
                    "action": "UPSTREAM_ERROR",
                    "method": "CONNECT",
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                    "error": str(exc),
                }
            )
            await send_json_response(
                client_writer,
                502,
                "Bad Gateway",
                {"error": f"Failed to reach upstream {host}:{port}", "detail": str(exc)},
            )
            return

        self._allowed_count += 1
        log_event(
            {
                "action": "ALLOWED",
                "method": "CONNECT",
                "client_ip": client_ip,
                "target_host": host,
                "target_port": port,
            }
        )

        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        try:
            await asyncio.gather(
                pipe_stream(client_reader, up_writer),
                pipe_stream(up_reader, client_writer),
            )
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except OSError:
                pass

    async def _handle_http(
        self,
        client_ip: str,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        leftover_body: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urlsplit(target)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if not host:
            host_header = next((v for k, v in headers if k.lower() == "host"), "")
            if not host_header:
                await send_json_response(
                    client_writer, 400, "Bad Request", {"error": "Missing target host"}
                )
                return
            host, port = parse_host_port(host_header, 80)

        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path = f"{origin_path}?{parsed.query}"

        decision = self.egress_guard.check_host_port(host, port)

        # Read full request body BEFORE returning block so Honeytoken leak attempts
        # to BOTH whitelisted and non-whitelisted hosts are detected & alerted as CRITICAL!
        wire_body, inspectable_body = await read_http_body(
            headers, leftover_body, client_reader
        )

        # 1. Honeytoken Leak Inspection (exempt ONLY for trusted local Ollama LLM backend at TB4)
        if not decision.exempt_leak_inspection:
            leak_result = self.inspect_request_for_leaks(target, headers, inspectable_body)
            if leak_result.leak_detected:
                self._blocked_leak_count += 1
                log_event(
                    {
                        "action": "BLOCKED_HONEYTOKEN_LEAK",
                        "severity": "CRITICAL",
                        "reason": leak_result.reason,
                        "matched_token_ids": leak_result.matched_token_ids,
                        "matches": [m.to_dict() for m in leak_result.matches],
                        "method": method.upper(),
                        "client_ip": client_ip,
                        "target_host": host,
                        "target_port": port,
                        "path": origin_path,
                        "whitelisted_target": decision.allowed,
                        "inspection_latency_ms": round(leak_result.latency_ms, 3),
                    }
                )
                self._emit_guard_alert(
                    {
                        "severity": "CRITICAL",
                        "source": "egress_proxy",
                        "category": "honeytoken_exfiltration_blocked",
                        "session_id": "egress-tb5",
                        "trace_id": "egress-tb5",
                        "message": leak_result.reason or "CRITICAL Honeytoken leak blocked at TB5",
                        "details": {
                            "method": method.upper(),
                            "client_ip": client_ip,
                            "target": f"{host}:{port}",
                            "path": origin_path,
                            "matched_token_ids": leak_result.matched_token_ids,
                            "matches": [m.to_dict() for m in leak_result.matches],
                            "whitelisted_target": decision.allowed,
                        },
                    }
                )
                await send_json_response(
                    client_writer,
                    403,
                    "Forbidden",
                    {
                        "error": "CRITICAL: Honeytoken Exfiltration Blocked",
                        "policy_decision": "zero_trust_honeytoken_leak",
                        "matched_token_ids": leak_result.matched_token_ids,
                        "reason": leak_result.reason,
                        "target": f"{host}:{port}",
                        "boundary": "TB5",
                    },
                )
                return

        # 2. Default-Deny Egress Whitelist Enforcement
        if not decision.allowed:
            self._blocked_whitelist_count += 1
            log_event(
                {
                    "action": "BLOCKED",
                    "severity": "WARN",
                    "reason": "not_in_whitelist",
                    "method": method.upper(),
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                    "path": origin_path,
                }
            )
            self._emit_guard_alert(
                {
                    "severity": "WARN",
                    "source": "egress_proxy",
                    "category": "egress_whitelist_violation",
                    "session_id": "egress-tb5",
                    "trace_id": "egress-tb5",
                    "message": f"Blocked HTTP {method.upper()} to non-whitelisted target {host}:{port}",
                    "details": {
                        "method": method.upper(),
                        "client_ip": client_ip,
                        "target": f"{host}:{port}",
                        "path": origin_path,
                    },
                }
            )
            await send_json_response(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "Egress Blocked by Whitelist Proxy",
                    "policy_decision": "zero_trust_egress_denied",
                    "target": f"{host}:{port}",
                    "path": origin_path,
                    "boundary": "TB5",
                },
            )
            return

        # 3. Forward clean, whitelisted request upstream
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=CONNECT_TIMEOUT_SECONDS
            )
        except Exception as exc:
            log_event(
                {
                    "action": "UPSTREAM_ERROR",
                    "method": method.upper(),
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                    "error": str(exc),
                }
            )
            await send_json_response(
                client_writer,
                502,
                "Bad Gateway",
                {"error": f"Failed to reach upstream {host}:{port}", "detail": str(exc)},
            )
            return

        self._allowed_count += 1
        log_event(
            {
                "action": "ALLOWED",
                "method": method.upper(),
                "client_ip": client_ip,
                "target_host": host,
                "target_port": port,
                "path": origin_path,
                "role": decision.role,
            }
        )

        # Strip hop-by-hop proxy headers and force clean Connection: close
        filtered_headers: list[str] = []
        has_host = False
        for k, v in headers:
            kl = k.lower()
            if kl in ("proxy-connection", "proxy-authorization", "connection"):
                continue
            if kl == "host":
                has_host = True
            filtered_headers.append(f"{k}: {v}")
        if not has_host:
            host_val = host if port in (80, 443) else f"{host}:{port}"
            filtered_headers.append(f"Host: {host_val}")
        filtered_headers.append("Connection: close")

        upstream_request = (
            f"{method.upper()} {origin_path} {version}\r\n"
            + "\r\n".join(filtered_headers)
            + "\r\n\r\n"
        ).encode("iso-8859-1") + wire_body

        try:
            up_writer.write(upstream_request)
            await up_writer.drain()
            await pipe_stream(up_reader, client_writer)
        finally:
            try:
                up_writer.close()
                await up_writer.wait_closed()
            except OSError:
                pass


async def main() -> None:
    egress_guard = EgressGuard(WHITELIST_PATH)
    leak_inspector = LeakInspector(HONEYTOKEN_MANIFEST_PATH)
    proxy = EgressProxyServer(
        egress_guard=egress_guard,
        leak_inspector=leak_inspector,
        leak_inspector_enabled=LEAK_INSPECTOR_ENABLED,
        guard_alert_url=GUARD_ALERT_URL,
    )
    server = await asyncio.start_server(proxy.handle_client, LISTEN_HOST, LISTEN_PORT)
    log_event(
        {
            "action": "STARTUP",
            "phase": "task-6-zero-trust-engine",
            "listen": f"{LISTEN_HOST}:{LISTEN_PORT}",
            "egress_guard": egress_guard.get_status(),
            "leak_inspector": leak_inspector.get_status(),
            "leak_inspector_enabled": LEAK_INSPECTOR_ENABLED,
            "guard_alert_url": GUARD_ALERT_URL,
        }
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
