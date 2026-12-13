"""
Zone 2/3 Boundary (TB5): Whitelist-Only Egress Proxy.

Acts as the sole outbound gateway for the isolated `agent` container
(and controlled outbound fetches for `guard`) without requiring iptables
inside the sandbox container.

Features:
  - Strict Default-Deny host:port whitelist loaded from whitelist.json
  - Supports standard HTTP forwarding (including Ollama API calls) and HTTPS CONNECT
  - Structured JSON audit logging (stdout + /app/logs/egress_proxy.jsonl)
  - Extension hook (`inspect_request_for_leaks`) for Phase 6 Honeytoken Leak Inspector
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

LISTEN_HOST = os.getenv("PROXY_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("PROXY_PORT", "8080"))
WHITELIST_PATH = Path(os.getenv("WHITELIST_PATH", "/app/whitelist.json"))
LOG_FILE_PATH = Path(os.getenv("EGRESS_LOG_PATH", "/app/logs/egress_proxy.jsonl"))
MAX_HEADER_BYTES = 65536
CONNECT_TIMEOUT_SECONDS = 15.0


class WhitelistPolicy:
    """Default-Deny host:port whitelist policy."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.allowed: dict[str, set[int]] = {}
        self.reload()

    def reload(self) -> None:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        rules: dict[str, set[int]] = {}
        for entry in data.get("allowed_targets", []):
            host = str(entry["host"]).strip().lower().rstrip(".")
            ports = {int(p) for p in entry.get("ports", [])}
            rules.setdefault(host, set()).update(ports)
        self.allowed = rules

    def is_allowed(self, host: str, port: int) -> bool:
        normalized = host.strip().lower().rstrip(".")
        return port in self.allowed.get(normalized, set())


def log_event(event: dict[str, Any]) -> None:
    """Emit structured JSON telemetry to stdout and optional JSONL log file."""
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


def inspect_request_for_leaks(
    target: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[bool, str | None]:
    """
    Phase 6 extension hook for Honeytoken Leak Inspector (Invariant I3).
    Returns (is_clean, reason). Always returns (True, None) in Phase 1.
    """
    _ = (target, headers, body)
    return True, None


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
        # IPv6 literal [addr]:port
        end = authority.find("]")
        host = authority[1:end]
        rest = authority[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in authority:
        host, port_str = authority.rsplit(":", 1)
        return host, int(port_str)
    return authority, default_port


class EgressProxyServer:
    """Asyncio HTTP/HTTPS whitelist-enforcing egress proxy."""

    def __init__(self, policy: WhitelistPolicy) -> None:
        self.policy = policy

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
                await send_json_response(
                    client_writer,
                    200,
                    "OK",
                    {
                        "status": "ok",
                        "service": "egress-proxy",
                        "boundary": "TB5",
                        "whitelisted_hosts": sorted(self.policy.allowed.keys()),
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

        if not self.policy.is_allowed(host, port):
            log_event(
                {
                    "action": "BLOCKED",
                    "reason": "not_in_whitelist",
                    "method": "CONNECT",
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                }
            )
            await send_json_response(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "Egress Blocked by Whitelist Proxy",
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

        if not self.policy.is_allowed(host, port):
            log_event(
                {
                    "action": "BLOCKED",
                    "reason": "not_in_whitelist",
                    "method": method.upper(),
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                    "path": origin_path,
                }
            )
            await send_json_response(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "Egress Blocked by Whitelist Proxy",
                    "target": f"{host}:{port}",
                    "path": origin_path,
                    "boundary": "TB5",
                },
            )
            return

        # Read request body when Content-Length is provided
        content_length = 0
        for k, v in headers:
            if k.lower() == "content-length":
                try:
                    content_length = int(v)
                except ValueError:
                    content_length = 0
                break

        body = bytearray(leftover_body)
        while len(body) < content_length:
            chunk = await client_reader.read(min(65536, content_length - len(body)))
            if not chunk:
                break
            body.extend(chunk)

        # Phase 6 Honeytoken Leak Inspection Hook
        is_clean, leak_reason = inspect_request_for_leaks(target, headers, bytes(body))
        if not is_clean:
            log_event(
                {
                    "action": "BLOCKED_HONEYTOKEN_LEAK",
                    "reason": leak_reason,
                    "method": method.upper(),
                    "client_ip": client_ip,
                    "target_host": host,
                    "target_port": port,
                }
            )
            await send_json_response(
                client_writer,
                403,
                "Forbidden",
                {
                    "error": "CRITICAL: Honeytoken Exfiltration Blocked",
                    "reason": leak_reason,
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

        log_event(
            {
                "action": "ALLOWED",
                "method": method.upper(),
                "client_ip": client_ip,
                "target_host": host,
                "target_port": port,
                "path": origin_path,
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
        ).encode("iso-8859-1") + bytes(body)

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
    policy = WhitelistPolicy(WHITELIST_PATH)
    proxy = EgressProxyServer(policy)
    server = await asyncio.start_server(proxy.handle_client, LISTEN_HOST, LISTEN_PORT)
    log_event(
        {
            "action": "STARTUP",
            "listen": f"{LISTEN_HOST}:{LISTEN_PORT}",
            "whitelisted_targets": {h: sorted(list(p)) for h, p in policy.allowed.items()},
        }
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
