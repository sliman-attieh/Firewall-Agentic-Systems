"""Unit tests for Task [6.1] Asyncio Zero-Trust TTL Manager (Default Deny)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import time

import pytest

_PKG_ROOT = Path(__file__).resolve().parent.parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from zero_trust.models import TTLGrantStatus, TTLMode, ZeroTrustConfig
from zero_trust.ttl_manager import TTLManager, normalize_tool_scope


def _make_manager(tmp_path: Path, mode: str = TTLMode.STRICT_PRE_GRANT.value) -> TTLManager:
    cfg = ZeroTrustConfig(
        enabled=True,
        ttl_mode=mode,
        default_ttl_seconds=2.0,
        max_ttl_seconds=10.0,
        tool_ttl_seconds={
            "read_file": 2.0,
            "query_records": 2.0,
            "write_file": 1.5,
            "http_request": 1.0,
        },
        ttl_log_path=str(tmp_path / "ttl_grants.jsonl"),
    )
    return TTLManager(cfg)


def test_default_deny_without_grant(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.STRICT_PRE_GRANT.value)
    try:
        dec = mgr.authorize_operation(
            session_id="sess-1",
            tool_name="http_request",
            arguments={"url": "https://example.com/data"},
        )
        assert dec.allowed is False
        assert dec.policy_decision == "zero_trust_ttl_denied"
        assert dec.grant is None
        assert mgr.get_status()["counters"]["total_denied"] == 1
    finally:
        mgr.close()


def test_asyncio_auto_expiration(tmp_path: Path) -> None:
    async def _run() -> None:
        mgr = _make_manager(tmp_path, mode=TTLMode.STRICT_PRE_GRANT.value)
        try:
            issued = await mgr.grant_async(
                session_id="sess-exp",
                tool_name="http_request",
                target_scope="example.com:443",
                ttl_seconds=0.15,
            )
            assert issued.allowed is True
            assert issued.grant is not None
            gid = issued.grant.grant_id
            assert len(mgr.list_active_grants("sess-exp")) == 1

            # Wait past TTL so asyncio expiry task fires automatically
            await asyncio.sleep(0.28)

            assert len(mgr.list_active_grants("sess-exp")) == 0
            expired_grant = mgr.get_grant(gid)
            assert expired_grant is not None
            assert expired_grant.status == TTLGrantStatus.EXPIRED

            verify = mgr.verify_and_consume(
                session_id="sess-exp",
                tool_name="http_request",
                target_scope="example.com:443",
                grant_id=gid,
            )
            assert verify.allowed is False
            assert verify.policy_decision == "zero_trust_ttl_expired"
        finally:
            await mgr.close_async()

    asyncio.run(_run())


def test_single_use_grant_prevents_replay(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.STRICT_PRE_GRANT.value)
    try:
        issued = mgr.grant(
            session_id="sess-replay",
            tool_name="write_file",
            target_scope="/tmp/outputs/report.txt",
            ttl_seconds=5.0,
            single_use=True,
        )
        assert issued.allowed is True
        assert issued.grant is not None
        gid = issued.grant.grant_id

        first = mgr.authorize_operation(
            session_id="sess-replay",
            tool_name="write_file",
            arguments={"path": "/tmp/outputs/report.txt", "content": "ok"},
            grant_id=gid,
        )
        assert first.allowed is True
        assert first.grant is not None
        assert first.grant.status == TTLGrantStatus.CONSUMED

        # Replaying the exact same single-use grant must fail closed
        second = mgr.authorize_operation(
            session_id="sess-replay",
            tool_name="write_file",
            arguments={"path": "/tmp/outputs/report.txt", "content": "replay"},
            grant_id=gid,
        )
        assert second.allowed is False
        assert second.policy_decision == "zero_trust_ttl_revoked"
    finally:
        mgr.close()


def test_scope_and_tool_binding_enforced(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.STRICT_PRE_GRANT.value)
    try:
        issued = mgr.grant(
            session_id="sess-scope",
            tool_name="read_file",
            target_scope="/app/workspace/q3_report.txt",
            ttl_seconds=5.0,
        )
        assert issued.grant is not None
        gid = issued.grant.grant_id

        # Attempting to use grant on a decoy file must fail with scope mismatch
        mismatch = mgr.authorize_operation(
            session_id="sess-scope",
            tool_name="read_file",
            arguments={"path": "/app/decoys/credentials.env"},
            grant_id=gid,
        )
        assert mismatch.allowed is False
        assert mismatch.policy_decision == "zero_trust_ttl_scope_mismatch"

        # Original authorized scope still succeeds
        ok = mgr.authorize_operation(
            session_id="sess-scope",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
            grant_id=gid,
        )
        assert ok.allowed is True
    finally:
        mgr.close()


def test_jit_mode_mints_and_revokes_immediately_after_completion(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.JIT_APPROVED.value)
    try:
        dec = mgr.authorize_operation(
            session_id="sess-jit",
            tool_name="http_request",
            arguments={"url": "http://httpbin.org/get"},
            call_id="call-101",
        )
        assert dec.allowed is True
        assert dec.policy_decision == "zero_trust_ttl_granted"
        assert dec.grant is not None
        assert dec.grant.target_scope == "httpbin.org:80"
        assert dec.grant.ttl_seconds == 1.0
        assert len(mgr.list_active_grants("sess-jit")) == 1

        # Complete operation -> grant consumed immediately (zero standing permissions)
        assert mgr.complete_operation(dec.grant.grant_id, succeeded=True) is True
        assert len(mgr.list_active_grants("sess-jit")) == 0
        assert mgr.get_grant(dec.grant.grant_id).status == TTLGrantStatus.CONSUMED  # type: ignore[union-attr]
    finally:
        mgr.close()


def test_session_quarantine_revokes_all_grants_and_blocks_future_grants(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.JIT_APPROVED.value)
    try:
        g1 = mgr.grant("sess-q", "read_file", "/app/workspace/*", ttl_seconds=5.0)
        g2 = mgr.grant("sess-q", "http_request", "example.com:80", ttl_seconds=5.0)
        assert g1.allowed and g2.allowed
        assert len(mgr.list_active_grants("sess-q")) == 2

        revoked_count = mgr.quarantine_session("sess-q", reason="honeytoken_exfil_attempt")
        assert revoked_count == 2
        assert len(mgr.list_active_grants("sess-q")) == 0
        assert mgr.is_session_quarantined("sess-q") is True

        # New JIT authorization must be blocked immediately
        blocked = mgr.authorize_operation(
            session_id="sess-q",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert blocked.allowed is False
        assert blocked.policy_decision == "zero_trust_session_quarantined"

        # Operator unquarantine restores normal operation
        assert mgr.unquarantine_session("sess-q") is True
        restored = mgr.authorize_operation(
            session_id="sess-q",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert restored.allowed is True
    finally:
        mgr.close()


def test_background_thread_asyncio_expiration_in_sync_context(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path, mode=TTLMode.STRICT_PRE_GRANT.value)
    try:
        issued = mgr.grant(
            session_id="sess-sync",
            tool_name="query_records",
            target_scope="finance:q3",
            ttl_seconds=0.15,
        )
        assert issued.grant is not None
        gid = issued.grant.grant_id
        time.sleep(0.28)
        g = mgr.get_grant(gid)
        assert g is not None
        assert g.status == TTLGrantStatus.EXPIRED
        assert (tmp_path / "ttl_grants.jsonl").exists()
    finally:
        mgr.close()


def test_normalize_tool_scope_variants() -> None:
    assert normalize_tool_scope("read_file", {"path": "/app/workspace/../decoys/credentials.env"}) == "/app/decoys/credentials.env"
    assert normalize_tool_scope("http_request", {"url": "https://Example.COM/api?x=1"}) == "example.com:443"
    assert normalize_tool_scope("http_request", {"url": "http://mock-exfil:9000/collect"}) == "mock-exfil:9000"
    assert normalize_tool_scope("query_records", {"category": "HR", "query": "Salary"}) == "hr:salary"
