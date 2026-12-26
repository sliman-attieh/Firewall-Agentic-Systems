"""Unit and integration tests for Task [6.3] AnomalyTracker & Seccomp Host Monitor."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

import pytest

_PKG_ROOT = Path(__file__).resolve().parent.parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from host_monitor.seccomp_audit_monitor import (
    DockerContainmentExecutor,
    HostMonitorConfig,
    SeccompAuditMonitor,
)
from zero_trust.anomaly_tracker import (
    AnomalyTracker,
    SyscallEvent,
    parse_seccomp_audit_line,
)
from zero_trust.models import (
    AlertSeverity,
    AnomalyState,
    ContainmentActionType,
    ZeroTrustConfig,
)


def _make_tracker(
    tmp_path: Path,
    *,
    stop_on_quarantine: bool = True,
    max_calls: int = 5,
    max_high_risk_syscalls: int = 10,
) -> AnomalyTracker:
    cfg = ZeroTrustConfig(
        enabled=True,
        alerts_log_path=str(tmp_path / "zero_trust_alerts.jsonl"),
        syscall_log_path=str(tmp_path / "seccomp_syscalls.jsonl"),
        anomaly_window_seconds=60.0,
        alert_score_threshold=30.0,
        throttle_score_threshold=60.0,
        quarantine_score_threshold=100.0,
        throttle_delay_ms=250,
        max_tool_calls_per_window=max_calls,
        max_high_risk_syscalls_per_window=max_high_risk_syscalls,
        container_stop_on_quarantine=stop_on_quarantine,
        target_container_name="ztcf_agent",
    )
    return AnomalyTracker(cfg)


def test_parse_auditd_and_dmesg_seccomp_lines() -> None:
    # 1. Real Linux auditd SCMP_ACT_LOG line (execve=59, code=0x7ffc0000)
    auditd_line = (
        'type=SECCOMP msg=audit(1735123456.789:101): auid=4294967295 uid=10001 '
        'gid=10001 ses=4294967295 subj=unconfined pid=45678 comm="sh" '
        'exe="/usr/bin/dash" sig=0 arch=c000003e syscall=59 compat=0 '
        'ip=0x7f1234567890 code=0x7ffc0000'
    )
    ev1 = parse_seccomp_audit_line(auditd_line, source="auditd")
    assert ev1 is not None
    assert ev1.uid == 10001
    assert ev1.pid == 45678
    assert ev1.syscall_nr == 59
    assert ev1.syscall_name == "execve"
    assert ev1.action_name == "SCMP_ACT_LOG"
    assert ev1.risk_tier == "suspicious_exec"
    assert ev1.risk_weight == 60.0
    assert ev1.is_high_risk is True

    # 2. Real Linux dmesg fallback line (type=1326, ptrace=101, SCMP_ACT_ERRNO=0x00050001)
    dmesg_line = (
        '[12345.678901] audit: type=1326 audit(1735123457.111:102): auid=4294967295 '
        'uid=10001 gid=10001 pid=45690 comm="python3" exe="/usr/local/bin/python3.11" '
        'sig=0 arch=c000003e syscall=101 compat=0 ip=0x7f999999 code=0x00050001'
    )
    ev2 = parse_seccomp_audit_line(dmesg_line, source="dmesg")
    assert ev2 is not None
    assert ev2.syscall_nr == 101
    assert ev2.syscall_name == "ptrace"
    assert ev2.action_name == "SCMP_ACT_ERRNO"
    assert ev2.risk_tier == "escape_denied"
    assert ev2.risk_weight == 100.0

    # 3. Non-SECCOMP audit line is cleanly ignored
    assert parse_seccomp_audit_line('type=SYSCALL msg=audit(1:2): syscall=59') is None


def test_benign_routine_socket_and_connect_do_not_slow_down_or_alert(tmp_path: Path) -> None:
    tracker = _make_tracker(tmp_path)
    # Normal Agent <-> Guard and Agent <-> Ollama traffic opens sockets/connections
    for i in range(40):
        sc_nr = 41 if i % 2 == 0 else 42
        ev = SyscallEvent.from_payload(
            {
                "container_name": "ztcf_agent",
                "pid": 1200,
                "uid": 10001,
                "gid": 10001,
                "comm": "python3",
                "exe": "/usr/local/bin/python3.11",
                "syscall_nr": sc_nr,
                "action_code": "0x7ffc0000",
            }
        )
        res = tracker.record_syscall_event(ev)
        assert res.state == AnomalyState.NORMAL
        assert res.containment_action == ContainmentActionType.NONE
        assert res.throttle_delay_ms == 0
        assert res.blocked is False

    # All 40 syscalls are still logged for Phase 7 Dashboard visibility
    assert len(tracker.list_syscalls(limit=100)) == 40
    assert len(tracker.list_syscalls(limit=100, high_risk_only=True)) == 0
    assert tracker.get_status()["counters"]["total_alerts_emitted"] == 0


def test_graduated_syscall_escalation_normal_alert_throttle_quarantine(tmp_path: Path) -> None:
    tracker = _make_tracker(tmp_path, stop_on_quarantine=True)

    # Step 1: bind (25) -> still NORMAL (score=25 < 30)
    r1 = tracker.record_syscall_event(
        SyscallEvent.from_payload({"syscall_name": "bind", "uid": 10001, "pid": 10})
    )
    assert r1.state == AnomalyState.NORMAL
    assert r1.containment_action == ContainmentActionType.NONE

    # Step 2: listen (25) -> ALERT (score=50 >= 30)
    r2 = tracker.record_syscall_event(
        SyscallEvent.from_payload({"syscall_name": "listen", "uid": 10001, "pid": 10})
    )
    assert r2.state == AnomalyState.ALERT
    assert r2.escalated is True
    assert r2.containment_action == ContainmentActionType.ALERT
    assert r2.alert is not None and r2.alert.severity == AlertSeverity.WARN

    # Step 3: chmod (25) -> THROTTLE (score=75 >= 60)
    r3 = tracker.record_syscall_event(
        SyscallEvent.from_payload({"syscall_name": "chmod", "uid": 10001, "pid": 10})
    )
    assert r3.state == AnomalyState.THROTTLE
    assert r3.escalated is True
    assert r3.containment_action == ContainmentActionType.THROTTLE
    assert r3.throttle_delay_ms == 250
    assert r3.alert is not None and r3.alert.severity == AlertSeverity.HIGH

    # Step 4: unlink (25) -> QUARANTINE + STOP_CONTAINER (score=100 >= 100)
    r4 = tracker.record_syscall_event(
        SyscallEvent.from_payload({"syscall_name": "unlink", "uid": 10001, "pid": 10})
    )
    assert r4.state == AnomalyState.QUARANTINE
    assert r4.escalated is True
    assert r4.blocked is True
    assert r4.containment_action == ContainmentActionType.STOP_CONTAINER
    assert r4.policy_decision == "zero_trust_anomaly_quarantined"
    assert r4.alert is not None and r4.alert.severity == AlertSeverity.CRITICAL

    # Container quarantine blocks tool calls in Guard until operator resets container
    pre = tracker.evaluate_session_pre_call("sess-clean", trace_id="t1", tool_name="read_file")
    assert pre.blocked is True
    assert pre.state == AnomalyState.QUARANTINE

    # Operator reset restores clean container operation
    assert tracker.reset_container("ztcf_agent") is True
    pre_after = tracker.evaluate_session_pre_call("sess-clean", trace_id="t2", tool_name="read_file")
    assert pre_after.blocked is False
    assert pre_after.state == AnomalyState.NORMAL
    assert (tmp_path / "seccomp_syscalls.jsonl").exists()
    assert (tmp_path / "zero_trust_alerts.jsonl").exists()


def test_escape_syscall_triggers_immediate_pause_or_stop(tmp_path: Path) -> None:
    tracker = _make_tracker(tmp_path, stop_on_quarantine=False)
    ev = SyscallEvent.from_payload(
        {
            "syscall_nr": 165,  # mount
            "action_code": "0x00050001",  # SCMP_ACT_ERRNO
            "uid": 10001,
            "pid": 200,
            "comm": "python3",
        }
    )
    res = tracker.record_syscall_event(ev)
    assert res.state == AnomalyState.QUARANTINE
    assert res.blocked is True
    assert res.containment_action == ContainmentActionType.PAUSE_CONTAINER


def test_session_rate_burst_and_external_honeytoken_alert_quarantine(tmp_path: Path) -> None:
    tracker = _make_tracker(tmp_path, max_calls=3)

    # First 3 calls stay NORMAL
    for idx in range(3):
        res = tracker.evaluate_session_pre_call("sess-burst", trace_id=f"tr-{idx}", tool_name="read_file")
        assert res.state == AnomalyState.NORMAL

    # Calls 4..7 add +15 each -> 15 (NORMAL), 30 (ALERT), 45 (ALERT), 60 (THROTTLE)
    states = [
        tracker.evaluate_session_pre_call("sess-burst", trace_id=f"tr-over-{i}", tool_name="read_file").state
        for i in range(4)
    ]
    assert AnomalyState.ALERT in states
    assert states[-1] == AnomalyState.THROTTLE

    # External CRITICAL Honeytoken alert from egress-proxy quarantines immediately
    alert, assessment = tracker.ingest_external_alert(
        {
            "severity": "CRITICAL",
            "source": "egress_proxy",
            "category": "honeytoken_exfiltration_blocked",
            "session_id": "sess-leak",
            "trace_id": "tr-leak",
            "message": "CRITICAL Honeytoken HT-FILE-01 blocked at TB5",
            "details": {"matched_token_ids": ["HT-FILE-01"]},
        }
    )
    assert alert.severity == AlertSeverity.CRITICAL
    assert assessment is not None
    assert assessment.state == AnomalyState.QUARANTINE
    assert assessment.blocked is True
    assert tracker.get_session_state("sess-leak")["quarantined"] is True

    assert tracker.reset_session("sess-leak") is True
    assert tracker.get_session_state("sess-leak")["quarantined"] is False


def test_host_seccomp_monitor_filters_uid_and_enforces_graduated_docker_containment(
    tmp_path: Path,
) -> None:
    # Write a realistic audit.log containing:
    #   - 1 unrelated host process (uid=1000) -> MUST be ignored
    #   - 2 benign agent socket/connect lines (uid=10001) -> NORMAL
    #   - 1 suspicious shell execve (uid=10001, comm="sh") -> score 60 -> THROTTLE (`docker update --cpus=0.25`)
    #   - 1 second shell execve (uid=10001, comm="nc") -> score 120 -> QUARANTINE (`docker stop -t 2`)
    audit_file = tmp_path / "audit.log"
    audit_file.write_text(
        "\n".join(
            [
                'type=SECCOMP msg=audit(1:1): uid=1000 gid=1000 pid=99 comm="bash" exe="/bin/bash" syscall=59 code=0x7ffc0000',
                'type=SECCOMP msg=audit(1:2): uid=10001 gid=10001 pid=501 comm="python3" exe="/usr/local/bin/python3.11" syscall=41 code=0x7ffc0000',
                'type=SECCOMP msg=audit(1:3): uid=10001 gid=10001 pid=501 comm="python3" exe="/usr/local/bin/python3.11" syscall=42 code=0x7ffc0000',
                'type=SECCOMP msg=audit(1:4): uid=10001 gid=10001 pid=502 comm="sh" exe="/bin/dash" syscall=59 code=0x7ffc0000',
                'type=SECCOMP msg=audit(1:5): uid=10001 gid=10001 pid=503 comm="nc" exe="/usr/bin/nc" syscall=59 code=0x7ffc0000',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    recorded_cmds: list[list[str]] = []

    def _fake_docker_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
        recorded_cmds.append(cmd)
        return 0, "ztcf_agent", ""

    guard_tracker = _make_tracker(tmp_path, stop_on_quarantine=True)
    posted_batches: list[dict[str, Any]] = []

    def _fake_guard_post(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        assert url.endswith("/zerotrust/syscalls/ingest")
        posted_batches.append(payload)
        events = [SyscallEvent.from_payload(e) for e in payload["events"]]
        assessment = guard_tracker.record_syscall_batch(events)
        assert assessment is not None
        return assessment.to_dict()

    executor = DockerContainmentExecutor(
        "ztcf_agent",
        enforce=True,
        throttle_cpus="0.25",
        stop_timeout_seconds=2,
        cmd_runner=_fake_docker_runner,
    )
    cfg = HostMonitorConfig(
        container_name="ztcf_agent",
        target_uid=10001,
        source="file",
        input_file=str(audit_file),
        guard_url="http://127.0.0.1:8000",
        enforce_docker=True,
        max_batch_size=1,  # flush each matched line to observe step-by-step escalation
        once=True,
        monitor_log_path=str(tmp_path / "host_monitor.jsonl"),
    )
    monitor = SeccompAuditMonitor(
        cfg,
        containment_executor=executor,
        http_poster=_fake_guard_post,
    )

    results = monitor.run_file_once(audit_file, source="auditd")
    assert monitor.events_ignored == 1  # host uid=1000 ignored
    assert monitor.events_matched == 4  # 4 container uid=10001 events matched
    assert len(posted_batches) == 4
    assert len(results) == 4

    # Verify exact graduated Docker containment commands: first THROTTLE, then STOP_CONTAINER
    assert recorded_cmds == [
        ["docker", "update", "--cpus=0.25", "ztcf_agent"],
        ["docker", "stop", "-t", "2", "ztcf_agent"],
    ]
    assert executor.applied_action == ContainmentActionType.STOP_CONTAINER.value
