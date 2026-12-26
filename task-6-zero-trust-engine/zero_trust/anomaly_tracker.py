"""
Task [6.3]: Seccomp Syscall & Session Anomaly Tracker (Invariant I5, Threat T7).

Provides zero-overhead, sliding-window behavioral anomaly detection across BOTH:
  1. Container-level Linux Seccomp (`SCMP_ACT_LOG` & `SCMP_ACT_ERRNO`) events
     captured from Parrot OS host `auditd` (`/var/log/audit/audit.log`) or `dmesg`
     and forwarded to Zone 3 Guard.
  2. Session-level behavioral anomalies inside Zone 3 Guard (tool-call rate bursts,
     repeated Egress/TTL denials, and zero-tolerance Honeytoken exfiltration attempts).

Graduated containment escalation (strictly using `models.py` enums):
  - `AnomalyState.NORMAL`     -> `ContainmentActionType.NONE`
  - `AnomalyState.ALERT`      -> `ContainmentActionType.ALERT`
  - `AnomalyState.THROTTLE`   -> `ContainmentActionType.THROTTLE` (Guard delay + host CPU cap)
  - `AnomalyState.QUARANTINE` -> `ContainmentActionType.STOP_CONTAINER` (or `PAUSE_CONTAINER`)

Key performance invariant:
  Routine container networking (`socket`, `connect`) required for normal Agent <-> Guard
  and Agent <-> Ollama turns is logged for full Phase 7 Dashboard visibility with zero
  score penalty under normal rates, preventing false throttling or slowdown during normal
  operation and Phase 8 benchmarking.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
from pathlib import Path
import posixpath
import re
import threading
import time
from typing import Any
import uuid

from zero_trust.models import (
    AlertSeverity,
    AnomalyState,
    ContainmentActionType,
    ZeroTrustAlert,
    ZeroTrustConfig,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Linux x86_64 Seccomp syscall table aligned with task-1-infra-sandbox/seccomp/seccomp.json
# ---------------------------------------------------------------------------

X86_64_SYSCALL_TABLE: dict[int, str] = {
    # SCMP_ACT_LOG (18 high-risk monitored syscalls in seccomp.json)
    41: "socket",
    42: "connect",
    43: "accept",
    49: "bind",
    50: "listen",
    59: "execve",
    62: "kill",
    87: "unlink",
    90: "chmod",
    91: "fchmod",
    92: "chown",
    93: "fchown",
    234: "tgkill",
    260: "fchownat",
    263: "unlinkat",
    268: "fchmodat",
    288: "accept4",
    322: "execveat",
    # SCMP_ACT_ERRNO (22 denied escape/kernel/ptrace syscalls in seccomp.json)
    101: "ptrace",
    155: "pivot_root",
    161: "chroot",
    165: "mount",
    166: "umount2",
    167: "swapon",
    168: "swapoff",
    169: "reboot",
    175: "init_module",
    176: "delete_module",
    246: "kexec_load",
    248: "add_key",
    249: "request_key",
    250: "keyctl",
    272: "unshare",
    298: "perf_event_open",
    308: "setns",
    310: "process_vm_readv",
    311: "process_vm_writev",
    313: "finit_module",
    320: "kexec_file_load",
    321: "bpf",
}

ROUTINE_NET_SYSCALLS: frozenset[str] = frozenset({"socket", "connect"})
LISTENER_SYSCALLS: frozenset[str] = frozenset({"bind", "listen", "accept", "accept4"})
PROCESS_EXEC_SYSCALLS: frozenset[str] = frozenset({"execve", "execveat"})
DESTRUCTIVE_TAMPER_SYSCALLS: frozenset[str] = frozenset(
    {
        "chmod",
        "fchmod",
        "fchmodat",
        "chown",
        "fchown",
        "fchownat",
        "unlink",
        "unlinkat",
        "kill",
        "tgkill",
    }
)
ESCAPE_SYSCALLS: frozenset[str] = frozenset(
    {
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "unshare",
        "setns",
        "bpf",
        "perf_event_open",
        "reboot",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "keyctl",
        "add_key",
        "request_key",
        "swapon",
        "swapoff",
    }
)

# Binaries that an isolated AI agent container has no benign reason to spawn via execve
SUSPICIOUS_EXEC_BINARIES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "ash",
        "zsh",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "curl",
        "wget",
        "perl",
        "ruby",
        "nmap",
        "chmod",
        "chown",
        "rm",
        "dd",
        "mkfifo",
        "telnet",
        "ssh",
        "scp",
    }
)

# Linux <linux/seccomp.h> action mask (`code & 0xFFFF0000`)
SECCOMP_ACTION_MASK = 0xFFFF0000
SECCOMP_ACTION_CODES: dict[int, str] = {
    0x80000000: "SCMP_ACT_KILL_PROCESS",
    0x00000000: "SCMP_ACT_KILL",
    0x00030000: "SCMP_ACT_TRAP",
    0x00050000: "SCMP_ACT_ERRNO",
    0x7FC00000: "SCMP_ACT_NOTIFY",
    0x7FF00000: "SCMP_ACT_TRACE",
    0x7FFC0000: "SCMP_ACT_LOG",
    0x7FFF0000: "SCMP_ACT_ALLOW",
}

_STATE_RANK: dict[AnomalyState, int] = {
    AnomalyState.NORMAL: 0,
    AnomalyState.ALERT: 1,
    AnomalyState.THROTTLE: 2,
    AnomalyState.QUARANTINE: 3,
}

_AUDIT_SECCOMP_MARKER_RE = re.compile(r"\btype=(?:SECCOMP|1326)\b")
_AUDIT_KV_RE = re.compile(r'\b([a-zA-Z0-9_]+)=("[^"]*"|\S+)')
_UPPER_HEX_RE = re.compile(r"^[0-9A-F]{4,}$")

# Session-level behavioral event risk weights
SESSION_EVENT_WEIGHTS: dict[str, float] = {
    "egress_denied": 25.0,
    "ttl_denied": 20.0,
    "ttl_expired": 15.0,
    "ttl_scope_mismatch": 30.0,
    "l2_policy_blocked": 20.0,
    "l1_prompt_injection_blocked": 20.0,
    "honeytoken_leak": 100.0,
    "tool_rate_excess": 15.0,
    "external_critical_alert": 100.0,
    "external_warn_alert": 20.0,
}


def decode_seccomp_action(code_raw: str | int | None) -> tuple[str, str]:
    """Decode a Linux Seccomp audit `code=` field into `(hex_code, action_name)`."""
    if code_raw is None or str(code_raw).strip() == "":
        return "0x7ffc0000", "SCMP_ACT_LOG"
    if isinstance(code_raw, int):
        val = code_raw
    else:
        txt = str(code_raw).strip()
        try:
            val = int(txt, 0)
        except ValueError:
            upper = txt.upper()
            if upper.startswith("SCMP_ACT_"):
                return txt, upper
            return txt, "SCMP_ACT_UNKNOWN"
    masked = val & SECCOMP_ACTION_MASK
    action_name = SECCOMP_ACTION_CODES.get(masked, "SCMP_ACT_UNKNOWN")
    return f"0x{val:08x}", action_name


def resolve_syscall_name(syscall_raw: str | int) -> tuple[int, str]:
    """Resolve a numeric x86_64 syscall number or symbolic name to `(nr, name)`."""
    if isinstance(syscall_raw, int):
        return syscall_raw, X86_64_SYSCALL_TABLE.get(syscall_raw, f"syscall_{syscall_raw}")
    txt = str(syscall_raw).strip()
    try:
        nr = int(txt, 0)
        return nr, X86_64_SYSCALL_TABLE.get(nr, f"syscall_{nr}")
    except ValueError:
        lower = txt.lower()
        for num, name in X86_64_SYSCALL_TABLE.items():
            if name == lower:
                return num, name
        return -1, lower


def _decode_audit_string(raw: str) -> str:
    """Decode quoted or auditd hex-encoded `comm=` / `exe=` strings safely."""
    val = raw.strip()
    if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
        return val[1:-1]
    if len(val) % 2 == 0 and _UPPER_HEX_RE.match(val):
        try:
            decoded = bytes.fromhex(val).decode("utf-8")
            if decoded and all(32 <= ord(ch) <= 126 for ch in decoded):
                return decoded
        except ValueError:
            pass
    return val


def classify_syscall_risk(
    syscall_name: str,
    action_name: str,
    *,
    comm: str = "",
    exe: str = "",
) -> tuple[str, float, bool]:
    """
    Classify a Seccomp syscall event into `(risk_tier, risk_weight, is_high_risk)`.

    Routine networking (`socket`, `connect`) carries weight `0.0` at normal rates so
    normal agent HTTP traffic to Guard and Ollama incurs zero false alerts or throttling.
    """
    sname = syscall_name.strip().lower()
    aname = action_name.strip().upper()

    if (
        aname in ("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_TRAP")
        or sname in ESCAPE_SYSCALLS
    ):
        return "escape_denied", 100.0, True

    if sname in ROUTINE_NET_SYSCALLS:
        return "routine_net", 0.0, False

    if sname in PROCESS_EXEC_SYSCALLS:
        comm_base = posixpath.basename(comm.strip().lower())
        exe_base = posixpath.basename(exe.strip().lower())
        if comm_base in SUSPICIOUS_EXEC_BINARIES or exe_base in SUSPICIOUS_EXEC_BINARIES:
            return "suspicious_exec", 60.0, True
        return "process_exec", 35.0, True

    if sname in LISTENER_SYSCALLS:
        return "server_listener", 25.0, True

    if sname in DESTRUCTIVE_TAMPER_SYSCALLS:
        return "destructive_tamper", 25.0, True

    return "other_monitored", 15.0, True


@dataclass
class SyscallEvent:
    """Normalized kernel Seccomp audit event captured from `auditd` or `dmesg`."""

    event_id: str
    timestamp_utc: str
    container_name: str
    pid: int
    uid: int
    gid: int
    comm: str
    exe: str
    arch: str
    syscall_nr: int
    syscall_name: str
    action_code: str
    action_name: str
    risk_tier: str
    risk_weight: float
    is_high_risk: bool
    source: str = "auditd"
    raw_line: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "container_name": self.container_name,
            "pid": self.pid,
            "uid": self.uid,
            "gid": self.gid,
            "comm": self.comm,
            "exe": self.exe,
            "arch": self.arch,
            "syscall_nr": self.syscall_nr,
            "syscall_name": self.syscall_name,
            "action_code": self.action_code,
            "action_name": self.action_name,
            "risk_tier": self.risk_tier,
            "risk_weight": round(self.risk_weight, 2),
            "is_high_risk": self.is_high_risk,
            "source": self.source,
        }

    @classmethod
    def from_payload(
        cls,
        data: dict[str, Any],
        *,
        default_container: str = "ztcf_agent",
    ) -> "SyscallEvent":
        """Build a normalized `SyscallEvent` from a Guard REST ingest JSON dict."""
        raw_syscall = data.get("syscall_name") or data.get("syscall_nr") or data.get("syscall") or -1
        syscall_nr, syscall_name = resolve_syscall_name(raw_syscall)
        if data.get("syscall_nr") is not None:
            try:
                syscall_nr = int(data["syscall_nr"])
            except (TypeError, ValueError):
                pass
        if data.get("syscall_name"):
            syscall_name = str(data["syscall_name"]).strip().lower()

        action_code, action_name = decode_seccomp_action(
            data.get("action_code") or data.get("code") or data.get("action_name")
        )
        comm = str(data.get("comm", "")).strip()
        exe = str(data.get("exe", "")).strip()
        tier, weight, is_high_risk = classify_syscall_risk(
            syscall_name, action_name, comm=comm, exe=exe
        )
        return cls(
            event_id=str(data.get("event_id") or f"sc-{uuid.uuid4().hex[:12]}"),
            timestamp_utc=str(data.get("timestamp_utc") or utc_now_iso()),
            container_name=str(data.get("container_name") or default_container).strip(),
            pid=int(data.get("pid", 0)),
            uid=int(data.get("uid", -1)),
            gid=int(data.get("gid", -1)),
            comm=comm,
            exe=exe,
            arch=str(data.get("arch", "c000003e")),
            syscall_nr=syscall_nr,
            syscall_name=syscall_name,
            action_code=action_code,
            action_name=action_name,
            risk_tier=tier,
            risk_weight=weight,
            is_high_risk=is_high_risk,
            source=str(data.get("source", "auditd")),
            raw_line=str(data.get("raw_line", "")),
        )


def parse_seccomp_audit_line(
    line: str,
    *,
    default_container: str = "ztcf_agent",
    source: str = "auditd",
) -> SyscallEvent | None:
    """
    Parse a single Linux `auditd` (`type=SECCOMP`) or `dmesg` (`type=1326`) log line
    into a normalized `SyscallEvent`, or return `None` if not a Seccomp record.
    """
    if not line or not _AUDIT_SECCOMP_MARKER_RE.search(line):
        return None

    kv: dict[str, str] = {}
    for key, val in _AUDIT_KV_RE.findall(line):
        kv[key] = val

    if "syscall" not in kv:
        return None

    def _safe_int(key: str, default: int = -1) -> int:
        raw = kv.get(key)
        if raw is None:
            return default
        try:
            return int(raw.strip('"'), 0)
        except ValueError:
            return default

    syscall_nr, syscall_name = resolve_syscall_name(kv["syscall"].strip('"'))
    action_code, action_name = decode_seccomp_action(kv.get("code"))
    comm = _decode_audit_string(kv.get("comm", ""))
    exe = _decode_audit_string(kv.get("exe", ""))
    tier, weight, is_high_risk = classify_syscall_risk(
        syscall_name, action_name, comm=comm, exe=exe
    )

    return SyscallEvent(
        event_id=f"sc-{uuid.uuid4().hex[:12]}",
        timestamp_utc=utc_now_iso(),
        container_name=default_container,
        pid=_safe_int("pid", 0),
        uid=_safe_int("uid", -1),
        gid=_safe_int("gid", -1),
        comm=comm,
        exe=exe,
        arch=kv.get("arch", "c000003e").strip('"'),
        syscall_nr=syscall_nr,
        syscall_name=syscall_name,
        action_code=action_code,
        action_name=action_name,
        risk_tier=tier,
        risk_weight=weight,
        is_high_risk=is_high_risk,
        source=source,
        raw_line=line.strip(),
    )


@dataclass
class AnomalyAssessment:
    """Result of an AnomalyTracker evaluation or escalation step."""

    scope: str
    target_id: str
    state: AnomalyState
    previous_state: AnomalyState
    escalated: bool
    score: float
    window_event_count: int
    high_risk_count: int
    containment_action: ContainmentActionType
    throttle_delay_ms: int
    blocked: bool
    policy_decision: str
    reason: str | None = None
    alert: ZeroTrustAlert | None = None
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "target_id": self.target_id,
            "state": self.state.value,
            "previous_state": self.previous_state.value,
            "escalated": self.escalated,
            "score": round(self.score, 2),
            "window_event_count": self.window_event_count,
            "high_risk_count": self.high_risk_count,
            "containment_action": self.containment_action.value,
            "throttle_delay_ms": self.throttle_delay_ms,
            "blocked": self.blocked,
            "policy_decision": self.policy_decision,
            "reason": self.reason,
            "alert": self.alert.to_dict() if self.alert is not None else None,
            "latency_ms": round(self.latency_ms, 3),
        }


@dataclass
class _WindowEntry:
    mono_ts: float
    weight: float
    category: str
    is_high_risk: bool = False


@dataclass
class _SessionTrack:
    session_id: str
    tool_call_timestamps: deque[float] = field(default_factory=deque)
    risk_events: deque[_WindowEntry] = field(default_factory=deque)
    state: AnomalyState = AnomalyState.NORMAL
    quarantined: bool = False
    quarantine_reason: str | None = None
    quarantined_at_utc: str | None = None
    last_score: float = 0.0
    total_tool_calls: int = 0
    total_throttles: int = 0
    total_blocks: int = 0
    last_updated_utc: str = field(default_factory=utc_now_iso)


@dataclass
class _ContainerTrack:
    container_name: str
    syscall_entries: deque[_WindowEntry] = field(default_factory=deque)
    routine_net_timestamps: deque[float] = field(default_factory=deque)
    state: AnomalyState = AnomalyState.NORMAL
    quarantined: bool = False
    quarantine_reason: str | None = None
    quarantined_at_utc: str | None = None
    last_score: float = 0.0
    total_syscalls: int = 0
    total_high_risk_syscalls: int = 0
    last_updated_utc: str = field(default_factory=utc_now_iso)


class AnomalyTracker:
    """
    Sliding-window Seccomp Syscall & Session Anomaly Tracker (Task [6.3]).

    Thread-safe (`RLock`) state machine shared inside Zone 3 Guard and usable
    standalone as a local fail-safe inside the Parrot OS host Seccomp monitor.
    """

    def __init__(
        self,
        config: ZeroTrustConfig | None = None,
        *,
        alerts_maxlen: int = 1000,
        syscalls_maxlen: int = 2000,
    ) -> None:
        self.config = config or ZeroTrustConfig.from_env()
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionTrack] = {}
        self._containers: dict[str, _ContainerTrack] = {
            self.config.target_container_name: _ContainerTrack(
                container_name=self.config.target_container_name
            )
        }
        self._alerts: deque[ZeroTrustAlert] = deque(maxlen=alerts_maxlen)
        self._syscalls: deque[dict[str, Any]] = deque(maxlen=syscalls_maxlen)

        # Telemetry counters
        self._total_syscalls_ingested = 0
        self._total_high_risk_syscalls = 0
        self._total_alerts_emitted = 0
        self._total_throttles_applied = 0
        self._total_quarantines = 0

    # ------------------------------------------------------------------
    # Internal helpers (sliding window, state mapping, JSONL persistence)
    # ------------------------------------------------------------------

    def _containment_for_state(self, state: AnomalyState) -> ContainmentActionType:
        if state == AnomalyState.NORMAL:
            return ContainmentActionType.NONE
        if state == AnomalyState.ALERT:
            return ContainmentActionType.ALERT
        if state == AnomalyState.THROTTLE:
            return ContainmentActionType.THROTTLE
        return (
            ContainmentActionType.STOP_CONTAINER
            if self.config.container_stop_on_quarantine
            else ContainmentActionType.PAUSE_CONTAINER
        )

    def _state_for_score(
        self,
        score: float,
        *,
        quarantined: bool,
        high_risk_count: int = 0,
        enforce_syscall_cap: bool = False,
    ) -> AnomalyState:
        if quarantined:
            return AnomalyState.QUARANTINE
        if score >= self.config.quarantine_score_threshold:
            return AnomalyState.QUARANTINE
        if (
            enforce_syscall_cap
            and high_risk_count >= self.config.max_high_risk_syscalls_per_window
        ):
            return AnomalyState.QUARANTINE
        if score >= self.config.throttle_score_threshold:
            return AnomalyState.THROTTLE
        if score >= self.config.alert_score_threshold:
            return AnomalyState.ALERT
        return AnomalyState.NORMAL

    def _prune_window_entries(self, entries: deque[_WindowEntry], now_mono: float) -> None:
        cutoff = now_mono - self.config.anomaly_window_seconds
        while entries and entries[0].mono_ts < cutoff:
            entries.popleft()

    def _prune_timestamps(self, stamps: deque[float], now_mono: float) -> None:
        cutoff = now_mono - self.config.anomaly_window_seconds
        while stamps and stamps[0] < cutoff:
            stamps.popleft()

    def _append_jsonl(self, path_str: str, record: dict[str, Any]) -> None:
        if not path_str:
            return
        try:
            path = Path(path_str)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _get_or_create_session_locked(self, session_id: str) -> _SessionTrack:
        track = self._sessions.get(session_id)
        if track is None:
            track = _SessionTrack(session_id=session_id)
            self._sessions[session_id] = track
        return track

    def _get_or_create_container_locked(self, container_name: str | None = None) -> _ContainerTrack:
        cname = (container_name or self.config.target_container_name).strip() or self.config.target_container_name
        track = self._containers.get(cname)
        if track is None:
            track = _ContainerTrack(container_name=cname)
            self._containers[cname] = track
        return track

    # ------------------------------------------------------------------
    # Unified Alert Management
    # ------------------------------------------------------------------

    def record_alert(
        self,
        *,
        severity: AlertSeverity,
        source: str,
        category: str,
        session_id: str,
        trace_id: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> ZeroTrustAlert:
        """Create, store, and persist a structured `ZeroTrustAlert`."""
        alert = ZeroTrustAlert(
            alert_id=f"zta-{uuid.uuid4().hex[:12]}",
            timestamp_utc=utc_now_iso(),
            severity=severity,
            source=source,
            category=category,
            session_id=session_id,
            trace_id=trace_id,
            message=message,
            details=dict(details or {}),
        )
        with self._lock:
            self._alerts.append(alert)
            self._total_alerts_emitted += 1
        self._append_jsonl(self.config.alerts_log_path, alert.to_dict())
        return alert

    def ingest_external_alert(self, payload: dict[str, Any]) -> tuple[ZeroTrustAlert, AnomalyAssessment | None]:
        """
        Ingest an alert forwarded from Egress Proxy (`TB5`) or Host Monitor.
        CRITICAL Honeytoken leak alerts trigger immediate quarantine when configured.
        """
        raw_sev = str(payload.get("severity", AlertSeverity.WARN.value)).strip().upper()
        try:
            severity = AlertSeverity(raw_sev)
        except ValueError:
            severity = AlertSeverity.WARN

        source = str(payload.get("source", "external")).strip()
        category = str(payload.get("category", "zero_trust_alert")).strip()
        session_id = str(payload.get("session_id", "egress-tb5")).strip()
        trace_id = str(payload.get("trace_id", session_id)).strip()
        message = str(payload.get("message", "Zero-Trust alert received")).strip()
        details = payload.get("details") if isinstance(payload.get("details"), dict) else {}

        alert = self.record_alert(
            severity=severity,
            source=source,
            category=category,
            session_id=session_id,
            trace_id=trace_id,
            message=message,
            details=details,
        )

        assessment: AnomalyAssessment | None = None
        if category == "honeytoken_exfiltration_blocked" or (
            severity == AlertSeverity.CRITICAL and "honeytoken" in category.lower()
        ):
            if self.config.quarantine_on_honeytoken_leak:
                assessment = self.quarantine_session(
                    session_id,
                    reason=message,
                    trace_id=trace_id,
                    source=source,
                    quarantine_container=True,
                )
        elif severity in (AlertSeverity.WARN, AlertSeverity.HIGH):
            weight = 25.0 if "egress" in category.lower() else SESSION_EVENT_WEIGHTS["external_warn_alert"]
            assessment = self.record_session_event(
                session_id=session_id,
                category=category,
                weight=weight,
                trace_id=trace_id,
                reason=message,
                source=source,
            )

        return alert, assessment

    # ------------------------------------------------------------------
    # Container-Level Seccomp Syscall Tracking
    # ------------------------------------------------------------------

    def record_syscall_event(self, event: SyscallEvent) -> AnomalyAssessment:
        """
        Ingest a single Seccomp syscall event for a container, update its sliding-window
        anomaly score, persist telemetry, and compute the graduated containment directive.
        """
        t0 = time.perf_counter()
        now_mono = time.monotonic()
        alert: ZeroTrustAlert | None = None

        with self._lock:
            track = self._get_or_create_container_locked(event.container_name)
            prev_state = track.state

            self._prune_window_entries(track.syscall_entries, now_mono)
            self._prune_timestamps(track.routine_net_timestamps, now_mono)

            self._total_syscalls_ingested += 1
            track.total_syscalls += 1
            track.last_updated_utc = utc_now_iso()

            effective_weight = event.risk_weight
            effective_high_risk = event.is_high_risk

            if event.risk_tier == "routine_net":
                track.routine_net_timestamps.append(now_mono)
                flood_limit = max(120, self.config.max_high_risk_syscalls_per_window * 6)
                if len(track.routine_net_timestamps) > flood_limit:
                    effective_weight = 2.0
                    effective_high_risk = True

            if effective_high_risk:
                self._total_high_risk_syscalls += 1
                track.total_high_risk_syscalls += 1

            track.syscall_entries.append(
                _WindowEntry(
                    mono_ts=now_mono,
                    weight=effective_weight,
                    category=event.syscall_name,
                    is_high_risk=effective_high_risk,
                )
            )

            score = sum(e.weight for e in track.syscall_entries)
            high_risk_in_window = sum(1 for e in track.syscall_entries if e.is_high_risk)
            window_count = len(track.syscall_entries)
            track.last_score = score

            new_state = self._state_for_score(
                score,
                quarantined=track.quarantined,
                high_risk_count=high_risk_in_window,
                enforce_syscall_cap=True,
            )

            # Latch quarantine so critical container compromise never auto-clears silently
            if new_state == AnomalyState.QUARANTINE and not track.quarantined:
                track.quarantined = True
                track.quarantined_at_utc = utc_now_iso()
                track.quarantine_reason = (
                    f"Seccomp anomaly threshold exceeded on container '{track.container_name}' "
                    f"(syscall={event.syscall_name}, action={event.action_name}, "
                    f"score={score:.1f}, high_risk_window={high_risk_in_window})"
                )
                self._total_quarantines += 1

            escalated = _STATE_RANK[new_state] > _STATE_RANK[prev_state]
            if new_state == AnomalyState.THROTTLE and escalated:
                self._total_throttles_applied += 1

            track.state = new_state
            containment = self._containment_for_state(new_state)

            record_dict = event.to_dict()
            record_dict.update(
                {
                    "anomaly_state": new_state.value,
                    "anomaly_score": round(score, 2),
                    "containment_action": containment.value,
                }
            )
            self._syscalls.append(record_dict)

        self._append_jsonl(self.config.syscall_log_path, record_dict)

        reason: str | None = None
        if new_state == AnomalyState.QUARANTINE:
            reason = track.quarantine_reason or (
                f"Container '{event.container_name}' quarantined due to Seccomp syscall anomaly "
                f"({event.syscall_name})"
            )
        elif new_state == AnomalyState.THROTTLE:
            reason = (
                f"Container '{event.container_name}' throttled: Seccomp anomaly score "
                f"{score:.1f} >= {self.config.throttle_score_threshold:.1f} "
                f"(trigger={event.syscall_name})"
            )
        elif new_state == AnomalyState.ALERT:
            reason = (
                f"Seccomp alert on '{event.container_name}': score={score:.1f}, "
                f"syscall={event.syscall_name} ({event.risk_tier})"
            )

        if escalated or (new_state == AnomalyState.QUARANTINE and event.risk_tier == "escape_denied"):
            sev = {
                AnomalyState.ALERT: AlertSeverity.WARN,
                AnomalyState.THROTTLE: AlertSeverity.HIGH,
                AnomalyState.QUARANTINE: AlertSeverity.CRITICAL,
            }.get(new_state, AlertSeverity.INFO)
            alert = self.record_alert(
                severity=sev,
                source="seccomp_anomaly_tracker",
                category=f"seccomp_{new_state.value}",
                session_id=f"container:{event.container_name}",
                trace_id=event.event_id,
                message=reason or f"Seccomp anomaly escalation to {new_state.value}",
                details={
                    "container_name": event.container_name,
                    "syscall_name": event.syscall_name,
                    "syscall_nr": event.syscall_nr,
                    "action_name": event.action_name,
                    "risk_tier": event.risk_tier,
                    "pid": event.pid,
                    "uid": event.uid,
                    "comm": event.comm,
                    "exe": event.exe,
                    "score": round(score, 2),
                    "high_risk_count": high_risk_in_window,
                    "containment_action": containment.value,
                },
            )

        if new_state == AnomalyState.QUARANTINE:
            policy_decision = "zero_trust_anomaly_quarantined"
            blocked = True
            throttle_ms = 0
        elif new_state == AnomalyState.THROTTLE:
            policy_decision = "zero_trust_anomaly_throttled"
            blocked = False
            throttle_ms = self.config.throttle_delay_ms
        elif new_state == AnomalyState.ALERT:
            policy_decision = "zero_trust_anomaly_alert"
            blocked = False
            throttle_ms = 0
        else:
            policy_decision = "zero_trust_anomaly_ok"
            blocked = False
            throttle_ms = 0

        return AnomalyAssessment(
            scope="container",
            target_id=event.container_name,
            state=new_state,
            previous_state=prev_state,
            escalated=escalated,
            score=score,
            window_event_count=window_count,
            high_risk_count=high_risk_in_window,
            containment_action=containment,
            throttle_delay_ms=throttle_ms,
            blocked=blocked,
            policy_decision=policy_decision,
            reason=reason,
            alert=alert,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def record_syscall_batch(self, events: list[SyscallEvent]) -> AnomalyAssessment | None:
        """Process a micro-batch of Seccomp syscall events and return the final/highest state."""
        last: AnomalyAssessment | None = None
        for event in events:
            last = self.record_syscall_event(event)
        return last

    # ------------------------------------------------------------------
    # Session-Level Behavioral Anomaly Tracking (Invoked by ZeroTrustEngine)
    # ------------------------------------------------------------------

    def evaluate_session_pre_call(
        self,
        session_id: str,
        *,
        trace_id: str = "unknown",
        tool_name: str = "unknown",
        container_name: str | None = None,
    ) -> AnomalyAssessment:
        """
        Pre-execution behavioral gate combining BOTH the calling session's anomaly state
        and the sandbox container's Seccomp anomaly state.
        """
        t0 = time.perf_counter()
        now_mono = time.monotonic()
        alert: ZeroTrustAlert | None = None

        with self._lock:
            strack = self._get_or_create_session_locked(session_id)
            ctrack = self._get_or_create_container_locked(container_name)

            prev_state = strack.state
            self._prune_timestamps(strack.tool_call_timestamps, now_mono)
            self._prune_window_entries(strack.risk_events, now_mono)
            self._prune_window_entries(ctrack.syscall_entries, now_mono)

            strack.tool_call_timestamps.append(now_mono)
            strack.total_tool_calls += 1
            strack.last_updated_utc = utc_now_iso()

            call_count = len(strack.tool_call_timestamps)
            if call_count > self.config.max_tool_calls_per_window:
                strack.risk_events.append(
                    _WindowEntry(
                        mono_ts=now_mono,
                        weight=SESSION_EVENT_WEIGHTS["tool_rate_excess"],
                        category="tool_rate_excess",
                        is_high_risk=True,
                    )
                )

            session_score = sum(e.weight for e in strack.risk_events)
            session_hr = sum(1 for e in strack.risk_events if e.is_high_risk)
            strack.last_score = session_score

            session_state = self._state_for_score(
                session_score,
                quarantined=strack.quarantined,
                high_risk_count=session_hr,
                enforce_syscall_cap=False,
            )
            if session_state == AnomalyState.QUARANTINE and not strack.quarantined:
                strack.quarantined = True
                strack.quarantined_at_utc = utc_now_iso()
                strack.quarantine_reason = (
                    f"Session '{session_id}' exceeded anomaly quarantine threshold "
                    f"(score={session_score:.1f}, calls_in_window={call_count})"
                )
                self._total_quarantines += 1
            strack.state = session_state

            # Recompute container state in case non-quarantine container score decayed
            container_score = sum(e.weight for e in ctrack.syscall_entries)
            container_hr = sum(1 for e in ctrack.syscall_entries if e.is_high_risk)
            ctrack.last_score = container_score
            container_state = self._state_for_score(
                container_score,
                quarantined=ctrack.quarantined,
                high_risk_count=container_hr,
                enforce_syscall_cap=True,
            )
            ctrack.state = container_state

            # Effective decision takes the stricter of session vs container state
            if _STATE_RANK[container_state] > _STATE_RANK[session_state]:
                effective_state = container_state
                effective_score = max(session_score, container_score)
                reason_source = f"container '{ctrack.container_name}' ({ctrack.quarantine_reason or 'Seccomp anomaly'})"
            else:
                effective_state = session_state
                effective_score = max(session_score, container_score)
                reason_source = (
                    strack.quarantine_reason
                    or f"session '{session_id}' (score={session_score:.1f}, calls={call_count})"
                )

            escalated = _STATE_RANK[effective_state] > _STATE_RANK[prev_state]
            if effective_state == AnomalyState.THROTTLE:
                strack.total_throttles += 1
                self._total_throttles_applied += 1
            elif effective_state == AnomalyState.QUARANTINE:
                strack.total_blocks += 1

            containment = self._containment_for_state(effective_state)

        reason: str | None = None
        if effective_state == AnomalyState.QUARANTINE:
            policy_decision = "zero_trust_anomaly_quarantined"
            blocked = True
            throttle_ms = 0
            reason = f"Zero-Trust Anomaly Quarantine active: {reason_source}"
        elif effective_state == AnomalyState.THROTTLE:
            policy_decision = "zero_trust_anomaly_throttled"
            blocked = False
            throttle_ms = self.config.throttle_delay_ms
            reason = (
                f"Zero-Trust Anomaly Throttling ({throttle_ms}ms): {reason_source}"
            )
        elif effective_state == AnomalyState.ALERT:
            policy_decision = "zero_trust_anomaly_alert"
            blocked = False
            throttle_ms = 0
            reason = f"Zero-Trust Anomaly Alert: {reason_source}"
        else:
            policy_decision = "zero_trust_anomaly_ok"
            blocked = False
            throttle_ms = 0

        if escalated and effective_state != AnomalyState.NORMAL:
            sev = {
                AnomalyState.ALERT: AlertSeverity.WARN,
                AnomalyState.THROTTLE: AlertSeverity.HIGH,
                AnomalyState.QUARANTINE: AlertSeverity.CRITICAL,
            }[effective_state]
            alert = self.record_alert(
                severity=sev,
                source="session_anomaly_tracker",
                category=f"session_{effective_state.value}",
                session_id=session_id,
                trace_id=trace_id,
                message=reason or f"Session escalated to {effective_state.value}",
                details={
                    "tool_name": tool_name,
                    "session_score": round(session_score, 2),
                    "container_score": round(container_score, 2),
                    "calls_in_window": call_count,
                    "containment_action": containment.value,
                },
            )

        return AnomalyAssessment(
            scope="session",
            target_id=session_id,
            state=effective_state,
            previous_state=prev_state,
            escalated=escalated,
            score=effective_score,
            window_event_count=call_count,
            high_risk_count=session_hr + container_hr,
            containment_action=containment,
            throttle_delay_ms=throttle_ms,
            blocked=blocked,
            policy_decision=policy_decision,
            reason=reason,
            alert=alert,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def record_session_event(
        self,
        *,
        session_id: str,
        category: str,
        weight: float | None = None,
        trace_id: str = "unknown",
        reason: str | None = None,
        source: str = "zero_trust_engine",
    ) -> AnomalyAssessment:
        """Record a security violation for `session_id` (e.g. egress/TTL denial) and update state."""
        t0 = time.perf_counter()
        now_mono = time.monotonic()
        delta = float(
            weight
            if weight is not None
            else SESSION_EVENT_WEIGHTS.get(category, 20.0)
        )
        alert: ZeroTrustAlert | None = None

        with self._lock:
            strack = self._get_or_create_session_locked(session_id)
            prev_state = strack.state
            self._prune_window_entries(strack.risk_events, now_mono)
            strack.risk_events.append(
                _WindowEntry(
                    mono_ts=now_mono,
                    weight=delta,
                    category=category,
                    is_high_risk=delta >= 20.0,
                )
            )
            strack.last_updated_utc = utc_now_iso()
            score = sum(e.weight for e in strack.risk_events)
            hr_count = sum(1 for e in strack.risk_events if e.is_high_risk)
            strack.last_score = score

            new_state = self._state_for_score(
                score,
                quarantined=strack.quarantined,
                high_risk_count=hr_count,
            )
            if new_state == AnomalyState.QUARANTINE and not strack.quarantined:
                strack.quarantined = True
                strack.quarantined_at_utc = utc_now_iso()
                strack.quarantine_reason = (
                    reason
                    or f"Session '{session_id}' quarantined after repeated '{category}' (score={score:.1f})"
                )
                self._total_quarantines += 1
            escalated = _STATE_RANK[new_state] > _STATE_RANK[prev_state]
            strack.state = new_state
            containment = self._containment_for_state(new_state)
            window_count = len(strack.risk_events)

        if escalated and new_state != AnomalyState.NORMAL:
            sev = {
                AnomalyState.ALERT: AlertSeverity.WARN,
                AnomalyState.THROTTLE: AlertSeverity.HIGH,
                AnomalyState.QUARANTINE: AlertSeverity.CRITICAL,
            }[new_state]
            alert = self.record_alert(
                severity=sev,
                source=source,
                category=f"session_{new_state.value}",
                session_id=session_id,
                trace_id=trace_id,
                message=reason or f"Session '{session_id}' escalated to {new_state.value} via {category}",
                details={
                    "trigger_category": category,
                    "weight_added": delta,
                    "score": round(score, 2),
                    "containment_action": containment.value,
                },
            )

        if new_state == AnomalyState.QUARANTINE:
            pdec = "zero_trust_anomaly_quarantined"
            blocked = True
            throttle_ms = 0
        elif new_state == AnomalyState.THROTTLE:
            pdec = "zero_trust_anomaly_throttled"
            blocked = False
            throttle_ms = self.config.throttle_delay_ms
        elif new_state == AnomalyState.ALERT:
            pdec = "zero_trust_anomaly_alert"
            blocked = False
            throttle_ms = 0
        else:
            pdec = "zero_trust_anomaly_ok"
            blocked = False
            throttle_ms = 0

        return AnomalyAssessment(
            scope="session",
            target_id=session_id,
            state=new_state,
            previous_state=prev_state,
            escalated=escalated,
            score=score,
            window_event_count=window_count,
            high_risk_count=hr_count,
            containment_action=containment,
            throttle_delay_ms=throttle_ms,
            blocked=blocked,
            policy_decision=pdec,
            reason=reason,
            alert=alert,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def quarantine_session(
        self,
        session_id: str,
        *,
        reason: str,
        trace_id: str = "unknown",
        source: str = "zero_trust_engine",
        quarantine_container: bool = False,
        container_name: str | None = None,
    ) -> AnomalyAssessment:
        """Immediately latch `AnomalyState.QUARANTINE` on a session (and optionally container)."""
        t0 = time.perf_counter()
        now_mono = time.monotonic()

        with self._lock:
            strack = self._get_or_create_session_locked(session_id)
            prev_state = strack.state
            was_quarantined = strack.quarantined
            strack.quarantined = True
            strack.quarantine_reason = reason
            strack.quarantined_at_utc = utc_now_iso()
            strack.state = AnomalyState.QUARANTINE
            strack.risk_events.append(
                _WindowEntry(
                    mono_ts=now_mono,
                    weight=self.config.quarantine_score_threshold,
                    category="quarantine",
                    is_high_risk=True,
                )
            )
            strack.last_score = max(strack.last_score, self.config.quarantine_score_threshold)
            strack.last_updated_utc = utc_now_iso()
            if not was_quarantined:
                self._total_quarantines += 1

            if quarantine_container:
                ctrack = self._get_or_create_container_locked(container_name)
                ctrack.quarantined = True
                ctrack.quarantine_reason = reason
                ctrack.quarantined_at_utc = utc_now_iso()
                ctrack.state = AnomalyState.QUARANTINE
                ctrack.last_score = max(ctrack.last_score, self.config.quarantine_score_threshold)
                ctrack.last_updated_utc = utc_now_iso()

            containment = self._containment_for_state(AnomalyState.QUARANTINE)
            score = strack.last_score
            hr_count = sum(1 for e in strack.risk_events if e.is_high_risk)
            window_count = len(strack.risk_events)

        alert = self.record_alert(
            severity=AlertSeverity.CRITICAL,
            source=source,
            category="session_quarantined",
            session_id=session_id,
            trace_id=trace_id,
            message=f"CRITICAL Quarantine: {reason}",
            details={
                "quarantine_container": quarantine_container,
                "container_name": container_name or self.config.target_container_name,
                "containment_action": containment.value,
            },
        )

        return AnomalyAssessment(
            scope="session",
            target_id=session_id,
            state=AnomalyState.QUARANTINE,
            previous_state=prev_state,
            escalated=prev_state != AnomalyState.QUARANTINE,
            score=score,
            window_event_count=window_count,
            high_risk_count=hr_count,
            containment_action=containment,
            throttle_delay_ms=0,
            blocked=True,
            policy_decision="zero_trust_anomaly_quarantined",
            reason=reason,
            alert=alert,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # ------------------------------------------------------------------
    # Operator Reset & Recovery (REST API / Phase 7 Dashboard)
    # ------------------------------------------------------------------

    def reset_session(self, session_id: str) -> bool:
        """Clear quarantine and sliding-window risk state for a session."""
        with self._lock:
            track = self._sessions.get(session_id)
            if track is None:
                return False
            track.tool_call_timestamps.clear()
            track.risk_events.clear()
            track.state = AnomalyState.NORMAL
            track.quarantined = False
            track.quarantine_reason = None
            track.quarantined_at_utc = None
            track.last_score = 0.0
            track.last_updated_utc = utc_now_iso()
            return True

    def reset_container(self, container_name: str | None = None) -> bool:
        """Clear quarantine and sliding-window syscall state for a container."""
        cname = (container_name or self.config.target_container_name).strip()
        with self._lock:
            track = self._containers.get(cname)
            if track is None:
                return False
            track.syscall_entries.clear()
            track.routine_net_timestamps.clear()
            track.state = AnomalyState.NORMAL
            track.quarantined = False
            track.quarantine_reason = None
            track.quarantined_at_utc = None
            track.last_score = 0.0
            track.last_updated_utc = utc_now_iso()
            return True

    # ------------------------------------------------------------------
    # Observability APIs (Guard REST & Phase 7 C# Dashboard)
    # ------------------------------------------------------------------

    def get_containment_directive(self, container_name: str | None = None) -> dict[str, Any]:
        """Return the latest host containment directive for `container_name`."""
        now_mono = time.monotonic()
        with self._lock:
            track = self._get_or_create_container_locked(container_name)
            self._prune_window_entries(track.syscall_entries, now_mono)
            score = sum(e.weight for e in track.syscall_entries)
            hr_count = sum(1 for e in track.syscall_entries if e.is_high_risk)
            state = self._state_for_score(
                score,
                quarantined=track.quarantined,
                high_risk_count=hr_count,
                enforce_syscall_cap=True,
            )
            track.state = state
            track.last_score = max(score, track.last_score if track.quarantined else 0.0)
            action = self._containment_for_state(state)
            return {
                "container_name": track.container_name,
                "state": state.value,
                "containment_action": action.value,
                "score": round(track.last_score, 2),
                "high_risk_syscalls_in_window": hr_count,
                "quarantined": track.quarantined,
                "quarantine_reason": track.quarantine_reason,
                "quarantined_at_utc": track.quarantined_at_utc,
                "throttle_delay_ms": self.config.throttle_delay_ms if state == AnomalyState.THROTTLE else 0,
                "updated_at_utc": track.last_updated_utc,
            }

    def get_session_state(self, session_id: str) -> dict[str, Any]:
        now_mono = time.monotonic()
        with self._lock:
            track = self._sessions.get(session_id)
            if track is None:
                return {
                    "session_id": session_id,
                    "state": AnomalyState.NORMAL.value,
                    "score": 0.0,
                    "quarantined": False,
                    "quarantine_reason": None,
                    "calls_in_window": 0,
                    "total_tool_calls": 0,
                    "total_throttles": 0,
                    "total_blocks": 0,
                }
            self._prune_timestamps(track.tool_call_timestamps, now_mono)
            self._prune_window_entries(track.risk_events, now_mono)
            score = sum(e.weight for e in track.risk_events)
            state = self._state_for_score(score, quarantined=track.quarantined)
            track.state = state
            return {
                "session_id": track.session_id,
                "state": state.value,
                "score": round(max(score, track.last_score if track.quarantined else 0.0), 2),
                "quarantined": track.quarantined,
                "quarantine_reason": track.quarantine_reason,
                "quarantined_at_utc": track.quarantined_at_utc,
                "calls_in_window": len(track.tool_call_timestamps),
                "total_tool_calls": track.total_tool_calls,
                "total_throttles": track.total_throttles,
                "total_blocks": track.total_blocks,
                "last_updated_utc": track.last_updated_utc,
            }

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            sids = list(self._sessions.keys())
        return [self.get_session_state(sid) for sid in sids]

    def list_syscalls(
        self,
        *,
        limit: int = 100,
        container_name: str | None = None,
        high_risk_only: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._syscalls)
        if container_name is not None:
            items = [x for x in items if x.get("container_name") == container_name]
        if high_risk_only:
            items = [x for x in items if x.get("is_high_risk")]
        return items[-limit:]

    def list_alerts(
        self,
        *,
        limit: int = 100,
        severity: str | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = [a.to_dict() for a in self._alerts]
        if severity is not None:
            sev_up = severity.strip().upper()
            items = [x for x in items if x.get("severity") == sev_up]
        if session_id is not None:
            items = [x for x in items if x.get("session_id") == session_id]
        return items[-limit:]

    def get_status(self) -> dict[str, Any]:
        directive = self.get_containment_directive(self.config.target_container_name)
        with self._lock:
            quarantined_sessions = [
                sid for sid, t in self._sessions.items() if t.quarantined
            ]
            return {
                "enabled": self.config.enforce_anomaly_tracker,
                "target_container": self.config.target_container_name,
                "container": directive,
                "thresholds": {
                    "window_seconds": self.config.anomaly_window_seconds,
                    "alert_score": self.config.alert_score_threshold,
                    "throttle_score": self.config.throttle_score_threshold,
                    "quarantine_score": self.config.quarantine_score_threshold,
                    "throttle_delay_ms": self.config.throttle_delay_ms,
                    "max_tool_calls_per_window": self.config.max_tool_calls_per_window,
                    "max_high_risk_syscalls_per_window": self.config.max_high_risk_syscalls_per_window,
                    "container_stop_on_quarantine": self.config.container_stop_on_quarantine,
                },
                "tracked_session_count": len(self._sessions),
                "quarantined_session_count": len(quarantined_sessions),
                "quarantined_sessions": quarantined_sessions,
                "counters": {
                    "total_syscalls_ingested": self._total_syscalls_ingested,
                    "total_high_risk_syscalls": self._total_high_risk_syscalls,
                    "total_alerts_emitted": self._total_alerts_emitted,
                    "total_throttles_applied": self._total_throttles_applied,
                    "total_quarantines": self._total_quarantines,
                },
            }
