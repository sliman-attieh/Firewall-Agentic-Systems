#!/usr/bin/env python3
"""
Task [6.3]: Parrot OS Host Seccomp (`SCMP_ACT_LOG`) Audit Monitor & Containment Enforcer.

Runs passively on the Parrot OS Linux host (outside the untrusted Agent container) with
zero runtime impact on normal container syscalls (replaces high-overhead `strace` with
kernel-native Seccomp `SCMP_ACT_LOG` + `auditd`/`dmesg` log streaming).

Workflow:
  1. Streams Linux Seccomp audit lines from `/var/log/audit/audit.log` (handling log
     rotation via inode checks) with automatic fallback to `dmesg --follow` (or `--input-file`
     for deterministic offline verification).
  2. Filters events strictly to the target container (`ztcf_agent`) using dedicated
     container UID (`10001`, resilient even for millisecond-lived child processes) and/or
     container PID/cgroup membership, ignoring unrelated Parrot OS host activity.
  3. Sends normalized events in non-blocking micro-batches to Zone 3 Guard
     (`POST http://127.0.0.1:8000/zerotrust/syscalls/ingest`), falling back automatically
     to an embedded local `AnomalyTracker` if Guard is temporarily unreachable.
  4. Executes graduated host containment when `--enforce-docker` is enabled:
       - `alert`           -> structured local + Guard warning telemetry
       - `throttle`        -> `docker update --cpus=<throttle_cpus> <container>`
       - `pause_container` -> `docker pause <container>`
       - `stop_container`  -> `docker stop -t <stop_timeout> <container>`
  5. Supports `--restore` to cleanly lift CPU throttling and unpause/start `<container>`
     after testing or a Live Demo.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any, Callable
import urllib.error
import urllib.request

# Ensure `zero_trust` package is importable whether run from repo root or host_monitor/
_THIS_DIR = Path(__file__).resolve().parent
_PKG_ROOT = _THIS_DIR.parent
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from zero_trust.anomaly_tracker import (  # noqa: E402
    AnomalyTracker,
    SyscallEvent,
    parse_seccomp_audit_line,
)
from zero_trust.models import (  # noqa: E402
    ContainmentActionType,
    ZeroTrustConfig,
    utc_now_iso,
)

_CONTAINMENT_SEVERITY_RANK: dict[str, int] = {
    ContainmentActionType.NONE.value: 0,
    ContainmentActionType.ALERT.value: 1,
    ContainmentActionType.THROTTLE.value: 2,
    ContainmentActionType.PAUSE_CONTAINER.value: 3,
    ContainmentActionType.STOP_CONTAINER.value: 4,
}


@dataclass
class HostMonitorConfig:
    """Configuration for the Parrot OS Seccomp Host Monitor."""

    container_name: str = "ztcf_agent"
    target_uid: int = 10001
    source: str = "auto"  # "auto" | "auditd" | "dmesg" | "file"
    audit_log_path: str = "/var/log/audit/audit.log"
    input_file: str | None = None
    guard_url: str = "http://127.0.0.1:8000"
    guard_timeout_seconds: float = 2.0
    enforce_docker: bool = False
    throttle_cpus: str = "0.25"
    stop_timeout_seconds: int = 2
    batch_interval_ms: int = 100
    poll_interval_ms: int = 50
    max_batch_size: int = 50
    from_start: bool = False
    once: bool = False
    monitor_log_path: str = "/tmp/ztcf_host_seccomp_monitor.jsonl"


def _default_run_cmd(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


class DockerContainmentExecutor:
    """Executes idempotent, graduated Docker containment directives on the host."""

    def __init__(
        self,
        container_name: str,
        *,
        enforce: bool = False,
        throttle_cpus: str = "0.25",
        stop_timeout_seconds: int = 2,
        cmd_runner: Callable[[list[str], float], tuple[int, str, str]] = _default_run_cmd,
    ) -> None:
        self.container_name = container_name
        self.enforce = enforce
        self.throttle_cpus = throttle_cpus
        self.stop_timeout_seconds = stop_timeout_seconds
        self._run_cmd = cmd_runner
        self._applied_action: str = ContainmentActionType.NONE.value
        self.executed_commands: list[list[str]] = []

    @property
    def applied_action(self) -> str:
        return self._applied_action

    def reset_tracking(self) -> None:
        self._applied_action = ContainmentActionType.NONE.value

    def apply(self, action: str, *, reason: str = "") -> dict[str, Any]:
        """Apply a containment action if it escalates beyond the currently applied level."""
        normalized = str(action or ContainmentActionType.NONE.value).strip().lower()
        new_rank = _CONTAINMENT_SEVERITY_RANK.get(normalized, 0)
        cur_rank = _CONTAINMENT_SEVERITY_RANK.get(self._applied_action, 0)

        if new_rank <= 1 or new_rank <= cur_rank:
            return {
                "container_name": self.container_name,
                "action": normalized,
                "executed": False,
                "dry_run": not self.enforce,
                "skipped_reason": "already_applied_or_non_enforcing",
            }

        cmd: list[str]
        if normalized == ContainmentActionType.THROTTLE.value:
            cmd = [
                "docker",
                "update",
                f"--cpus={self.throttle_cpus}",
                self.container_name,
            ]
        elif normalized == ContainmentActionType.PAUSE_CONTAINER.value:
            cmd = ["docker", "pause", self.container_name]
        elif normalized == ContainmentActionType.STOP_CONTAINER.value:
            cmd = [
                "docker",
                "stop",
                "-t",
                str(self.stop_timeout_seconds),
                self.container_name,
            ]
        else:
            return {
                "container_name": self.container_name,
                "action": normalized,
                "executed": False,
                "dry_run": not self.enforce,
            }

        self._applied_action = normalized
        if not self.enforce:
            return {
                "container_name": self.container_name,
                "action": normalized,
                "command": cmd,
                "executed": False,
                "dry_run": True,
                "reason": reason,
            }

        self.executed_commands.append(cmd)
        rc, stdout, stderr = self._run_cmd(cmd, 15.0)
        return {
            "container_name": self.container_name,
            "action": normalized,
            "command": cmd,
            "executed": True,
            "dry_run": False,
            "returncode": rc,
            "stdout": stdout,
            "stderr": stderr,
            "reason": reason,
        }

    def restore(self) -> list[dict[str, Any]]:
        """Lift CPU throttling and unpause/start the container after a test or demo."""
        results: list[dict[str, Any]] = []
        for cmd in (
            ["docker", "unpause", self.container_name],
            ["docker", "start", self.container_name],
            ["docker", "update", "--cpus=0", self.container_name],
        ):
            rc, stdout, stderr = self._run_cmd(cmd, 15.0)
            results.append(
                {
                    "command": cmd,
                    "returncode": rc,
                    "stdout": stdout,
                    "stderr": stderr,
                }
            )
        self.reset_tracking()
        return results


class SeccompAuditMonitor:
    """Host-side Seccomp audit reader, Guard event forwarder, and containment enforcer."""

    def __init__(
        self,
        config: HostMonitorConfig,
        *,
        local_tracker: AnomalyTracker | None = None,
        containment_executor: DockerContainmentExecutor | None = None,
        http_poster: Callable[[str, dict[str, Any], float], dict[str, Any]] | None = None,
    ) -> None:
        self.config = config
        if local_tracker is None:
            zt_cfg = ZeroTrustConfig.from_env()
            zt_cfg.target_container_name = config.container_name
            zt_cfg.syscall_log_path = ""
            zt_cfg.alerts_log_path = ""
            self.local_tracker = AnomalyTracker(zt_cfg)
        else:
            self.local_tracker = local_tracker

        self.containment = containment_executor or DockerContainmentExecutor(
            config.container_name,
            enforce=config.enforce_docker,
            throttle_cpus=config.throttle_cpus,
            stop_timeout_seconds=config.stop_timeout_seconds,
        )
        self._http_poster = http_poster or self._post_json_to_guard

        self._stop_requested = False
        self._container_id_prefix: str | None = None
        self._container_main_pid: int | None = None
        self._last_docker_inspect_mono: float = 0.0

        self.events_matched = 0
        self.events_ignored = 0
        self.batches_forwarded = 0
        self.local_fallback_batches = 0

    def request_stop(self) -> None:
        self._stop_requested = True

    def _emit_log(self, payload: dict[str, Any]) -> None:
        record = {
            "timestamp_utc": utc_now_iso(),
            "service": "seccomp_audit_monitor",
            "container_name": self.config.container_name,
            **payload,
        }
        line = json.dumps(record, ensure_ascii=False)
        print(line, flush=True)
        if self.config.monitor_log_path:
            try:
                p = Path(self.config.monitor_log_path)
                p.parent.mkdir(parents=True, exist_ok=True)
                with p.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass

    def _refresh_container_identity(self) -> None:
        now = time.monotonic()
        if now - self._last_docker_inspect_mono < 15.0:
            return
        self._last_docker_inspect_mono = now
        try:
            proc = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{.Id}} {{.State.Pid}}",
                    self.config.container_name,
                ],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                parts = proc.stdout.strip().split()
                if parts:
                    self._container_id_prefix = parts[0][:12]
                if len(parts) > 1 and parts[1].isdigit():
                    self._container_main_pid = int(parts[1])
        except Exception:
            pass

    def belongs_to_target_container(self, event: SyscallEvent) -> bool:
        """
        Determine whether a parsed Seccomp audit event originated inside `ztcf_agent`.

        Primary attribution uses the container's dedicated UID (`10001`), which catches
        even sub-millisecond child processes that exit before `/proc/<pid>` can be read,
        supplemented by live `/proc/<pid>/cgroup` container-ID verification on Linux.
        """
        if self.config.target_uid >= 0 and event.uid == self.config.target_uid:
            return True

        if self._container_main_pid and event.pid == self._container_main_pid:
            return True

        if self._container_id_prefix and event.pid > 0 and os.name == "posix":
            cgroup_path = Path(f"/proc/{event.pid}/cgroup")
            try:
                if cgroup_path.exists():
                    content = cgroup_path.read_text(encoding="utf-8", errors="ignore")
                    if self._container_id_prefix in content:
                        return True
            except OSError:
                pass

        return self.config.target_uid < 0

    def _post_json_to_guard(
        self,
        url: str,
        payload: dict[str, Any],
        timeout: float,
    ) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}

    def process_line(self, line: str, *, source: str = "auditd") -> SyscallEvent | None:
        """Parse and filter a single audit/dmesg line for the target container."""
        event = parse_seccomp_audit_line(
            line,
            default_container=self.config.container_name,
            source=source,
        )
        if event is None:
            return None
        if not self.belongs_to_target_container(event):
            self.events_ignored += 1
            return None
        self.events_matched += 1
        return event

    def dispatch_batch(self, events: list[SyscallEvent]) -> dict[str, Any]:
        """
        Forward a micro-batch of matched Seccomp events to Guard (with local fallback)
        and enforce any resulting containment directive.
        """
        if not events:
            return {"count": 0, "containment_action": ContainmentActionType.NONE.value}

        guard_base = self.config.guard_url.rstrip("/")
        response_data: dict[str, Any] | None = None
        used_fallback = False

        if guard_base:
            endpoint = f"{guard_base}/zerotrust/syscalls/ingest"
            payload = {
                "container_name": self.config.container_name,
                "events": [e.to_dict() for e in events],
            }
            try:
                response_data = self._http_poster(
                    endpoint, payload, self.config.guard_timeout_seconds
                )
                self.batches_forwarded += 1
            except Exception as exc:
                used_fallback = True
                self.local_fallback_batches += 1
                self._emit_log(
                    {
                        "event": "guard_unreachable_local_fallback",
                        "endpoint": endpoint,
                        "error": str(exc),
                        "batch_size": len(events),
                    }
                )

        if response_data is None:
            assessment = self.local_tracker.record_syscall_batch(events)
            response_data = (
                assessment.to_dict()
                if assessment is not None
                else {
                    "state": "normal",
                    "containment_action": ContainmentActionType.NONE.value,
                    "score": 0.0,
                }
            )
            used_fallback = True
        else:
            # Keep local tracker synchronized as passive shadow state
            self.local_tracker.record_syscall_batch(events)

        action = str(
            response_data.get("containment_action") or ContainmentActionType.NONE.value
        ).lower()
        state = str(response_data.get("state") or "normal").lower()
        reason = str(response_data.get("reason") or "")

        containment_result = self.containment.apply(action, reason=reason)

        if state != "normal" or containment_result.get("executed"):
            self._emit_log(
                {
                    "event": "seccomp_anomaly_assessment",
                    "batch_size": len(events),
                    "syscalls": [e.syscall_name for e in events],
                    "state": state,
                    "score": response_data.get("score"),
                    "containment_action": action,
                    "used_local_fallback": used_fallback,
                    "containment_result": containment_result,
                }
            )

        return {
            "count": len(events),
            "used_local_fallback": used_fallback,
            "assessment": response_data,
            "containment": containment_result,
        }

    def run_file_once(self, file_path: str | Path, *, source: str = "file") -> list[dict[str, Any]]:
        """Read a log file once from start to finish (ideal for testing and forensic replay)."""
        results: list[dict[str, Any]] = []
        batch: list[SyscallEvent] = []
        path = Path(file_path)
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                ev = self.process_line(line, source=source)
                if ev is None:
                    continue
                batch.append(ev)
                if ev.risk_tier == "escape_denied" or len(batch) >= self.config.max_batch_size:
                    results.append(self.dispatch_batch(batch))
                    batch = []
        if batch:
            results.append(self.dispatch_batch(batch))
        return results

    def _tail_file(self, file_path: str | Path, *, source: str) -> None:
        path = Path(file_path)
        poll_sec = max(0.01, self.config.poll_interval_ms / 1000.0)
        batch_sec = max(0.02, self.config.batch_interval_ms / 1000.0)

        while not path.exists() and not self._stop_requested:
            self._emit_log({"event": "waiting_for_log_file", "path": str(path)})
            time.sleep(1.0)
        if self._stop_requested:
            return

        fh = path.open("r", encoding="utf-8", errors="replace")
        try:
            inode = os.fstat(fh.fileno()).st_ino
            if not self.config.from_start:
                fh.seek(0, os.SEEK_END)

            batch: list[SyscallEvent] = []
            last_flush = time.monotonic()

            while not self._stop_requested:
                self._refresh_container_identity()
                line = fh.readline()
                if line:
                    ev = self.process_line(line, source=source)
                    if ev is not None:
                        batch.append(ev)
                        if (
                            ev.risk_tier == "escape_denied"
                            or len(batch) >= self.config.max_batch_size
                        ):
                            self.dispatch_batch(batch)
                            batch = []
                            last_flush = time.monotonic()
                    continue

                now = time.monotonic()
                if batch and (now - last_flush) >= batch_sec:
                    self.dispatch_batch(batch)
                    batch = []
                    last_flush = now

                # Handle auditd log rotation cleanly via inode comparison
                try:
                    if path.exists() and path.stat().st_ino != inode:
                        fh.close()
                        fh = path.open("r", encoding="utf-8", errors="replace")
                        inode = os.fstat(fh.fileno()).st_ino
                        continue
                except OSError:
                    pass

                time.sleep(poll_sec)

            if batch:
                self.dispatch_batch(batch)
        finally:
            fh.close()

    def _stream_dmesg(self) -> None:
        # `-W` / `--follow-new` (util-linux >= 2.33, standard on Debian/Parrot OS)
        # streams only new kernel ring-buffer lines without replaying boot history.
        cmd = ["dmesg", "--follow"] if self.config.from_start else ["dmesg", "--follow-new"]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if self._stop_requested:
                    break
                self._refresh_container_identity()
                ev = self.process_line(line, source="dmesg")
                if ev is not None:
                    self.dispatch_batch([ev])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    def run(self) -> None:
        """Main monitoring loop."""
        self._refresh_container_identity()
        src = self.config.source.lower()

        if self.config.input_file:
            src = "file"
        elif src == "auto":
            audit_path = Path(self.config.audit_log_path)
            if audit_path.exists() and os.access(audit_path, os.R_OK):
                src = "auditd"
            else:
                src = "dmesg"

        self._emit_log(
            {
                "event": "startup",
                "source": src,
                "target_uid": self.config.target_uid,
                "guard_url": self.config.guard_url,
                "enforce_docker": self.config.enforce_docker,
                "throttle_cpus": self.config.throttle_cpus,
                "audit_log_path": self.config.input_file or self.config.audit_log_path,
            }
        )

        if src == "file":
            target = self.config.input_file or self.config.audit_log_path
            if self.config.once:
                self.run_file_once(target, source="file")
            else:
                self._tail_file(target, source="file")
        elif src == "auditd":
            self._tail_file(self.config.audit_log_path, source="auditd")
        elif src == "dmesg":
            self._stream_dmesg()
        else:
            raise ValueError(f"Unsupported monitor source: {src}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-Trust Phase 6 Parrot OS Host Seccomp Audit Monitor"
    )
    parser.add_argument("--container", default="ztcf_agent", help="Target Docker container name")
    parser.add_argument(
        "--target-uid",
        type=int,
        default=10001,
        help="Dedicated UID of target container (10001 for ztcf_agent; -1 disables UID filter)",
    )
    parser.add_argument(
        "--source",
        choices=("auto", "auditd", "dmesg", "file"),
        default="auto",
        help="Audit log source (auto prefers /var/log/audit/audit.log, fallback dmesg)",
    )
    parser.add_argument(
        "--audit-log",
        default="/var/log/audit/audit.log",
        help="Path to auditd log file",
    )
    parser.add_argument(
        "--input-file",
        default=None,
        help="Optional log file path to read (switches source to file)",
    )
    parser.add_argument(
        "--guard-url",
        default="http://127.0.0.1:8000",
        help="Base URL of Zone 3 Guard FastAPI (empty string uses local tracker only)",
    )
    parser.add_argument(
        "--enforce-docker",
        action="store_true",
        help="Execute live Docker containment commands (update/pause/stop); default is dry-run",
    )
    parser.add_argument(
        "--throttle-cpus",
        default="0.25",
        help="CPU quota applied to container during THROTTLE state",
    )
    parser.add_argument(
        "--stop-timeout",
        type=int,
        default=2,
        help="Graceful stop timeout in seconds on QUARANTINE",
    )
    parser.add_argument(
        "--batch-interval-ms",
        type=int,
        default=100,
        help="Micro-batch flush interval in milliseconds",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Read log from beginning instead of tailing new lines",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Process --input-file once and exit",
    )
    parser.add_argument(
        "--log-path",
        default="/tmp/ztcf_host_seccomp_monitor.jsonl",
        help="Local JSONL log file for host monitor telemetry",
    )
    parser.add_argument(
        "--restore",
        action="store_true",
        help="Restore container (unpause, start, reset CPU quota) and exit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.restore:
        executor = DockerContainmentExecutor(args.container, enforce=True)
        results = executor.restore()
        print(json.dumps({"event": "container_restored", "results": results}, indent=2))
        return 0

    cfg = HostMonitorConfig(
        container_name=args.container,
        target_uid=args.target_uid,
        source=args.source,
        audit_log_path=args.audit_log,
        input_file=args.input_file,
        guard_url=args.guard_url,
        enforce_docker=args.enforce_docker,
        throttle_cpus=args.throttle_cpus,
        stop_timeout_seconds=args.stop_timeout,
        batch_interval_ms=args.batch_interval_ms,
        from_start=args.from_start,
        once=args.once,
        monitor_log_path=args.log_path,
    )
    monitor = SeccompAuditMonitor(cfg)

    def _handle_signal(_signum: int, _frame: Any) -> None:
        monitor.request_stop()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    monitor.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
