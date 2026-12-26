"""
Task [6.1]: Asyncio Zero-Trust TTL Manager (Default-Deny Ephemeral Permissions).

Core security invariants enforced:
  1. Default Deny: No session or tool holds standing permissions. Every privileged
     operation requires an active, unexpired, scope-bound TTLGrant.
  2. Time-Bounded Ephemeral Grants: Every grant carries a second-level TTL (e.g.,
     5s for `http_request`, 8s for `write_file`, 10s for `read_file`/`query_records`)
     enforced by a native `asyncio.Task` expiration timer PLUS a fail-closed
     monotonic clock check.
  3. Single-Use & Post-Execution Revocation: Consuming a grant (or finishing tool
     execution) cancels its expiry task and transitions the grant to CONSUMED/REVOKED
     so permissions never linger across turns.
  4. Emergency Session Quarantine: Upon Honeytoken leakage or critical syscall/session
     anomaly, `quarantine_session()` immediately revokes all active grants for that
     session and blocks all future grant requests.
  5. Thread-Safe Asyncio Bridge: Can attach directly to FastAPI's running `asyncio`
     event loop (`await manager.attach_loop()`), or transparently run a lightweight
     dedicated background `asyncio` event-loop thread when invoked synchronously
     from `ToolExecutor` or unit tests.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import posixpath
import threading
import time
from typing import Any
from urllib.parse import urlsplit
import uuid

from zero_trust.models import (
    TTLDecision,
    TTLGrant,
    TTLGrantStatus,
    TTLMode,
    ZeroTrustConfig,
    utc_now_iso,
)


def normalize_tool_scope(tool_name: str, arguments: dict[str, Any] | None = None) -> str:
    """
    Compute a canonical, deterministic resource scope string for a tool call so
    TTL grants are tightly bound to the exact intended target (least privilege).
    """
    args = arguments or {}
    tname = str(tool_name).strip().lower()

    if tname in ("read_file", "write_file"):
        raw_path = str(args.get("path", "")).strip().replace("\\", "/")
        if not raw_path:
            return "*"
        return posixpath.normpath(raw_path)

    if tname == "http_request":
        raw_url = str(args.get("url", "")).strip()
        if not raw_url:
            return "*"
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return raw_url
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        return f"{host}:{port}"

    if tname == "query_records":
        category = str(args.get("category") or "*").strip().lower()
        query = str(args.get("query") or "*").strip().lower()
        return f"{category}:{query}"

    return "*"


def _scope_matches(grant_scope: str, requested_scope: str) -> bool:
    """Return True if a grant's target_scope authorizes requested_scope."""
    g = grant_scope.strip()
    r = requested_scope.strip()
    if g == "*" or g == r:
        return True
    # Allow directory-prefix wildcard grants such as `/tmp/outputs/*`
    if g.endswith("/*"):
        prefix = g[:-1]  # keeps trailing `/`
        return r.startswith(prefix)
    return False


class TTLManager:
    """Asyncio-backed Default-Deny ephemeral permission manager."""

    def __init__(
        self,
        config: ZeroTrustConfig | None = None,
        history_maxlen: int = 1000,
    ) -> None:
        self.config = config or ZeroTrustConfig.from_env()
        self._lock = threading.RLock()
        self._active_grants: dict[str, TTLGrant] = {}
        self._all_grants: dict[str, TTLGrant] = {}
        self._history: deque[dict[str, Any]] = deque(maxlen=history_maxlen)
        self._quarantined_sessions: dict[str, dict[str, Any]] = {}
        self._expiry_tasks: dict[str, asyncio.Task[None]] = {}

        # Telemetry counters (for Phase 7 Dashboard & Phase 8 evaluation)
        self._total_issued = 0
        self._total_consumed = 0
        self._total_expired = 0
        self._total_revoked = 0
        self._total_denied = 0

        # Asyncio loop management (either attached external loop or internal daemon loop)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._owns_loop = False
        self._loop_thread: threading.Thread | None = None
        self._loop_ready = threading.Event()

    # ------------------------------------------------------------------
    # Asyncio event loop lifecycle
    # ------------------------------------------------------------------

    async def attach_loop(self) -> None:
        """Attach TTLManager timers to the caller's running asyncio loop (e.g. FastAPI)."""
        running = asyncio.get_running_loop()
        old_loop: asyncio.AbstractEventLoop | None = None
        old_thread: threading.Thread | None = None
        with self._lock:
            if self._loop is running:
                return
            if self._owns_loop and self._loop is not None:
                old_loop = self._loop
                old_thread = self._loop_thread
                self._expiry_tasks.clear()
                self._owns_loop = False
                self._loop_thread = None
            self._loop = running
            self._owns_loop = False
        if old_loop is not None:
            self._drain_and_stop_loop(old_loop, old_thread)

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        """
        Return the active asyncio loop for scheduling TTL expiration tasks.
        If called from an async coroutine without prior attach_loop(), binds to
        that loop; otherwise launches a dedicated lightweight asyncio daemon thread.
        """
        with self._lock:
            if self._loop is not None and not self._loop.is_closed():
                return self._loop

        try:
            running = asyncio.get_running_loop()
            with self._lock:
                self._loop = running
                self._owns_loop = False
            return running
        except RuntimeError:
            pass

        with self._lock:
            if self._loop is not None and not self._loop.is_closed():
                return self._loop

            self._loop_ready.clear()
            loop = asyncio.new_event_loop()
            self._loop = loop
            self._owns_loop = True

            def _run_loop() -> None:
                asyncio.set_event_loop(loop)
                self._loop_ready.set()
                loop.run_forever()

            self._loop_thread = threading.Thread(
                target=_run_loop,
                name="ztcf-ttl-asyncio-loop",
                daemon=True,
            )
            self._loop_thread.start()

        self._loop_ready.wait(timeout=5.0)
        return loop

    def _drain_and_stop_loop(
        self,
        loop: asyncio.AbstractEventLoop | None,
        thread: threading.Thread | None,
    ) -> None:
        """Cancel and await all pending tasks inside an owned loop before stopping it."""
        if loop is not None and not loop.is_closed():
            if loop.is_running():
                async def _drain_all() -> None:
                    current = asyncio.current_task()
                    pending = [t for t in asyncio.all_tasks(loop) if t is not current]
                    for task in pending:
                        task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)

                fut = asyncio.run_coroutine_threadsafe(_drain_all(), loop)
                try:
                    fut.result(timeout=2.0)
                except Exception:
                    pass
                loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        if loop is not None and not loop.is_closed():
            try:
                loop.close()
            except RuntimeError:
                pass

    def close(self) -> None:
        """Cancel all active asyncio TTL timers and stop the owned loop cleanly."""
        owned_loop: asyncio.AbstractEventLoop | None = None
        owned_thread: threading.Thread | None = None
        ext_loop: asyncio.AbstractEventLoop | None = None
        ext_tasks: list[asyncio.Task[None]] = []
        with self._lock:
            if self._owns_loop:
                owned_loop = self._loop
                owned_thread = self._loop_thread
                self._expiry_tasks.clear()
                self._loop = None
                self._loop_thread = None
                self._owns_loop = False
            elif self._loop is not None and not self._loop.is_closed():
                ext_loop = self._loop
                ext_tasks = list(self._expiry_tasks.values())
                self._expiry_tasks.clear()

        if owned_loop is not None:
            self._drain_and_stop_loop(owned_loop, owned_thread)
        elif ext_loop is not None and not ext_loop.is_closed():
            for task in ext_tasks:
                ext_loop.call_soon_threadsafe(task.cancel)

    async def close_async(self) -> None:
        """Async shutdown helper for FastAPI lifespan teardown."""
        owned_loop: asyncio.AbstractEventLoop | None = None
        owned_thread: threading.Thread | None = None
        with self._lock:
            tasks = list(self._expiry_tasks.values())
            self._expiry_tasks.clear()
            if self._owns_loop:
                owned_loop = self._loop
                owned_thread = self._loop_thread
                self._loop = None
                self._loop_thread = None
                self._owns_loop = False
        if owned_loop is not None:
            self._drain_and_stop_loop(owned_loop, owned_thread)
            return
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    # ------------------------------------------------------------------
    # Internal persistence & expiry scheduling
    # ------------------------------------------------------------------

    def _append_audit_log(self, event_type: str, grant: TTLGrant, extra: dict[str, Any] | None = None) -> None:
        record: dict[str, Any] = {
            "timestamp_utc": utc_now_iso(),
            "event_type": event_type,
            **grant.to_dict(),
        }
        if extra:
            record.update(extra)
        with self._lock:
            self._history.append(record)

        log_path_str = self.config.ttl_log_path
        if not log_path_str:
            return
        try:
            path = Path(log_path_str)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _schedule_expiry_task(self, grant_id: str, delay_seconds: float) -> None:
        """Schedule an asyncio task that auto-expires `grant_id` after `delay_seconds`."""
        loop = self._ensure_loop()

        def _create_task() -> None:
            task = loop.create_task(self._expire_after(grant_id, delay_seconds))
            with self._lock:
                # If grant already resolved before callback ran, cancel immediately
                grant = self._active_grants.get(grant_id)
                if grant is None or grant.status != TTLGrantStatus.ACTIVE:
                    task.cancel()
                else:
                    self._expiry_tasks[grant_id] = task

        loop.call_soon_threadsafe(_create_task)

    def _cancel_expiry_task_locked(self, grant_id: str) -> None:
        task = self._expiry_tasks.pop(grant_id, None)
        if task is not None and self._loop is not None and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(task.cancel)

    async def _expire_after(self, grant_id: str, delay_seconds: float) -> None:
        """Asyncio timer coroutine enforcing hard second-level TTL expiration."""
        try:
            await asyncio.sleep(max(0.0, delay_seconds))
        except asyncio.CancelledError:
            return
        self._mark_expired(grant_id)

    def _mark_expired(self, grant_id: str) -> bool:
        expired_grant: TTLGrant | None = None
        with self._lock:
            grant = self._active_grants.get(grant_id)
            if grant is None or grant.status != TTLGrantStatus.ACTIVE:
                self._expiry_tasks.pop(grant_id, None)
                return False
            grant.status = TTLGrantStatus.EXPIRED
            grant.resolved_at_utc = utc_now_iso()
            grant.reason = grant.reason or "ttl_expired_automatically"
            self._active_grants.pop(grant_id, None)
            self._expiry_tasks.pop(grant_id, None)
            self._total_expired += 1
            expired_grant = grant

        if expired_grant is not None:
            self._append_audit_log("ttl_grant_expired", expired_grant)
            return True
        return False

    def _purge_expired_locked(self) -> int:
        """Fail-closed sweep for any grant whose monotonic deadline has elapsed."""
        now_mono = time.monotonic()
        expired_ids = [
            gid
            for gid, g in self._active_grants.items()
            if g.status == TTLGrantStatus.ACTIVE and now_mono >= g.expires_monotonic
        ]
        for gid in expired_ids:
            self._mark_expired(gid)
        return len(expired_ids)

    # ------------------------------------------------------------------
    # Public TTL Mode & Session Quarantine Controls
    # ------------------------------------------------------------------

    @property
    def ttl_mode(self) -> str:
        return self.config.ttl_mode

    def set_ttl_mode(self, mode: str) -> str:
        normalized = mode.strip().lower()
        valid = {m.value for m in TTLMode}
        if normalized not in valid:
            raise ValueError(f"Invalid TTL mode '{mode}'. Valid modes: {sorted(valid)}")
        with self._lock:
            self.config.ttl_mode = normalized
        return normalized

    def get_default_ttl(self, tool_name: str) -> float:
        return float(
            self.config.tool_ttl_seconds.get(
                tool_name, self.config.default_ttl_seconds
            )
        )

    def is_session_quarantined(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._quarantined_sessions

    def get_quarantine_info(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            info = self._quarantined_sessions.get(session_id)
            return dict(info) if info is not None else None

    def quarantine_session(self, session_id: str, reason: str, source: str = "zero_trust_engine") -> int:
        """
        Immediately quarantine a session and revoke ALL active TTL grants belonging to it.
        Returns the number of active grants revoked.
        """
        with self._lock:
            self._quarantined_sessions[session_id] = {
                "session_id": session_id,
                "reason": reason,
                "source": source,
                "quarantined_at_utc": utc_now_iso(),
            }
        return self.revoke_session_grants(session_id, reason=f"session_quarantined:{reason}")

    def unquarantine_session(self, session_id: str) -> bool:
        """Clear session quarantine (operator reset via REST API / Phase 7 Dashboard)."""
        with self._lock:
            return self._quarantined_sessions.pop(session_id, None) is not None

    # ------------------------------------------------------------------
    # Grant Issuance, Verification, Consumption, and Revocation
    # ------------------------------------------------------------------

    def grant(
        self,
        session_id: str,
        tool_name: str,
        target_scope: str = "*",
        *,
        ttl_seconds: float | None = None,
        single_use: bool = True,
        issued_by: str = "zero_trust_engine",
        call_id: str | None = None,
        reason: str | None = None,
    ) -> TTLDecision:
        """
        Issue a new short-lived, scoped TTLGrant for an approved operation.
        Automatically schedules an asyncio expiration timer for `ttl_seconds`.
        """
        t0 = time.perf_counter()

        with self._lock:
            self._purge_expired_locked()
            qinfo = self._quarantined_sessions.get(session_id)
            if qinfo is not None:
                self._total_denied += 1
                return TTLDecision(
                    allowed=False,
                    policy_decision="zero_trust_session_quarantined",
                    reason=f"Session '{session_id}' is quarantined: {qinfo['reason']}",
                    grant=None,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )

            requested_ttl = (
                float(ttl_seconds)
                if ttl_seconds is not None
                else self.get_default_ttl(tool_name)
            )
            if requested_ttl <= 0.0:
                self._total_denied += 1
                return TTLDecision(
                    allowed=False,
                    policy_decision="zero_trust_ttl_denied",
                    reason="TTL duration must be strictly positive (> 0 seconds).",
                    grant=None,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )

            bounded_ttl = min(requested_ttl, self.config.max_ttl_seconds)
            now_dt = datetime.now(timezone.utc)
            exp_dt = now_dt + timedelta(seconds=bounded_ttl)
            now_mono = time.monotonic()

            grant_obj = TTLGrant(
                grant_id=f"ttl-{uuid.uuid4().hex[:12]}",
                session_id=session_id,
                tool_name=tool_name,
                target_scope=target_scope.strip() or "*",
                ttl_seconds=bounded_ttl,
                issued_at_utc=now_dt.isoformat(),
                expires_at_utc=exp_dt.isoformat(),
                issued_monotonic=now_mono,
                expires_monotonic=now_mono + bounded_ttl,
                status=TTLGrantStatus.ACTIVE,
                single_use=single_use,
                issued_by=issued_by,
                call_id=call_id,
                reason=reason,
            )
            self._active_grants[grant_obj.grant_id] = grant_obj
            self._all_grants[grant_obj.grant_id] = grant_obj
            self._total_issued += 1

        self._schedule_expiry_task(grant_obj.grant_id, bounded_ttl)
        self._append_audit_log("ttl_grant_issued", grant_obj)

        return TTLDecision(
            allowed=True,
            policy_decision="zero_trust_ttl_granted",
            reason=reason or f"Ephemeral TTL grant issued for {bounded_ttl:.2f}s",
            grant=grant_obj,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    async def grant_async(
        self,
        session_id: str,
        tool_name: str,
        target_scope: str = "*",
        *,
        ttl_seconds: float | None = None,
        single_use: bool = True,
        issued_by: str = "zero_trust_engine",
        call_id: str | None = None,
        reason: str | None = None,
    ) -> TTLDecision:
        """Async entry point ensuring timers attach cleanly to the caller's asyncio loop."""
        await self.attach_loop()
        return self.grant(
            session_id=session_id,
            tool_name=tool_name,
            target_scope=target_scope,
            ttl_seconds=ttl_seconds,
            single_use=single_use,
            issued_by=issued_by,
            call_id=call_id,
            reason=reason,
        )

    def verify_and_consume(
        self,
        session_id: str,
        tool_name: str,
        target_scope: str = "*",
        *,
        grant_id: str | None = None,
        call_id: str | None = None,
        consume: bool = True,
    ) -> TTLDecision:
        """
        Default-Deny authorization gate: verifies that an active, unexpired,
        scope-matching TTLGrant exists for `(session_id, tool_name, target_scope)`.
        Consumes single-use grants immediately to prevent replay.
        """
        t0 = time.perf_counter()

        with self._lock:
            self._purge_expired_locked()

            qinfo = self._quarantined_sessions.get(session_id)
            if qinfo is not None:
                self._total_denied += 1
                return TTLDecision(
                    allowed=False,
                    policy_decision="zero_trust_session_quarantined",
                    reason=f"Session '{session_id}' is quarantined: {qinfo['reason']}",
                    grant=None,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )

            # Case 1: Explicit grant_id lookup
            if grant_id is not None:
                grant_obj = self._all_grants.get(grant_id)
                if grant_obj is None:
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_denied",
                        reason=f"Default Deny: TTL grant '{grant_id}' does not exist.",
                        grant=None,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if grant_obj.status == TTLGrantStatus.EXPIRED or grant_obj.is_expired_now:
                    if grant_obj.status == TTLGrantStatus.ACTIVE:
                        self._mark_expired(grant_obj.grant_id)
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_expired",
                        reason=f"Default Deny: TTL grant '{grant_id}' has expired.",
                        grant=grant_obj,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if grant_obj.status != TTLGrantStatus.ACTIVE:
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_revoked",
                        reason=(
                            f"Default Deny: TTL grant '{grant_id}' is no longer active "
                            f"(status={grant_obj.status.value})."
                        ),
                        grant=grant_obj,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if grant_obj.session_id != session_id or grant_obj.tool_name != tool_name:
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_scope_mismatch",
                        reason=(
                            f"Default Deny: TTL grant '{grant_id}' is bound to "
                            f"session='{grant_obj.session_id}', tool='{grant_obj.tool_name}'."
                        ),
                        grant=grant_obj,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if not _scope_matches(grant_obj.target_scope, target_scope):
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_scope_mismatch",
                        reason=(
                            f"Default Deny: TTL grant '{grant_id}' scope "
                            f"'{grant_obj.target_scope}' does not authorize '{target_scope}'."
                        ),
                        grant=grant_obj,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                matched = grant_obj
            else:
                # Case 2: Match earliest valid active grant for (session_id, tool_name, target_scope)
                candidates = [
                    g
                    for g in self._active_grants.values()
                    if g.session_id == session_id
                    and g.tool_name == tool_name
                    and g.status == TTLGrantStatus.ACTIVE
                    and not g.is_expired_now
                    and _scope_matches(g.target_scope, target_scope)
                ]
                if not candidates:
                    self._total_denied += 1
                    return TTLDecision(
                        allowed=False,
                        policy_decision="zero_trust_ttl_denied",
                        reason=(
                            f"Default Deny: No active TTL grant for session='{session_id}', "
                            f"tool='{tool_name}', scope='{target_scope}'."
                        ),
                        grant=None,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                candidates.sort(key=lambda g: g.expires_monotonic)
                matched = candidates[0]

            if call_id is not None and matched.call_id is None:
                matched.call_id = call_id

            consumed_now = False
            if consume and matched.single_use:
                matched.status = TTLGrantStatus.CONSUMED
                matched.resolved_at_utc = utc_now_iso()
                self._active_grants.pop(matched.grant_id, None)
                self._cancel_expiry_task_locked(matched.grant_id)
                self._total_consumed += 1
                consumed_now = True

        if consumed_now:
            self._append_audit_log("ttl_grant_consumed", matched)

        return TTLDecision(
            allowed=True,
            policy_decision="zero_trust_ttl_verified",
            reason=f"Authorized by active TTL grant '{matched.grant_id}'",
            grant=matched,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def authorize_operation(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        call_id: str | None = None,
        grant_id: str | None = None,
        ttl_seconds: float | None = None,
        approved_by: str = "zero_trust_engine",
    ) -> TTLDecision:
        """
        Unified Zero-Trust TTL gate invoked by ZeroTrustEngine before tool execution:
          - In `strict_pre_grant` mode: enforces pure Default Deny unless an explicit
            active pre-grant already exists.
          - In `jit_approved` mode: uses an existing matching grant if present,
            otherwise mints a single-use short-lived ephemeral grant scoped to this
            exact operation and binds it to `call_id` (caller MUST call
            `complete_operation(grant_id)` after execution to revoke immediately).
        """
        scope = normalize_tool_scope(tool_name, arguments)

        if self.config.ttl_mode == TTLMode.STRICT_PRE_GRANT.value:
            return self.verify_and_consume(
                session_id=session_id,
                tool_name=tool_name,
                target_scope=scope,
                grant_id=grant_id,
                call_id=call_id,
                consume=True,
            )

        # In JIT mode, honor an explicit grant_id or existing active pre-grant first
        existing = self.verify_and_consume(
            session_id=session_id,
            tool_name=tool_name,
            target_scope=scope,
            grant_id=grant_id,
            call_id=call_id,
            consume=True,
        )
        if existing.allowed or existing.policy_decision == "zero_trust_session_quarantined":
            return existing
        if grant_id is not None:
            # Explicit grant_id was provided and failed (expired/revoked/mismatch) -> fail closed
            return existing

        # Undo the lookup miss counter since JIT will now mint a scoped single-use grant
        with self._lock:
            self._total_denied = max(0, self._total_denied - 1)

        # Mint a tightly-scoped, single-use, short-lived JIT grant for this approved call
        return self.grant(
            session_id=session_id,
            tool_name=tool_name,
            target_scope=scope,
            ttl_seconds=ttl_seconds,
            single_use=True,
            issued_by=approved_by,
            call_id=call_id,
            reason=f"JIT single-use grant for approved {tool_name}({scope})",
        )

    def complete_operation(self, grant_id: str | None, *, succeeded: bool = True) -> bool:
        """
        Immediately consume or revoke an active JIT grant once tool execution finishes
        so no permission outlives its exact operation.
        """
        if not grant_id:
            return False
        resolved_grant: TTLGrant | None = None
        event_type = "ttl_grant_consumed" if succeeded else "ttl_grant_revoked"
        with self._lock:
            grant = self._active_grants.get(grant_id)
            if grant is None or grant.status != TTLGrantStatus.ACTIVE:
                return False
            if grant.is_expired_now:
                self._mark_expired(grant_id)
                return False
            if succeeded:
                grant.status = TTLGrantStatus.CONSUMED
                self._total_consumed += 1
            else:
                grant.status = TTLGrantStatus.REVOKED
                grant.reason = "revoked_after_failed_execution"
                self._total_revoked += 1
            grant.resolved_at_utc = utc_now_iso()
            self._active_grants.pop(grant_id, None)
            self._cancel_expiry_task_locked(grant_id)
            resolved_grant = grant

        if resolved_grant is not None:
            self._append_audit_log(event_type, resolved_grant)
            return True
        return False

    def revoke_grant(self, grant_id: str, reason: str = "manual_revocation") -> TTLGrant | None:
        """Explicitly revoke an active grant and cancel its asyncio expiration timer."""
        revoked: TTLGrant | None = None
        with self._lock:
            self._purge_expired_locked()
            grant = self._active_grants.pop(grant_id, None)
            if grant is None:
                return None
            grant.status = TTLGrantStatus.REVOKED
            grant.reason = reason
            grant.resolved_at_utc = utc_now_iso()
            self._cancel_expiry_task_locked(grant_id)
            self._total_revoked += 1
            revoked = grant

        self._append_audit_log("ttl_grant_revoked", revoked)
        return revoked

    def revoke_session_grants(self, session_id: str, reason: str = "session_revoked") -> int:
        """Revoke all active TTL grants belonging to `session_id` immediately."""
        with self._lock:
            target_ids = [
                gid
                for gid, g in self._active_grants.items()
                if g.session_id == session_id and g.status == TTLGrantStatus.ACTIVE
            ]
        count = 0
        for gid in target_ids:
            if self.revoke_grant(gid, reason=reason) is not None:
                count += 1
        return count

    # ------------------------------------------------------------------
    # Observability APIs (Guard REST & Phase 7 C# Dashboard)
    # ------------------------------------------------------------------

    def get_grant(self, grant_id: str) -> TTLGrant | None:
        with self._lock:
            self._purge_expired_locked()
            return self._all_grants.get(grant_id)

    def list_active_grants(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_expired_locked()
            grants = [
                g.to_dict()
                for g in self._active_grants.values()
                if session_id is None or g.session_id == session_id
            ]
        grants.sort(key=lambda item: item["remaining_seconds"])
        return grants

    def list_history(
        self,
        *,
        limit: int = 100,
        session_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            self._purge_expired_locked()
            items = list(self._history)
        if session_id is not None:
            items = [x for x in items if x.get("session_id") == session_id]
        if status is not None:
            items = [x for x in items if x.get("status") == status]
        return items[-limit:]

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            self._purge_expired_locked()
            return {
                "default_policy": "deny",
                "ttl_mode": self.config.ttl_mode,
                "default_ttl_seconds": self.config.default_ttl_seconds,
                "max_ttl_seconds": self.config.max_ttl_seconds,
                "tool_ttl_seconds": dict(self.config.tool_ttl_seconds),
                "active_grant_count": len(self._active_grants),
                "quarantined_session_count": len(self._quarantined_sessions),
                "quarantined_sessions": list(self._quarantined_sessions.values()),
                "counters": {
                    "total_issued": self._total_issued,
                    "total_consumed": self._total_consumed,
                    "total_expired": self._total_expired,
                    "total_revoked": self._total_revoked,
                    "total_denied": self._total_denied,
                },
            }
