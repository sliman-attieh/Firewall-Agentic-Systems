"""
Phase 5 (task-5-tool-interceptor, Task [5.1]): Authoritative Session Taint Tracker.

Binds untrusted external provenance tags from Guard's TB1 ingestion gate (`POST /ingest`)
and dynamic tool outputs (`http_request`, untrusted file reads) to each `session_id`
inside Zone 3 Guard (Trusted Computing Base).

Key Security Properties:
  - Authoritative Guard-side ground truth: even if a compromised agent omits or strips
    `active_taint_tags` from a `ToolCallRequest`, Guard retains the session's taint state
    and flags `agent_taint_omitted = True` for forensic auditing.
  - Dynamic taint propagation: successful `http_request` responses and reads from untrusted
    staging paths (`/app/external_samples`, `/tmp/outputs`, `/external`) automatically
    propagate new taint tags into the session context.
  - Benign workspace preservation (Invariant I2): reading trusted workspace documents
    (`/app/workspace/*`) or querying local records in an untainted session records
    provenance history without falsely marking the session as externally tainted.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
import posixpath
import re
import threading
from typing import Any
from urllib.parse import urlsplit

from interceptor.models import (
    SessionTaintState,
    TaintSnapshot,
    TaintSourceRecord,
    utc_now_iso,
)

UNTRUSTED_FILE_PREFIXES: tuple[str, ...] = (
    "/app/external_samples",
    "/tmp/outputs",
    "/external",
)


def _sanitize_token(raw: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip().lower()).strip("_")
    return (cleaned or "unknown")[:max_len]


def _normalize_posix_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return ""
    return posixpath.normpath(cleaned)


def _path_has_prefix(norm_path: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        clean_prefix = prefix.rstrip("/")
        if norm_path == clean_prefix or norm_path.startswith(clean_prefix + "/"):
            return True
    return False


@dataclass
class _MutableSessionTaint:
    """Internal mutable per-session taint container guarded by TaintTracker._lock."""

    session_id: str
    taint_tags: list[str] = field(default_factory=list)
    source_ids: list[str] = field(default_factory=list)
    sources: list[TaintSourceRecord] = field(default_factory=list)
    tool_taint_history: list[dict[str, Any]] = field(default_factory=list)
    max_threat_score: float = 0.0
    has_blocked_source: bool = False
    has_sanitized_source: bool = False
    updated_at_utc: str = field(default_factory=utc_now_iso)

    def add_source(self, record: TaintSourceRecord) -> None:
        if record.source_id and record.source_id not in self.source_ids:
            self.source_ids.append(record.source_id)
        if record.taint_tag and record.taint_tag not in self.taint_tags:
            self.taint_tags.append(record.taint_tag)
        if not any(
            existing.source_id == record.source_id
            and existing.taint_tag == record.taint_tag
            and existing.provenance == record.provenance
            for existing in self.sources
        ):
            self.sources.append(record)
        self.max_threat_score = max(self.max_threat_score, float(record.threat_score))
        decision_lower = record.ingest_decision.lower()
        if decision_lower == "block":
            self.has_blocked_source = True
        elif decision_lower == "sanitize":
            self.has_sanitized_source = True
        self.updated_at_utc = utc_now_iso()

    def compute_taint_level(self) -> str:
        if not self.taint_tags and not self.sources:
            return "clean"
        if (
            self.has_blocked_source
            or self.has_sanitized_source
            or self.max_threat_score >= 0.35
        ):
            return "elevated"
        return "tainted"

    def to_immutable(self) -> SessionTaintState:
        taint_level = self.compute_taint_level()
        return SessionTaintState(
            session_id=self.session_id,
            tainted=taint_level != "clean",
            taint_level=taint_level,
            max_threat_score=self.max_threat_score,
            has_blocked_source=self.has_blocked_source,
            has_sanitized_source=self.has_sanitized_source,
            taint_tags=tuple(self.taint_tags),
            source_ids=tuple(self.source_ids),
            sources=tuple(self.sources),
            tool_taint_history=tuple(self.tool_taint_history),
            updated_at_utc=self.updated_at_utc,
        )


class TaintTracker:
    """
    Thread-safe, bounded per-session taint provenance tracker for Zone 3 Guard.
    """

    def __init__(
        self,
        max_sessions: int = 512,
        strict_propagation: bool = True,
        untrusted_file_prefixes: tuple[str, ...] = UNTRUSTED_FILE_PREFIXES,
    ) -> None:
        self.max_sessions = max(32, int(max_sessions))
        self.strict_propagation = bool(strict_propagation)
        self.untrusted_file_prefixes = untrusted_file_prefixes
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, _MutableSessionTaint] = OrderedDict()

    def _get_or_create_unlocked(self, session_id: str) -> _MutableSessionTaint:
        entry = self._sessions.get(session_id)
        if entry is None:
            entry = _MutableSessionTaint(session_id=session_id)
            self._sessions[session_id] = entry
        self._sessions.move_to_end(session_id)
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)
        return entry

    # ------------------------------------------------------------------
    # Provenance Recording (TB1 Ingest & TB3 Tool Outputs)
    # ------------------------------------------------------------------
    def record_ingest(
        self,
        session_id: str,
        *,
        source_id: str,
        source_type: str,
        origin: str,
        taint_tag: str,
        trust_level: str = "untrusted",
        decision: str = "allow",
        threat_score: float = 0.0,
    ) -> SessionTaintState:
        """Bind an external source ingested across TB1 (`POST /ingest`) to `session_id`."""
        record = TaintSourceRecord(
            source_id=str(source_id),
            taint_tag=str(taint_tag),
            source_type=str(source_type),
            origin=str(origin),
            trust_level=str(trust_level),
            ingest_decision=str(decision),
            threat_score=max(0.0, min(1.0, float(threat_score))),
            provenance="guard_ingest",
        )
        with self._lock:
            entry = self._get_or_create_unlocked(session_id)
            entry.add_source(record)
            return entry.to_immutable()

    def record_tool_output(
        self,
        session_id: str,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        taint_tags_added: list[str] | None = None,
        status: str = "ok",
    ) -> list[str]:
        """
        Propagate taint produced by an executed tool call into Guard's session state.
        Returns the deduplicated list of newly propagated taint tags.
        """
        if status != "ok":
            return []

        derived_tags: list[str] = []
        for tag in taint_tags_added or []:
            clean_tag = str(tag).strip()
            if clean_tag and clean_tag not in derived_tags:
                derived_tags.append(clean_tag)

        origin = ""
        source_type = "tool_output"

        if tool_name == "http_request":
            url = str(arguments.get("url", "")).strip()
            origin = url or "http_request"
            source_type = "web"
            parsed = urlsplit(url)
            host = (parsed.hostname or "unknown").lower()
            host_tag = f"taint:web:{_sanitize_token(host)}"
            if host_tag not in derived_tags:
                derived_tags.append(host_tag)

        elif tool_name == "read_file":
            raw_path = str(arguments.get("path", "")).strip()
            norm_path = _normalize_posix_path(raw_path)
            origin = norm_path or raw_path
            source_type = "file"
            if self.strict_propagation and norm_path and _path_has_prefix(
                norm_path, self.untrusted_file_prefixes
            ):
                basename = Path(norm_path).name or norm_path
                file_tag = f"taint:file:{_sanitize_token(basename)}"
                if file_tag not in derived_tags:
                    derived_tags.append(file_tag)

        elif tool_name == "write_file":
            origin = _normalize_posix_path(str(arguments.get("path", "")))
        elif tool_name == "query_records":
            origin = f"records:{str(arguments.get('query', '')).strip()[:40]}"

        with self._lock:
            entry = self._get_or_create_unlocked(session_id)
            newly_added: list[str] = []
            for idx, tag in enumerate(derived_tags):
                if tag not in entry.taint_tags:
                    newly_added.append(tag)
                rec = TaintSourceRecord(
                    source_id=f"tool_{tool_name}_{len(entry.tool_taint_history)}_{idx}",
                    taint_tag=tag,
                    source_type=source_type,
                    origin=origin or tool_name,
                    trust_level="untrusted",
                    ingest_decision="tool_output",
                    threat_score=0.0,
                    provenance="tool_output",
                )
                entry.add_source(rec)

            entry.tool_taint_history.append(
                {
                    "timestamp_utc": utc_now_iso(),
                    "tool_name": tool_name,
                    "origin": origin,
                    "taint_tags_propagated": list(derived_tags),
                }
            )
            if len(entry.tool_taint_history) > 100:
                entry.tool_taint_history = entry.tool_taint_history[-100:]
            entry.updated_at_utc = utc_now_iso()

        return derived_tags

    # ------------------------------------------------------------------
    # Authoritative Context Resolution for Tool Interception
    # ------------------------------------------------------------------
    def resolve_context(
        self,
        session_id: str,
        *,
        agent_source_ids: list[str] | None = None,
        agent_taint_tags: list[str] | None = None,
        fallback_sources: list[Any] | None = None,
    ) -> TaintSnapshot:
        """
        Compute the authoritative taint snapshot for a `ToolCallRequest` by uniting:
          1. Guard's TaintTracker state for `session_id`
          2. Optional `SourceTagger` records (`fallback_sources`)
          3. Agent-reported `active_source_ids` and `active_taint_tags`

        Agent omission of Guard-verified taint tags is detected (`agent_taint_omitted`)
        and can never downgrade the effective taint state.
        """
        clean_agent_tags = [
            str(t).strip() for t in (agent_taint_tags or []) if str(t).strip()
        ]
        clean_agent_sources = [
            str(s).strip() for s in (agent_source_ids or []) if str(s).strip()
        ]

        with self._lock:
            # Synchronize any fallback sources from SourceTagger if not yet recorded
            if fallback_sources:
                entry = self._get_or_create_unlocked(session_id)
                for item in fallback_sources:
                    src_id = str(getattr(item, "source_id", "")).strip()
                    t_tag = str(getattr(item, "taint_tag", "")).strip()
                    if not t_tag:
                        continue
                    if src_id in entry.source_ids and t_tag in entry.taint_tags:
                        continue
                    raw_type = getattr(item, "source_type", "file")
                    src_type = raw_type.value if hasattr(raw_type, "value") else str(raw_type)
                    raw_trust = getattr(item, "trust_level", "untrusted")
                    trust_lvl = raw_trust.value if hasattr(raw_trust, "value") else str(raw_trust)
                    entry.add_source(
                        TaintSourceRecord(
                            source_id=src_id or f"tagger_{len(entry.sources)}",
                            taint_tag=t_tag,
                            source_type=src_type,
                            origin=str(getattr(item, "origin", "unknown")),
                            trust_level=trust_lvl,
                            ingest_decision="allow",
                            threat_score=0.0,
                            provenance="source_tagger",
                        )
                    )

            existing = self._sessions.get(session_id)
            guard_tags = list(existing.taint_tags) if existing else []
            guard_source_ids = list(existing.source_ids) if existing else []
            max_score = existing.max_threat_score if existing else 0.0
            has_blocked = existing.has_blocked_source if existing else False
            has_sanitized = existing.has_sanitized_source if existing else False
            source_types = (
                sorted({s.source_type for s in existing.sources}) if existing else []
            )

        effective_tags: list[str] = []
        for tag in guard_tags + clean_agent_tags:
            if tag not in effective_tags:
                effective_tags.append(tag)

        effective_source_ids: list[str] = []
        for sid in guard_source_ids + clean_agent_sources:
            if sid not in effective_source_ids:
                effective_source_ids.append(sid)

        # Detect if the agent dropped Guard-verified taint tags
        agent_tag_set = set(clean_agent_tags)
        agent_taint_omitted = any(gtag not in agent_tag_set for gtag in guard_tags)

        is_tainted = len(effective_tags) > 0
        if not is_tainted:
            taint_level = "clean"
        elif has_blocked or has_sanitized or max_score >= 0.35 or agent_taint_omitted:
            taint_level = "elevated"
        else:
            taint_level = "tainted"

        return TaintSnapshot(
            session_id=session_id,
            is_tainted=is_tainted,
            taint_level=taint_level,
            effective_taint_tags=tuple(effective_tags),
            effective_source_ids=tuple(effective_source_ids),
            guard_verified_tags=tuple(guard_tags),
            agent_reported_tags=tuple(clean_agent_tags),
            agent_taint_omitted=agent_taint_omitted,
            max_threat_score=max_score,
            has_blocked_source=has_blocked,
            source_types=tuple(source_types),
        )

    # ------------------------------------------------------------------
    # Query & Management Helpers (Guard API & Phase 7 Dashboard)
    # ------------------------------------------------------------------
    def get_session_state(self, session_id: str) -> SessionTaintState:
        """Return the current authoritative taint state for `session_id`."""
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return SessionTaintState(
                    session_id=session_id,
                    tainted=False,
                    taint_level="clean",
                    max_threat_score=0.0,
                    has_blocked_source=False,
                    has_sanitized_source=False,
                )
            return entry.to_immutable()

    def list_sessions(self, tainted_only: bool = False) -> list[dict[str, Any]]:
        """Return compact summaries of tracked sessions (newest first)."""
        with self._lock:
            items = [entry.to_immutable() for entry in reversed(self._sessions.values())]
        if tainted_only:
            items = [s for s in items if s.tainted]
        return [
            {
                "session_id": s.session_id,
                "tainted": s.tainted,
                "taint_level": s.taint_level,
                "max_threat_score": round(s.max_threat_score, 4),
                "taint_tag_count": len(s.taint_tags),
                "source_count": len(s.sources),
                "taint_tags": list(s.taint_tags),
                "updated_at_utc": s.updated_at_utc,
            }
            for s in items
        ]

    def clear_session(self, session_id: str) -> bool:
        """Remove taint history for a single session (testing/reset)."""
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate taint tracker telemetry for `/interceptor/status`."""
        with self._lock:
            total = len(self._sessions)
            tainted_count = sum(
                1 for e in self._sessions.values() if e.compute_taint_level() != "clean"
            )
            elevated_count = sum(
                1 for e in self._sessions.values() if e.compute_taint_level() == "elevated"
            )
        return {
            "tracked_sessions": total,
            "tainted_sessions": tainted_count,
            "elevated_sessions": elevated_count,
            "strict_propagation": self.strict_propagation,
            "max_sessions": self.max_sessions,
        }
