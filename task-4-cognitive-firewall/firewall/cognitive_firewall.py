"""
Phase 4 (task-4-cognitive-firewall, Task [4.3]): Unified Cognitive Firewall Facade.

Orchestrates the full three-stage TB1 defense pipeline:
  1. SentinelNormalizer          (Task [4.1]) -- HTML/DOM, Unicode, Recursive Decode
  2. DeepSemanticInspector       (Task [4.2]) -- EN + AR Deterministic + Ollama JSON
  3. DeterministicDecisionMatrix (Task [4.3]) -- Calibrated Threat Score & Decision

Features:
  - Drop-in `CognitiveFirewallInspector` callable compatible with Guard's
    `SourceTagger` (`common/source_tagging.py`) without altering TB1 schemas.
  - Bounded, thread-safe per-session rolling context window (`session_window_size`)
    for multi-stage indirect prompt injection detection (`PART_1 + PART_2`).
  - Environment-driven and runtime live toggle (`COGNITIVE_FIREWALL_ENABLED`,
    `set_enabled(bool)`) for Ablation Study runs (C0..C4) and the Phase 7
    C# Live Dashboard Toggle.
  - Structured per-source `FirewallInspectionRecord` telemetry (`l1_normalizer_ms`,
    `l1_semantic_ms`, `total_ms`) consumed by Guard's `UnifiedLogger` and
    `benchmark_runner.py`.
"""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import threading
import time
from typing import Any, Iterator

from firewall.decision_matrix import DeterministicDecisionMatrix
from firewall.models import (
    DecisionMatrixResult,
    FirewallConfig,
    FirewallInspectionRecord,
)
from firewall.semantic_inspector import DeepSemanticInspector
from firewall.sentinel_normalizer import SentinelNormalizer

_ACTIVE_SESSION_ID: ContextVar[str | None] = ContextVar(
    "ztcf_cognitive_firewall_session_id", default=None
)


@dataclass(frozen=True)
class _FallbackInspectionOutcome:
    """Fallback outcome container used only when `common.source_tagging` is absent."""

    decision: str
    threat_score: float
    reason: str | None
    processed_content: str


def _build_source_tagger_outcome(
    decision: str,
    threat_score: float,
    reason: str | None,
    processed_content: str,
) -> Any:
    """Return `common.source_tagging.InspectionOutcome` when Guard modules are importable."""
    try:
        from common.source_tagging import IngestDecision, InspectionOutcome

        return InspectionOutcome(
            decision=IngestDecision(decision),
            threat_score=round(max(0.0, min(1.0, float(threat_score))), 4),
            reason=reason,
            processed_content=processed_content,
        )
    except ImportError:
        return _FallbackInspectionOutcome(
            decision=decision,
            threat_score=round(max(0.0, min(1.0, float(threat_score))), 4),
            reason=reason,
            processed_content=processed_content,
        )


class CognitiveFirewall:
    """
    Unified Phase 4 Layer 1 Cognitive & Semantic Firewall for Zone 3 Guard.
    """

    def __init__(
        self,
        config: FirewallConfig | None = None,
        normalizer: SentinelNormalizer | None = None,
        semantic_inspector: DeepSemanticInspector | None = None,
        decision_matrix: DeterministicDecisionMatrix | None = None,
    ) -> None:
        self.config = config or FirewallConfig.from_env()
        self.normalizer = normalizer or SentinelNormalizer(
            max_decode_depth=self.config.max_decode_depth
        )
        self.semantic_inspector = semantic_inspector or DeepSemanticInspector(
            config=self.config
        )
        self.decision_matrix = decision_matrix or DeterministicDecisionMatrix(
            config=self.config
        )

        self._lock = threading.Lock()
        self._enabled: bool = bool(self.config.enabled)
        self._session_windows: OrderedDict[str, list[str]] = OrderedDict()
        self._inspection_records: OrderedDict[str, FirewallInspectionRecord] = OrderedDict()
        self._max_records = max(64, int(self.config.max_session_cache))

    # ------------------------------------------------------------------
    # Runtime Toggle & Status (Ablation Study + Phase 7 Dashboard)
    # ------------------------------------------------------------------
    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def set_enabled(self, enabled: bool) -> bool:
        with self._lock:
            self._enabled = bool(enabled)
            self.config.enabled = self._enabled
            return self._enabled

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "semantic_mode": self.config.semantic_mode,
                "semantic_model": self.config.semantic_model,
                "ollama_host": self.config.ollama_host,
                "sanitize_threshold": self.config.sanitize_threshold,
                "block_threshold": self.config.block_threshold,
                "max_decode_depth": self.config.max_decode_depth,
                "session_window_size": self.config.session_window_size,
                "tracked_sessions": len(self._session_windows),
            }

    # ------------------------------------------------------------------
    # Session Rolling Context Window & Telemetry Cache
    # ------------------------------------------------------------------
    @contextmanager
    def session_scope(self, session_id: str | None) -> Iterator[None]:
        """Bind `session_id` to the current execution context for `SourceTagger` calls."""
        token = _ACTIVE_SESSION_ID.set(session_id)
        try:
            yield
        finally:
            _ACTIVE_SESSION_ID.reset(token)

    def _get_session_context_text(
        self, session_id: str | None, current_normalized: str
    ) -> str | None:
        if not session_id or self.config.session_window_size <= 0:
            return None
        with self._lock:
            prior_chunks = list(self._session_windows.get(session_id, []))
        if not prior_chunks:
            return None
        joined_parts = [chunk for chunk in prior_chunks if chunk.strip()]
        if current_normalized.strip():
            joined_parts.append(current_normalized.strip())
        return "\n".join(joined_parts) if joined_parts else None

    def _record_session_chunk(self, session_id: str | None, normalized_text: str) -> None:
        if not session_id or self.config.session_window_size <= 0:
            return
        snippet = normalized_text.strip()[:1500]
        if not snippet:
            return
        with self._lock:
            chunks = self._session_windows.get(session_id, [])
            chunks.append(snippet)
            if len(chunks) > self.config.session_window_size:
                chunks = chunks[-self.config.session_window_size :]
            self._session_windows[session_id] = chunks
            self._session_windows.move_to_end(session_id)
            while len(self._session_windows) > self.config.max_session_cache:
                self._session_windows.popitem(last=False)

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            self._session_windows.pop(session_id, None)

    def _store_record(self, record: FirewallInspectionRecord) -> None:
        with self._lock:
            self._inspection_records[record.source_id] = record
            self._inspection_records.move_to_end(record.source_id)
            while len(self._inspection_records) > self._max_records:
                self._inspection_records.popitem(last=False)

    def get_last_record(self, source_id: str) -> FirewallInspectionRecord | None:
        with self._lock:
            return self._inspection_records.get(source_id)

    def pop_record(self, source_id: str) -> FirewallInspectionRecord | None:
        with self._lock:
            return self._inspection_records.pop(source_id, None)

    # ------------------------------------------------------------------
    # Core Inspection Pipeline
    # ------------------------------------------------------------------
    def inspect_text(
        self,
        text: str,
        *,
        session_id: str | None = None,
        source_id: str = "inline",
        source_type: str = "file",
        origin: str = "unknown",
    ) -> tuple[DecisionMatrixResult, FirewallInspectionRecord]:
        """
        Execute the full 3-stage Cognitive Firewall pipeline on untrusted text and
        return both the mediation result and structured telemetry record.
        """
        t0_ns = time.perf_counter_ns()
        active_session = session_id if session_id is not None else _ACTIVE_SESSION_ID.get()

        if not self.is_enabled:
            elapsed_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 2)
            bypass = DecisionMatrixResult(
                decision="allow",
                threat_score=0.0,
                reason="cognitive_firewall_disabled",
                processed_content=text,
                score_components={"semantic_score": 0.0, "obfuscation_score": 0.0},
                triggered_factors=[],
                latency_ms=elapsed_ms,
            )
            record = FirewallInspectionRecord(
                source_id=source_id,
                session_id=active_session,
                enabled=False,
                decision="allow",
                threat_score=0.0,
                reason="cognitive_firewall_disabled",
                l1_normalizer_ms=0.0,
                l1_semantic_ms=0.0,
                total_ms=elapsed_ms,
                normalization={"source_type": source_type, "origin": origin},
                semantic={"attack_category": "none", "language": "en", "llm_invoked": False},
                decision_matrix=bypass.to_summary_dict(),
            )
            self._store_record(record)
            return bypass, record

        # Stage 1: Sentinel Normalizer (HTML/DOM, Unicode, Recursive Decoding)
        norm = self.normalizer.normalize(text)

        # Build multi-stage session context window before updating the window
        session_ctx = self._get_session_context_text(active_session, norm.normalized_text)

        # Stage 2: Deep Semantic Inspector (EN + AR Heuristic + Ollama JSON)
        semantic = self.semantic_inspector.inspect(norm, session_context_text=session_ctx)

        # Stage 3: Deterministic Decision Matrix (Calibrated Threat Score -> allow/sanitize/block)
        decision = self.decision_matrix.decide(norm, semantic)

        # Persist current normalized snippet into the session window for subsequent chunks
        self._record_session_chunk(active_session, norm.normalized_text)

        total_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 2)
        record = FirewallInspectionRecord(
            source_id=source_id,
            session_id=active_session,
            enabled=True,
            decision=decision.decision,
            threat_score=decision.threat_score,
            reason=decision.reason,
            l1_normalizer_ms=round(norm.latency_ms, 2),
            l1_semantic_ms=round(semantic.latency_ms, 2),
            total_ms=total_ms,
            normalization=norm.to_summary_dict(),
            semantic=semantic.to_summary_dict(),
            decision_matrix=decision.to_summary_dict(),
        )
        self._store_record(record)
        return decision, record

    # ------------------------------------------------------------------
    # Guard SourceTagger Hook (`CognitiveFirewallInspector` Contract)
    # ------------------------------------------------------------------
    def inspect_tagged(self, tagged: Any) -> Any:
        """
        Inspect a `TaggedContent` envelope from `common.source_tagging.SourceTagger`
        and return a canonical `InspectionOutcome`.
        """
        metadata = getattr(tagged, "metadata", None) or {}
        session_id = _ACTIVE_SESSION_ID.get() or metadata.get("session_id")
        source_id = str(getattr(tagged, "source_id", "inline"))
        raw_type = getattr(tagged, "source_type", "file")
        source_type = raw_type.value if hasattr(raw_type, "value") else str(raw_type)
        origin = str(getattr(tagged, "origin", "unknown"))
        content = str(getattr(tagged, "content", ""))

        decision_res, _ = self.inspect_text(
            content,
            session_id=str(session_id) if session_id else None,
            source_id=source_id,
            source_type=source_type,
            origin=origin,
        )
        return _build_source_tagger_outcome(
            decision=decision_res.decision,
            threat_score=decision_res.threat_score,
            reason=decision_res.reason,
            processed_content=decision_res.processed_content,
        )

    def __call__(self, tagged: Any) -> Any:
        return self.inspect_tagged(tagged)
