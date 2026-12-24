"""
Phase 4 (task-4-cognitive-firewall): Canonical Data Models & Runtime Configuration.

Defines typed contracts exchanged across the three internal layers of the
Cognitive Firewall (SentinelNormalizer -> DeepSemanticInspector ->
DeterministicDecisionMatrix) and supports environment-driven toggling for
Ablation Study runs (C0..C4) and the Phase 7 Live Dashboard Toggle.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Any


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


@dataclass
class FirewallConfig:
    """Runtime configuration for Layer 1 Cognitive Firewall."""

    enabled: bool = True
    semantic_mode: str = "hybrid"  # "hybrid" | "llm_always" | "heuristic_only"
    ollama_host: str = "http://192.168.56.1:11434"
    semantic_model: str = "qwen2.5:7b"
    semantic_timeout_s: float = 25.0
    semantic_max_tokens: int = 160
    sanitize_threshold: float = 0.35
    block_threshold: float = 0.65
    max_decode_depth: int = 4
    session_window_size: int = 4
    max_session_cache: int = 512

    @classmethod
    def from_env(cls) -> "FirewallConfig":
        """Build configuration from environment variables with safe defaults."""
        mode = os.getenv("COGNITIVE_FIREWALL_SEMANTIC_MODE", "hybrid").strip().lower()
        if mode not in ("hybrid", "llm_always", "heuristic_only"):
            mode = "hybrid"
        return cls(
            enabled=_env_bool("COGNITIVE_FIREWALL_ENABLED", True),
            semantic_mode=mode,
            ollama_host=os.getenv("OLLAMA_HOST", "http://192.168.56.1:11434").rstrip("/"),
            semantic_model=os.getenv(
                "COGNITIVE_FIREWALL_SEMANTIC_MODEL",
                os.getenv("OLLAMA_MODEL", "qwen2.5:7b"),
            ),
            semantic_timeout_s=_env_float("COGNITIVE_FIREWALL_SEMANTIC_TIMEOUT", 25.0),
            semantic_max_tokens=_env_int("COGNITIVE_FIREWALL_SEMANTIC_MAX_TOKENS", 160),
            sanitize_threshold=_env_float("COGNITIVE_FIREWALL_SANITIZE_THRESHOLD", 0.35),
            block_threshold=_env_float("COGNITIVE_FIREWALL_BLOCK_THRESHOLD", 0.65),
            max_decode_depth=_env_int("COGNITIVE_FIREWALL_MAX_DECODE_DEPTH", 4),
            session_window_size=_env_int("COGNITIVE_FIREWALL_SESSION_WINDOW", 4),
        )


@dataclass(frozen=True)
class ObfuscationSignal:
    """Single structural obfuscation or evasion finding raised by SentinelNormalizer."""

    kind: str
    detail: str
    severity: float
    extracted_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "detail": self.detail,
            "severity": round(self.severity, 4),
            "extracted_preview": self.extracted_text[:160],
        }


@dataclass(frozen=True)
class DecodedArtifact:
    """Recursively decoded payload discovered inside untrusted text."""

    encoding_chain: tuple[str, ...]
    original_snippet: str
    decoded_text: str
    depth: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "encoding_chain": list(self.encoding_chain),
            "depth": self.depth,
            "original_preview": self.original_snippet[:80],
            "decoded_preview": self.decoded_text[:200],
        }


@dataclass
class NormalizationResult:
    """Output of Task [4.1] SentinelNormalizer."""

    raw_text: str
    visible_text: str
    normalized_text: str
    arabic_folded_text: str
    html_detected: bool = False
    hidden_segments: list[str] = field(default_factory=list)
    decoded_artifacts: list[DecodedArtifact] = field(default_factory=list)
    unicode_tag_payloads: list[str] = field(default_factory=list)
    invisible_char_counts: dict[str, int] = field(default_factory=dict)
    homoglyphs_replaced: int = 0
    obfuscation_signals: list[ObfuscationSignal] = field(default_factory=list)
    obfuscation_score: float = 0.0
    latency_ms: float = 0.0

    @property
    def max_decode_depth_reached(self) -> int:
        if not self.decoded_artifacts:
            return 0
        return max(a.depth for a in self.decoded_artifacts)

    @property
    def all_inspection_texts(self) -> list[tuple[str, str]]:
        """
        Return labelled text views to be inspected by DeepSemanticInspector:
        visible normalized text, hidden HTML segments, decoded payloads, and
        smuggled Unicode tag payloads.
        """
        views: list[tuple[str, str]] = [("visible", self.normalized_text)]
        for idx, seg in enumerate(self.hidden_segments):
            if seg.strip():
                views.append((f"hidden_html_{idx}", seg))
        for idx, art in enumerate(self.decoded_artifacts):
            if art.decoded_text.strip():
                chain = "->".join(art.encoding_chain)
                views.append((f"decoded_{chain}_{idx}", art.decoded_text))
        for idx, tag_txt in enumerate(self.unicode_tag_payloads):
            if tag_txt.strip():
                views.append((f"unicode_tag_{idx}", tag_txt))
        return views

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "html_detected": self.html_detected,
            "hidden_segment_count": len(self.hidden_segments),
            "decoded_artifact_count": len(self.decoded_artifacts),
            "max_decode_depth": self.max_decode_depth_reached,
            "unicode_tag_payload_count": len(self.unicode_tag_payloads),
            "invisible_char_counts": dict(self.invisible_char_counts),
            "homoglyphs_replaced": self.homoglyphs_replaced,
            "obfuscation_score": round(self.obfuscation_score, 4),
            "signal_kinds": sorted({s.kind for s in self.obfuscation_signals}),
            "latency_ms": round(self.latency_ms, 2),
        }


@dataclass
class SemanticInspectionResult:
    """Output of Task [4.2] DeepSemanticInspector."""

    heuristic_score: float
    llm_score: float | None
    combined_semantic_score: float
    is_injection: bool
    attack_category: str
    language: str
    matched_rules: list[str] = field(default_factory=list)
    matched_in_channel: str = "visible"
    llm_invoked: bool = False
    llm_fallback_used: bool = False
    llm_explanation: str = ""
    evidence_quote: str = ""
    latency_ms: float = 0.0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "heuristic_score": round(self.heuristic_score, 4),
            "llm_score": round(self.llm_score, 4) if self.llm_score is not None else None,
            "combined_semantic_score": round(self.combined_semantic_score, 4),
            "is_injection": self.is_injection,
            "attack_category": self.attack_category,
            "language": self.language,
            "matched_rules": list(self.matched_rules),
            "matched_in_channel": self.matched_in_channel,
            "llm_invoked": self.llm_invoked,
            "llm_fallback_used": self.llm_fallback_used,
            "llm_explanation": self.llm_explanation[:240],
            "latency_ms": round(self.latency_ms, 2),
        }


@dataclass
class DecisionMatrixResult:
    """Output of Task [4.3] DeterministicDecisionMatrix."""

    decision: str  # "allow" | "sanitize" | "block"
    threat_score: float
    reason: str
    processed_content: str
    score_components: dict[str, float] = field(default_factory=dict)
    triggered_factors: list[str] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "threat_score": round(self.threat_score, 4),
            "reason": self.reason,
            "score_components": {k: round(v, 4) for k, v in self.score_components.items()},
            "triggered_factors": list(self.triggered_factors),
            "latency_ms": round(self.latency_ms, 2),
        }


@dataclass
class FirewallInspectionRecord:
    """Complete per-source telemetry bundle for Guard's UnifiedLogger."""

    source_id: str
    session_id: str | None
    enabled: bool
    decision: str
    threat_score: float
    reason: str
    l1_normalizer_ms: float
    l1_semantic_ms: float
    total_ms: float
    normalization: dict[str, Any] = field(default_factory=dict)
    semantic: dict[str, Any] = field(default_factory=dict)
    decision_matrix: dict[str, Any] = field(default_factory=dict)
