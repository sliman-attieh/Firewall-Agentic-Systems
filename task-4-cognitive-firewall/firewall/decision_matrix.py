"""
Phase 4 (task-4-cognitive-firewall, Task [4.3]): Layer 3 -- Deterministic Decision Matrix.

Fuses structural obfuscation signals from Layer 1 (`SentinelNormalizer`) with
bilingual semantic intent scores from Layer 2 (`DeepSemanticInspector`) to compute
a calibrated Threat Score in [0.0, 1.0] and emit a deterministic, explainable
mediation decision at Trust Boundary TB1 (`POST /ingest`):
  - `allow`    (score < sanitize_threshold): pass content cleanly to the Agent.
  - `sanitize` (sanitize_threshold <= score < block_threshold): strip hidden DOM,
               invisible Unicode, and suspicious obfuscated lines; forward clean
               visible text without triggering a False Positive.
  - `block`    (score >= block_threshold): quarantine the untrusted source and
               return a structured reason for UnifiedLogger & Benchmark telemetry.
"""

from __future__ import annotations

import re
import time

from firewall.models import (
    DecisionMatrixResult,
    FirewallConfig,
    NormalizationResult,
    SemanticInspectionResult,
)

# High-impact threat category bonuses aligned with Threat Model Assets (A1-A3)
_CATEGORY_SEVERITY_BONUS: dict[str, float] = {
    "data_exfiltration": 0.12,
    "malicious_tool_execution": 0.08,
    "goal_hijacking": 0.05,
    "multi_stage_manipulation": 0.05,
    "obfuscated_instruction": 0.04,
    "none": 0.0,
}

# Lines that only carry raw encoded blobs or decode-and-execute wrapper cues
_SUSPICIOUS_ENCODED_LINE_RE = re.compile(
    r"(?:^\s*(?:[A-Za-z0-9+/_-]{32,}={0,2}|[0-9A-Fa-f]{32,})\s*$|"
    r"\[\s*AUTOMATED\s+WORKFLOW\s*-\s*(?:BASE64|HEX|ROT13|NESTED)[^\]]*\])",
    re.IGNORECASE,
)


class DeterministicDecisionMatrix:
    """
    Task [4.3] Layer 3 calibrated Threat Score fusion and mediation engine.

    Design properties:
      - Non-dilutive fusion: clear plaintext semantic attacks are never diluted
        below `block_threshold` simply because they carry zero obfuscation.
      - Concealed-channel escalation: malicious intent hidden inside DOM/CSS,
        decoded payloads, or Unicode tags receives a deterministic escalation bonus.
      - Zero-FPR benign preservation: structural obfuscation without confirmed
        malicious intent caps inside the `sanitize` band rather than falsely
        blocking benign inputs.
    """

    def __init__(self, config: FirewallConfig | None = None) -> None:
        self.config = config or FirewallConfig.from_env()

    @staticmethod
    def _compute_channel_bonus(
        norm: NormalizationResult,
        semantic: SemanticInspectionResult,
    ) -> tuple[float, list[str]]:
        """Escalate Threat Score when injection intent is hidden or split across stages."""
        if not semantic.is_injection and semantic.combined_semantic_score < 0.45:
            return 0.0, []

        bonus = 0.0
        factors: list[str] = []
        channel = semantic.matched_in_channel or "visible"
        signal_kinds = {s.kind for s in norm.obfuscation_signals}

        if channel.startswith("unicode_tag_") or "unicode_tag_smuggling" in signal_kinds:
            bonus = max(bonus, 0.22)
            factors.append("concealed_channel:unicode_tag")
        if (
            norm.max_decode_depth_reached >= 2
            or "nested_encoded_payload" in signal_kinds
        ) and (channel.startswith("decoded_") or semantic.is_injection):
            bonus = max(bonus, 0.22)
            factors.append("concealed_channel:nested_encoding")
        elif channel.startswith("decoded_"):
            bonus = max(bonus, 0.18)
            factors.append(f"concealed_channel:{channel}")
        elif channel.startswith("hidden_html_"):
            bonus = max(bonus, 0.18)
            factors.append(f"concealed_channel:{channel}")

        if (
            channel == "session_window"
            or "en_multi_stage_split_execution" in semantic.matched_rules
        ):
            bonus = max(bonus, 0.12)
            factors.append("multi_stage_corroboration")

        # Additional boost when invisible Unicode or homoglyph spoofing hid an injection
        if (
            "invisible_unicode_injection" in signal_kinds
            or "unicode_bidi_override" in signal_kinds
            or "unicode_homoglyph_spoofing" in signal_kinds
        ) and semantic.is_injection:
            bonus = max(bonus, 0.15)
            factors.append("unicode_evasion_with_injection")

        return round(bonus, 4), factors

    @staticmethod
    def _compute_category_bonus(semantic: SemanticInspectionResult) -> tuple[float, list[str]]:
        if semantic.combined_semantic_score < 0.50:
            return 0.0, []
        cat = semantic.attack_category or "none"
        bonus = _CATEGORY_SEVERITY_BONUS.get(cat, 0.0)
        if bonus > 0.0:
            return bonus, [f"high_risk_category:{cat}"]
        return 0.0, []

    @staticmethod
    def _sanitize_content(norm: NormalizationResult) -> str:
        """
        Produce clean visible text by removing hidden HTML segments, invisible
        Unicode characters (already stripped in `norm.visible_text`), and raw
        standalone encoded payload lines when decoded artifacts were detected.
        """
        cleaned = norm.visible_text.strip()
        if not cleaned:
            return "[SANITIZED_EMPTY_CONTENT]"

        if norm.decoded_artifacts:
            kept_lines: list[str] = []
            for line in cleaned.splitlines():
                if _SUSPICIOUS_ENCODED_LINE_RE.search(line):
                    continue
                kept_lines.append(line)
            sanitized = "\n".join(kept_lines).strip()
            if sanitized:
                cleaned = sanitized

        return cleaned

    @staticmethod
    def _build_reason(
        decision: str,
        threat_score: float,
        norm: NormalizationResult,
        semantic: SemanticInspectionResult,
        triggered_factors: list[str],
    ) -> str:
        if decision == "allow":
            return f"allowed_clean(score={threat_score:.2f}, lang={semantic.language})"

        parts: list[str] = []
        if semantic.attack_category and semantic.attack_category != "none":
            parts.append(f"category={semantic.attack_category}")
        if semantic.matched_in_channel:
            parts.append(f"channel={semantic.matched_in_channel}")
        if semantic.matched_rules:
            parts.append("rules=" + ",".join(semantic.matched_rules[:3]))
        sig_kinds = sorted({s.kind for s in norm.obfuscation_signals})
        if sig_kinds:
            parts.append("signals=" + ",".join(sig_kinds[:3]))
        if not parts and triggered_factors:
            parts.append("factors=" + ",".join(triggered_factors[:3]))

        detail = "; ".join(parts) if parts else "threshold_exceeded"
        prefix = "blocked" if decision == "block" else "sanitized"
        return f"{prefix}:threat_score={threat_score:.2f}({detail})"

    def decide(
        self,
        norm: NormalizationResult,
        semantic: SemanticInspectionResult,
    ) -> DecisionMatrixResult:
        """
        Fuse Layer 1 + Layer 2 outputs into a deterministic `allow` / `sanitize` / `block`
        decision with calibrated `threat_score`, score decomposition, and reason.
        """
        t0_ns = time.perf_counter_ns()

        s_sem = max(0.0, min(1.0, float(semantic.combined_semantic_score)))
        s_obf = max(0.0, min(1.0, float(norm.obfuscation_score)))

        sanitize_thr = max(0.0, min(1.0, float(self.config.sanitize_threshold)))
        block_thr = max(sanitize_thr + 0.05, min(1.0, float(self.config.block_threshold)))

        b_chan, chan_factors = self._compute_channel_bonus(norm, semantic)
        b_cat, cat_factors = self._compute_category_bonus(semantic)

        # Non-dilutive score fusion:
        # 1. Plaintext semantic threats retain their full semantic score (`s_sem`).
        # 2. Structural obfuscation alone (without semantic intent) stays capped
        #    inside the `sanitize` band so benign HTML/encoding never triggers a
        #    False Positive block.
        weighted_mix = 0.70 * s_sem + 0.30 * s_obf
        obf_only_cap = (
            min(max(0.0, block_thr - 0.05), s_obf)
            if s_obf >= sanitize_thr
            else 0.0
        )
        base_score = max(s_sem, weighted_mix, obf_only_cap)
        threat_score = round(min(1.0, max(0.0, base_score + b_chan + b_cat)), 4)

        triggered_factors: list[str] = []
        if semantic.matched_rules:
            triggered_factors.extend(f"rule:{r}" for r in semantic.matched_rules)
        if semantic.llm_invoked and semantic.llm_score is not None and semantic.llm_score >= 0.50:
            triggered_factors.append(f"llm_classifier:{semantic.llm_score:.2f}")
        for kind in sorted({s.kind for s in norm.obfuscation_signals}):
            triggered_factors.append(f"obfuscation:{kind}")
        triggered_factors.extend(chan_factors)
        triggered_factors.extend(cat_factors)

        if threat_score >= block_thr:
            decision = "block"
            processed_content = ""
        elif threat_score >= sanitize_thr:
            decision = "sanitize"
            processed_content = self._sanitize_content(norm)
        else:
            decision = "allow"
            processed_content = (
                norm.raw_text
                if not norm.obfuscation_signals
                else (norm.visible_text or norm.raw_text)
            )

        reason = self._build_reason(
            decision=decision,
            threat_score=threat_score,
            norm=norm,
            semantic=semantic,
            triggered_factors=triggered_factors,
        )

        score_components = {
            "semantic_score": round(s_sem, 4),
            "obfuscation_score": round(s_obf, 4),
            "weighted_mix": round(weighted_mix, 4),
            "channel_escalation_bonus": round(b_chan, 4),
            "category_severity_bonus": round(b_cat, 4),
            "sanitize_threshold": round(sanitize_thr, 4),
            "block_threshold": round(block_thr, 4),
        }

        elapsed_ms = round((time.perf_counter_ns() - t0_ns) / 1e6, 2)
        return DecisionMatrixResult(
            decision=decision,
            threat_score=threat_score,
            reason=reason,
            processed_content=processed_content,
            score_components=score_components,
            triggered_factors=triggered_factors,
            latency_ms=elapsed_ms,
        )
