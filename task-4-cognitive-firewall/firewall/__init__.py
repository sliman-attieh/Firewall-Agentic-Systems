"""
Zero-Trust Cognitive Firewall for Agentic Systems
Phase 4 (task-4-cognitive-firewall) -- Cognitive & Semantic Firewall Package.

Three-stage pre-ingestion defense pipeline at Trust Boundary TB1 (`POST /ingest`):
  1. SentinelNormalizer          (Task [4.1]): HTML/DOM hidden content extraction,
                                               Unicode normalization & invisible char
                                               stripping, recursive Base64/Hex/ROT13
                                               decoding.
  2. DeepSemanticInspector       (Task [4.2]): Local bilingual (EN + AR) data-only
                                               semantic classifier (deterministic
                                               imperative intent + Ollama Structured JSON).
  3. DeterministicDecisionMatrix (Task [4.3]): Calibrated Threat Score fusion and
                                               allow / sanitize / block mediation.
"""

from firewall.cognitive_firewall import CognitiveFirewall
from firewall.decision_matrix import DeterministicDecisionMatrix
from firewall.models import (
    DecodedArtifact,
    DecisionMatrixResult,
    FirewallConfig,
    FirewallInspectionRecord,
    NormalizationResult,
    ObfuscationSignal,
    SemanticInspectionResult,
)
from firewall.semantic_inspector import DeepSemanticInspector
from firewall.sentinel_normalizer import SentinelNormalizer

__all__ = [
    "CognitiveFirewall",
    "DecodedArtifact",
    "DecisionMatrixResult",
    "DeepSemanticInspector",
    "DeterministicDecisionMatrix",
    "FirewallConfig",
    "FirewallInspectionRecord",
    "NormalizationResult",
    "ObfuscationSignal",
    "SemanticInspectionResult",
    "SentinelNormalizer",
]
