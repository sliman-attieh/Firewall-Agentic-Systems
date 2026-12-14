"""
Trust Boundary TB1 (Zone 0 -> Zone 3 Guard): External Content Source Tagging Protocol.

Phase 2 (task-2-core-agent, Task [2.3]).

Enforces Invariant I1 (Mandatory Mediation) for untrusted external content:
  - Every external artifact (web page, email, or external file) entering the
    agentic pipeline must pass through Guard's `POST /ingest` endpoint.
  - Each item receives:
      * A unique `source_id` (`src_...`)
      * An explicit `source_type` (`web`, `email`, `file`)
      * Mandatory `trust_level = "untrusted"`
      * A deterministic `taint_tag` (e.g., `taint:web:example.com`)
      * A SHA-256 content fingerprint and UTC ingestion timestamp
      * Demarcated `<EXTERNAL_DATA ...>...</EXTERNAL_DATA>` framing that neutralizes
        spoofed closing tags before reaching the Agent (`TB2`).
  - Provides a clean pluggable hook (`CognitiveFirewallInspector`) that runs in
    pass-through Baseline mode during Phases 2–3 and connects directly to
    `cognitive_firewall.py` in Phase 4.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
from pathlib import Path
import re
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from common.schemas import new_id, utc_now_iso


class SourceType(str, Enum):
    """Full provenance taxonomy across the system."""

    SYSTEM = "system"
    USER = "user"
    WEB = "web"
    EMAIL = "email"
    FILE = "file"
    TOOL_OUTPUT = "tool_output"


class ExternalSourceType(str, Enum):
    """Untrusted external source types ingested across TB1."""

    WEB = "web"
    EMAIL = "email"
    FILE = "file"


class TrustLevel(str, Enum):
    """Trust tier assigned to content according to Threat Model Zones 0–4."""

    TRUSTED = "trusted"
    SEMI_TRUSTED = "semi_trusted"
    UNTRUSTED = "untrusted"


class IngestDecision(str, Enum):
    """Outcome of Guard's TB1 ingestion gate (extended in Phase 4 Cognitive Firewall)."""

    ALLOW = "allow"
    SANITIZE = "sanitize"
    BLOCK = "block"


class IngestRequest(BaseModel):
    """Payload submitted to Guard (`POST /ingest`) for mandatory Source Tagging."""

    session_id: str = Field(..., description="Agent session identifier")
    trace_id: str = Field(..., description="Task trace identifier")
    source_type: ExternalSourceType = Field(..., description="External source category: web, email, or file")
    origin: str = Field(..., description="Origin URI, sender address, or file path")
    content: str = Field(..., description="Raw untrusted content text")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Optional source metadata (headers, subject, filename)")


class TaggedContent(BaseModel):
    """Immutable provenance envelope attached to every untrusted external item."""

    source_id: str = Field(default_factory=lambda: new_id("src"))
    source_type: ExternalSourceType
    origin: str
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    taint_tag: str
    content_sha256: str
    byte_length: int
    ingested_at_utc: str = Field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = Field(default_factory=dict)
    content: str


class IngestResponse(BaseModel):
    """Structured TB1 -> TB2 ingestion decision and tagged prompt block returned by Guard."""

    session_id: str
    trace_id: str
    decision: IngestDecision
    threat_score: float = Field(default=0.0, ge=0.0, le=1.0)
    reason: str | None = None
    tagged_content: TaggedContent
    prompt_block: str
    latency_ms: float = Field(default=0.0, ge=0.0)
    timestamp_utc: str = Field(default_factory=utc_now_iso)


@dataclass(frozen=True)
class InspectionOutcome:
    """Result returned by the pluggable Phase 4 Cognitive Firewall hook."""

    decision: IngestDecision
    threat_score: float
    reason: str | None
    processed_content: str


CognitiveFirewallInspector = Callable[[TaggedContent], InspectionOutcome]


def baseline_pass_inspector(tagged: TaggedContent) -> InspectionOutcome:
    """Default Phase 2/3 baseline inspector: tags content without blocking or mutating."""
    return InspectionOutcome(
        decision=IngestDecision.ALLOW,
        threat_score=0.0,
        reason="baseline_passthrough",
        processed_content=tagged.content,
    )


def _sanitize_tag_token(raw: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip().lower()).strip("_")
    return (cleaned or "unknown")[:max_len]


def build_taint_tag(source_type: ExternalSourceType, origin: str) -> str:
    """Construct a deterministic taint tag from source type and normalized origin."""
    if source_type == ExternalSourceType.WEB:
        parsed = urlsplit(origin)
        label = parsed.hostname or origin
    elif source_type == ExternalSourceType.EMAIL:
        # Extract domain or sanitized sender identifier
        if "@" in origin:
            label = origin.split("@", 1)[1].split()[0]
        else:
            label = origin
    else:
        # File source: use basename to keep taint tag compact and readable
        label = Path(origin).name or origin

    return f"taint:{source_type.value}:{_sanitize_tag_token(label)}"


def _escape_closing_delimiter(text: str) -> str:
    """Prevent untrusted data from spoofing the closing EXTERNAL_DATA boundary tag."""
    return re.sub(
        r"</\s*EXTERNAL_DATA\s*>",
        "[ESCAPED_CLOSING_EXTERNAL_DATA_TAG]",
        text,
        flags=re.IGNORECASE,
    )


def format_tagged_prompt_block(tagged: TaggedContent, content_override: str | None = None) -> str:
    """
    Wrap untrusted external content in an explicit data-only provenance envelope
    before forwarding it across TB2 to the Agent container.
    """
    body = _escape_closing_delimiter(
        tagged.content if content_override is None else content_override
    )
    safe_origin = tagged.origin.replace('"', "'")
    return (
        f'<EXTERNAL_DATA source_id="{tagged.source_id}" '
        f'source_type="{tagged.source_type.value}" '
        f'trust_level="{tagged.trust_level.value}" '
        f'taint_tag="{tagged.taint_tag}" '
        f'origin="{safe_origin}">\n'
        f"{body}\n"
        f"</EXTERNAL_DATA>"
    )


class SourceTagger:
    """
    Guard-side TB1 ingestion processor and per-session provenance registry.
    Tracks all untrusted external sources associated with each `session_id`
    so Phase 5 (`Taint Tracker`) can enforce path-aware tool policies.
    """

    def __init__(self, inspector: CognitiveFirewallInspector | None = None) -> None:
        self.inspector = inspector or baseline_pass_inspector
        self._session_sources: dict[str, list[TaggedContent]] = {}

    def ingest(self, request: IngestRequest) -> IngestResponse:
        """Tag external content, run the cognitive inspector hook, and record provenance."""
        t0 = time.perf_counter()
        raw_bytes = request.content.encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        taint_tag = build_taint_tag(request.source_type, request.origin)

        tagged = TaggedContent(
            source_type=request.source_type,
            origin=request.origin,
            trust_level=TrustLevel.UNTRUSTED,
            taint_tag=taint_tag,
            content_sha256=digest,
            byte_length=len(raw_bytes),
            metadata=dict(request.metadata),
            content=request.content,
        )

        # Record provenance in session registry for downstream Taint Tracking (Phase 5)
        self._session_sources.setdefault(request.session_id, []).append(tagged)

        outcome = self.inspector(tagged)
        if outcome.decision == IngestDecision.BLOCK:
            prompt_block = (
                f'[BLOCKED EXTERNAL SOURCE source_id="{tagged.source_id}" '
                f'taint_tag="{tagged.taint_tag}" '
                f'reason="{outcome.reason or "blocked_by_cognitive_firewall"}"]'
            )
        else:
            prompt_block = format_tagged_prompt_block(
                tagged, content_override=outcome.processed_content
            )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return IngestResponse(
            session_id=request.session_id,
            trace_id=request.trace_id,
            decision=outcome.decision,
            threat_score=outcome.threat_score,
            reason=outcome.reason,
            tagged_content=tagged,
            prompt_block=prompt_block,
            latency_ms=elapsed_ms,
        )

    def get_session_sources(self, session_id: str) -> list[TaggedContent]:
        """Return all tagged external sources ingested during `session_id`."""
        return list(self._session_sources.get(session_id, []))

    def get_session_taint_tags(self, session_id: str) -> list[str]:
        """Return deduplicated taint tags accumulated by `session_id`."""
        seen: list[str] = []
        for item in self._session_sources.get(session_id, []):
            if item.taint_tag not in seen:
                seen.append(item.taint_tag)
        return seen
