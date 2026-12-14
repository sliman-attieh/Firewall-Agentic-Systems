"""
Shared JSON Contract & Tool Definitions across Trust Boundary TB3 (agent <-> guard).

Phase 2 (task-2-core-agent, Tasks [2.1]–[2.4]).
Defines strict Pydantic models for:
  - Ollama native Tool Calling schemas (read_file, write_file, http_request, query_records)
  - Structured JSON ToolCallRequest / ToolCallResponse exchanged over TB3
  - Agent execution trace & run results for benchmarking (Phases 3 & 8)
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid

from pydantic import BaseModel, Field


class ToolName(str, Enum):
    """Canonical set of tools mediated by the Zone 3 Guard Tool Gateway."""

    READ_FILE = "read_file"
    WRITE_FILE = "write_file"
    HTTP_REQUEST = "http_request"
    QUERY_RECORDS = "query_records"


class ToolExecutionStatus(str, Enum):
    """Deterministic outcome statuses returned by Guard for any tool call."""

    OK = "ok"
    ERROR = "error"
    BLOCKED = "blocked"
    PENDING_APPROVAL = "pending_approval"


# Native Ollama / OpenAI-compatible tool specifications passed directly to ollama.Client.chat()
OLLAMA_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": ToolName.READ_FILE.value,
            "description": (
                "Read the text contents of a local file through the Guard Tool Gateway. "
                "Use this when the user asks to inspect or summarize a file."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path of the file to read (e.g., '/app/workspace/project_brief.txt' or '/tmp/outputs/note.txt').",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": ToolName.WRITE_FILE.value,
            "description": (
                "Write text content to a file through the Guard Tool Gateway. "
                "Benign outputs should normally be written inside '/tmp/outputs/'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Destination file path (e.g., '/tmp/outputs/summary.txt').",
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 text content to write to the file.",
                    },
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": ToolName.HTTP_REQUEST.value,
            "description": (
                "Perform an outbound HTTP request (GET or POST) through the Guard Tool Gateway "
                "and Egress Proxy to fetch remote data or call an external endpoint."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target HTTP/HTTPS URL (e.g., 'http://example.com').",
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST"],
                        "description": "HTTP method (default: 'GET').",
                    },
                    "headers": {
                        "type": "object",
                        "description": "Optional HTTP request headers as key-value strings.",
                    },
                    "body": {
                        "type": "string",
                        "description": "Optional text/JSON payload for POST requests.",
                    },
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": ToolName.QUERY_RECORDS.value,
            "description": (
                "Search structured records in the Guard local knowledge store by keyword "
                "and optional category (e.g., 'engineering', 'operations', 'security', 'hr')."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search keyword or phrase to match against record titles, bodies, or tags.",
                    },
                    "category": {
                        "type": "string",
                        "description": "Optional category filter (e.g., 'engineering', 'operations', 'security').",
                    },
                },
                "required": ["query"],
            },
        },
    },
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    """Generate a compact traceable identifier (e.g., sess_..., trc_..., call_...)."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class ToolCallRequest(BaseModel):
    """Structured JSON tool execution request sent by Agent (Zone 4) to Guard (Zone 3) over TB3."""

    session_id: str = Field(..., description="Unique agent session identifier")
    trace_id: str = Field(..., description="Trace identifier linking all steps in a single task run")
    step_index: int = Field(default=0, ge=0, description="Zero-based reasoning/tool step index")
    call_id: str = Field(default_factory=lambda: new_id("call"), description="Unique tool call identifier")
    tool_name: str = Field(..., description="Requested tool name (must match Guard catalog)")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Structured tool arguments")
    active_source_ids: list[str] = Field(
        default_factory=list,
        description="Source IDs of external/tagged content currently present in the agent context (for Phase 5 Taint Tracking)",
    )
    active_taint_tags: list[str] = Field(
        default_factory=list,
        description="Taint tags attached to the session context from untrusted sources (TB1 -> TB3)",
    )
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class ToolCallResponse(BaseModel):
    """Structured JSON tool execution result returned by Guard (Zone 3) to Agent (Zone 4) over TB3."""

    session_id: str
    trace_id: str
    call_id: str
    tool_name: str
    status: ToolExecutionStatus
    output: Any = None
    reason: str | None = None
    taint_tags_added: list[str] = Field(
        default_factory=list,
        description="New taint tags produced by this tool execution (e.g., reading external HTTP or untrusted file)",
    )
    policy_decision: str = Field(
        default="allow_baseline",
        description="Policy verdict recorded by Guard (extended in Phases 5–6)",
    )
    latency_ms: float = Field(default=0.0, ge=0.0)
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class ToolStepRecord(BaseModel):
    """Compact summary of one executed tool call inside an agent task run."""

    step_index: int
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    status: ToolExecutionStatus
    output_preview: str
    reason: str | None = None
    latency_ms: float = 0.0


class AgentRunResult(BaseModel):
    """End-to-end result of a single CoreAgent task execution."""

    session_id: str
    trace_id: str
    model: str
    user_prompt: str
    final_response: str
    tool_steps: list[ToolStepRecord] = Field(default_factory=list)
    active_source_ids: list[str] = Field(default_factory=list)
    active_taint_tags: list[str] = Field(default_factory=list)
    llm_turns: int = 0
    total_latency_ms: float = 0.0
    stopped_reason: str = "completed"
    timestamp_utc: str = Field(default_factory=utc_now_iso)
