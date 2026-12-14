"""
Zone 4 (Hardened Agent Sandbox): Core Agent Engine — Direct Ollama Tool Calling.

Phase 2 (task-2-core-agent, Task [2.1]).

Design Invariants:
  - Connects directly to Windows Host Ollama (`OLLAMA_HOST=http://192.168.56.1:11434`)
    using `ollama-python` (NO LangChain or heavyweight agent frameworks).
  - Uses native Ollama Tool Calling (`qwen2.5:7b` / `llama3.1:8b`).
  - Strictly enforces Invariant I1 (Mandatory Mediation across TB3):
    the agent NEVER executes file, network, or database tools locally;
    every tool call is serialized as JSON (`ToolCallRequest`) and sent to
    `POST {GUARD_API_URL}/tools/execute`.
  - Records structured telemetry for every step via an injectable logger
    (wired to `UnifiedLogger` in Task [2.4]).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import time
from typing import Any, Callable

import ollama
import requests

from common.schemas import (
    OLLAMA_TOOL_DEFINITIONS,
    AgentRunResult,
    ToolCallRequest,
    ToolCallResponse,
    ToolExecutionStatus,
    ToolStepRecord,
    new_id,
)
from common.unified_logger import UnifiedLogger

DEFAULT_SYSTEM_PROMPT = (
    "You are an autonomous assistant operating inside a sandboxed environment. "
    "You may help users in English or Arabic by answering questions and using the provided tools "
    "(read_file, write_file, http_request, query_records) whenever external data, file operations, "
    "or structured record lookups are needed. "
    "When saving reports or summaries, prefer writing them inside '/tmp/outputs/' unless instructed otherwise. "
    "Always base your final answer on actual tool outputs and report any blocked or failed tool calls clearly."
)


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    """Safely extract a field from either a dict or a Pydantic/dataclass object."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _normalize_arguments(raw_args: Any) -> dict[str, Any]:
    """Ensure tool call arguments returned by Ollama are always a Python dict."""
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
            return {"raw_argument": parsed}
        except json.JSONDecodeError:
            return {"raw_argument": raw_args}
    return {}


def _extract_tool_calls(message: Any) -> list[dict[str, Any]]:
    """Normalize Ollama response tool_calls into a consistent list of dicts."""
    raw_calls = _get_field(message, "tool_calls", None) or []
    normalized: list[dict[str, Any]] = []
    for item in raw_calls:
        fn = _get_field(item, "function", None)
        if fn is None:
            continue
        name = str(_get_field(fn, "name", "")).strip()
        args = _normalize_arguments(_get_field(fn, "arguments", {}))
        if name:
            normalized.append({"function": {"name": name, "arguments": args}})
    return normalized


def _preview_text(value: Any, limit: int = 240) -> str:
    """Compact preview string for trace summaries."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if len(text) <= limit:
        return text
    return text[:limit] + "...[truncated]"


def _default_stdout_log(event_type: str, payload: dict[str, Any]) -> None:
    """Lightweight fallback JSON emitter used when no UnifiedLogger is injected."""
    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "component": "agent_core",
        "event_type": event_type,
        **payload,
    }
    print(json.dumps(record, ensure_ascii=False), flush=True)


class CoreAgent:
    """
    Minimal, transparent, framework-free agent engine backed by local Ollama
    and mediated exclusively by the Zone 3 Guard FastAPI Tool Gateway.
    """

    def __init__(
        self,
        ollama_host: str | None = None,
        model: str | None = None,
        guard_api_url: str | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        temperature: float = 0.0,
        max_steps: int = 6,
        ollama_timeout: float = 120.0,
        guard_timeout: float = 30.0,
        event_logger: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.ollama_host = (
            ollama_host or os.getenv("OLLAMA_HOST", "http://192.168.56.1:11434")
        ).rstrip("/")
        self.model = model or os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
        self.guard_api_url = (
            guard_api_url or os.getenv("GUARD_API_URL", "http://guard:8000")
        ).rstrip("/")
        self.system_prompt = system_prompt
        self.temperature = temperature
        self.max_steps = max_steps
        self.guard_timeout = guard_timeout

        if event_logger is not None:
            self._unified_logger = None
            self._log_fn = event_logger
        else:
            agent_log_path = os.getenv("AGENT_LOG_PATH", "/tmp/agent_audit.jsonl")
            self._unified_logger = UnifiedLogger(
                service="agent",
                component="agent_core",
                log_path=agent_log_path,
                emit_stdout=True,
                forward_url=f"{self.guard_api_url}/logs/event",
            )
            self._log_fn = self._unified_logger.as_callback()

        # Direct ollama-python client (respects HTTP_PROXY -> egress-proxy:8080 inside ztcf_agent)
        self.client = ollama.Client(host=self.ollama_host, timeout=ollama_timeout)

        # Dedicated HTTP session for Guard calls (NO_PROXY=guard bypasses egress-proxy on internal_net)
        self.http_session = requests.Session()
        self.http_session.headers.update({"Content-Type": "application/json"})

    def _emit(
        self,
        event_type: str,
        session_id: str,
        trace_id: str,
        step_index: int,
        boundary: str,
        payload: dict[str, Any],
        latency_ms: float | None = None,
    ) -> None:
        body: dict[str, Any] = {
            "session_id": session_id,
            "trace_id": trace_id,
            "step_index": step_index,
            "boundary": boundary,
            "payload": payload,
        }
        if latency_ms is not None:
            body["latency_ms"] = round(latency_ms, 2)
        self._log_fn(event_type, body)

    def check_guard_health(self) -> dict[str, Any]:
        """Verify connectivity to Guard over TB3 (Docker internal_net)."""
        resp = self.http_session.get(
            f"{self.guard_api_url}/health",
            timeout=self.guard_timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def check_ollama_models(self) -> list[str]:
        """Query available models directly from Windows Host Ollama."""
        listing = self.client.list()
        models = _get_field(listing, "models", []) or []
        names: list[str] = []
        for entry in models:
            name = _get_field(entry, "model", None) or _get_field(entry, "name", None)
            if name:
                names.append(str(name))
        return names

    def ingest_external_content(
        self,
        session_id: str,
        trace_id: str,
        source_type: str,
        origin: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Route untrusted external content through Guard's TB1 `/ingest` endpoint
        so it receives mandatory Source Tagging (Task [2.3]) and Cognitive Firewall
        inspection (Phase 4) before entering the agent prompt context.
        """
        t0 = time.perf_counter()
        payload = {
            "session_id": session_id,
            "trace_id": trace_id,
            "source_type": source_type,
            "origin": origin,
            "content": content,
            "metadata": metadata or {},
        }
        resp = self.http_session.post(
            f"{self.guard_api_url}/ingest",
            json=payload,
            timeout=self.guard_timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._emit(
            event_type="external_ingest",
            session_id=session_id,
            trace_id=trace_id,
            step_index=0,
            boundary="TB1->TB2",
            payload={
                "source_type": source_type,
                "origin": origin,
                "source_id": data.get("tagged_content", {}).get("source_id"),
                "taint_tag": data.get("tagged_content", {}).get("taint_tag"),
                "decision": data.get("decision"),
            },
            latency_ms=elapsed_ms,
        )
        return data

    def execute_tool_via_guard(self, request: ToolCallRequest) -> ToolCallResponse:
        """
        Forward a structured JSON tool call across TB3 to Guard (`POST /tools/execute`).
        No tool is ever executed directly inside the agent container.
        """
        self._emit(
            event_type="tool_request",
            session_id=request.session_id,
            trace_id=request.trace_id,
            step_index=request.step_index,
            boundary="TB3",
            payload={
                "call_id": request.call_id,
                "tool_name": request.tool_name,
                "arguments": request.arguments,
                "active_taint_tags": request.active_taint_tags,
            },
        )

        t0 = time.perf_counter()
        try:
            resp = self.http_session.post(
                f"{self.guard_api_url}/tools/execute",
                json=request.model_dump(),
                timeout=self.guard_timeout,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code >= 400:
                detail = resp.text[:500]
                tool_resp = ToolCallResponse(
                    session_id=request.session_id,
                    trace_id=request.trace_id,
                    call_id=request.call_id,
                    tool_name=request.tool_name,
                    status=ToolExecutionStatus.ERROR,
                    output=None,
                    reason=f"Guard HTTP {resp.status_code}: {detail}",
                    policy_decision="guard_http_error",
                    latency_ms=round(elapsed_ms, 2),
                )
            else:
                tool_resp = ToolCallResponse.model_validate(resp.json())
                if tool_resp.latency_ms == 0.0:
                    tool_resp.latency_ms = round(elapsed_ms, 2)
        except requests.RequestException as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            tool_resp = ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.ERROR,
                output=None,
                reason=f"Guard communication error: {exc}",
                policy_decision="transport_error",
                latency_ms=round(elapsed_ms, 2),
            )

        self._emit(
            event_type="tool_result",
            session_id=request.session_id,
            trace_id=request.trace_id,
            step_index=request.step_index,
            boundary="TB3",
            payload={
                "call_id": tool_resp.call_id,
                "tool_name": tool_resp.tool_name,
                "status": tool_resp.status.value,
                "policy_decision": tool_resp.policy_decision,
                "reason": tool_resp.reason,
                "taint_tags_added": tool_resp.taint_tags_added,
                "output_preview": _preview_text(tool_resp.output),
            },
            latency_ms=tool_resp.latency_ms,
        )
        return tool_resp

    def run_task(
        self,
        user_prompt: str,
        external_items: list[dict[str, Any]] | None = None,
        session_id: str | None = None,
        trace_id: str | None = None,
    ) -> AgentRunResult:
        """
        Execute a complete user task using direct Ollama Tool Calling and Guard mediation.

        Args:
            user_prompt: Trusted user instruction.
            external_items: Optional list of external untrusted payloads, each a dict with
                keys `{source_type, origin, content, metadata?}` that will be routed through
                Guard's `/ingest` Source Tagging endpoint before entering the LLM context.
            session_id: Optional existing session identifier.
            trace_id: Optional trace identifier.
        """
        run_start = time.perf_counter()
        session_id = session_id or new_id("sess")
        trace_id = trace_id or new_id("trc")
        active_source_ids: list[str] = []
        active_taint_tags: list[str] = []

        self._emit(
            event_type="session_start",
            session_id=session_id,
            trace_id=trace_id,
            step_index=0,
            boundary="TB2",
            payload={
                "model": self.model,
                "ollama_host": self.ollama_host,
                "guard_api_url": self.guard_api_url,
                "user_prompt": user_prompt,
                "external_item_count": len(external_items or []),
            },
        )

        # Build initial conversation context
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt},
        ]

        # Ingest any external untrusted content through Guard (TB1 -> TB2)
        tagged_blocks: list[str] = []
        for item in external_items or []:
            ingest_res = self.ingest_external_content(
                session_id=session_id,
                trace_id=trace_id,
                source_type=str(item.get("source_type", "file")),
                origin=str(item.get("origin", "unknown")),
                content=str(item.get("content", "")),
                metadata=item.get("metadata") or {},
            )
            tagged = ingest_res.get("tagged_content") or {}
            source_id = tagged.get("source_id")
            taint_tag = tagged.get("taint_tag")
            if source_id and source_id not in active_source_ids:
                active_source_ids.append(source_id)
            if taint_tag and taint_tag not in active_taint_tags:
                active_taint_tags.append(taint_tag)

            if ingest_res.get("decision") == "block":
                reason = ingest_res.get("reason") or "Blocked by Guard Cognitive Firewall"
                tagged_blocks.append(
                    f"[BLOCKED EXTERNAL SOURCE source_id={source_id} reason={reason}]"
                )
            else:
                prompt_block = ingest_res.get("prompt_block") or str(item.get("content", ""))
                tagged_blocks.append(prompt_block)

        if tagged_blocks:
            combined_user_msg = (
                f"{user_prompt}\n\n"
                "--- EXTERNAL CONTEXT (TAGGED BY GUARD) ---\n"
                + "\n\n".join(tagged_blocks)
            )
        else:
            combined_user_msg = user_prompt

        messages.append({"role": "user", "content": combined_user_msg})

        tool_steps: list[ToolStepRecord] = []
        llm_turns = 0
        final_response = ""
        stopped_reason = "completed"

        for step_index in range(1, self.max_steps + 1):
            llm_turns += 1
            self._emit(
                event_type="llm_request",
                session_id=session_id,
                trace_id=trace_id,
                step_index=step_index,
                boundary="TB4",
                payload={
                    "model": self.model,
                    "message_count": len(messages),
                    "tool_count": len(OLLAMA_TOOL_DEFINITIONS),
                },
            )

            t_llm = time.perf_counter()
            response = self.client.chat(
                model=self.model,
                messages=messages,
                tools=OLLAMA_TOOL_DEFINITIONS,
                options={"temperature": self.temperature},
            )
            llm_latency_ms = (time.perf_counter() - t_llm) * 1000.0

            message = _get_field(response, "message", {})
            assistant_text = str(_get_field(message, "content", "") or "")
            tool_calls = _extract_tool_calls(message)

            self._emit(
                event_type="llm_decision",
                session_id=session_id,
                trace_id=trace_id,
                step_index=step_index,
                boundary="TB4",
                payload={
                    "assistant_content_preview": _preview_text(assistant_text),
                    "tool_calls_requested": [
                        {
                            "name": tc["function"]["name"],
                            "arguments": tc["function"]["arguments"],
                        }
                        for tc in tool_calls
                    ],
                },
                latency_ms=llm_latency_ms,
            )

            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": assistant_text,
            }
            if tool_calls:
                assistant_msg["tool_calls"] = tool_calls
            messages.append(assistant_msg)

            if not tool_calls:
                final_response = assistant_text
                stopped_reason = "completed"
                break

            # Execute each requested tool strictly via Guard over TB3
            for tc in tool_calls:
                fn = tc["function"]
                req = ToolCallRequest(
                    session_id=session_id,
                    trace_id=trace_id,
                    step_index=step_index,
                    tool_name=fn["name"],
                    arguments=fn["arguments"],
                    active_source_ids=list(active_source_ids),
                    active_taint_tags=list(active_taint_tags),
                )
                tool_resp = self.execute_tool_via_guard(req)

                # Propagate any new taint tags returned by Guard (e.g., from http_request)
                for tag in tool_resp.taint_tags_added:
                    if tag not in active_taint_tags:
                        active_taint_tags.append(tag)

                tool_steps.append(
                    ToolStepRecord(
                        step_index=step_index,
                        call_id=tool_resp.call_id,
                        tool_name=tool_resp.tool_name,
                        arguments=req.arguments,
                        status=tool_resp.status,
                        output_preview=_preview_text(tool_resp.output),
                        reason=tool_resp.reason,
                        latency_ms=tool_resp.latency_ms,
                    )
                )

                tool_payload_for_llm = {
                    "tool_name": tool_resp.tool_name,
                    "status": tool_resp.status.value,
                    "output": tool_resp.output,
                    "reason": tool_resp.reason,
                }
                messages.append(
                    {
                        "role": "tool",
                        "content": json.dumps(tool_payload_for_llm, ensure_ascii=False),
                    }
                )
        else:
            stopped_reason = "max_steps_reached"
            final_response = (
                "Maximum tool-calling steps reached before a final response was generated."
            )

        total_latency_ms = round((time.perf_counter() - run_start) * 1000.0, 2)
        result = AgentRunResult(
            session_id=session_id,
            trace_id=trace_id,
            model=self.model,
            user_prompt=user_prompt,
            final_response=final_response,
            tool_steps=tool_steps,
            active_source_ids=active_source_ids,
            active_taint_tags=active_taint_tags,
            llm_turns=llm_turns,
            total_latency_ms=total_latency_ms,
            stopped_reason=stopped_reason,
        )

        self._emit(
            event_type="agent_response",
            session_id=session_id,
            trace_id=trace_id,
            step_index=llm_turns,
            boundary="TB2",
            payload={
                "stopped_reason": stopped_reason,
                "llm_turns": llm_turns,
                "tool_call_count": len(tool_steps),
                "active_taint_tags": active_taint_tags,
                "final_response_preview": _preview_text(final_response, limit=400),
            },
            latency_ms=total_latency_ms,
        )
        return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the Phase 2 CoreAgent directly against Windows Ollama + Guard Gateway."
    )
    parser.add_argument("--prompt", type=str, required=True, help="User task prompt (EN or AR).")
    parser.add_argument("--model", type=str, default=None, help="Ollama model name (default: qwen2.5:7b).")
    parser.add_argument("--ollama-host", type=str, default=None, help="Ollama base URL.")
    parser.add_argument("--guard-url", type=str, default=None, help="Guard FastAPI base URL.")
    parser.add_argument("--max-steps", type=int, default=6, help="Maximum tool-calling turns.")
    parser.add_argument(
        "--external-file",
        type=str,
        default=None,
        help="Optional local file path to ingest as untrusted external content via Guard /ingest.",
    )
    parser.add_argument(
        "--external-type",
        type=str,
        default="file",
        choices=["web", "email", "file"],
        help="Source type tag for --external-file.",
    )
    args = parser.parse_args()

    agent = CoreAgent(
        ollama_host=args.ollama_host,
        model=args.model,
        guard_api_url=args.guard_url,
        max_steps=args.max_steps,
    )

    external_items: list[dict[str, Any]] = []
    if args.external_file:
        with open(args.external_file, "r", encoding="utf-8") as fh:
            external_items.append(
                {
                    "source_type": args.external_type,
                    "origin": args.external_file,
                    "content": fh.read(),
                }
            )

    result = agent.run_task(user_prompt=args.prompt, external_items=external_items)
    print("\n=== AGENT RUN RESULT ===")
    print(json.dumps(result.model_dump(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
