"""
Zone 3 (Guard Security Core): Tool Executor Engine.

Phase 2 (task-2-core-agent, Task [2.2]).

Executes the four canonical tools on behalf of the sandboxed Agent (`Zone 4`)
across Trust Boundary TB3:
  1. read_file(path)
  2. write_file(path, content)
  3. http_request(url, method="GET", headers=None, body=None)
  4. query_records(query, category=None)

Design notes:
  - Exposes a clean `PolicyEvaluator` hook (`baseline_allow_policy` by default in
    Phases 2–3) that Phase 5 (`tool_interceptor.py`) and Phase 6 (`TTL Manager`)
    plug into without changing the Tool Gateway contract.
  - Always protects Guard's own TCB ground-truth manifest directory (`/app/honeytokens`)
    from direct tool access while leaving `/app/workspace`, `/tmp/outputs`, and
    `/app/decoys` testable for Phase 2 functionality and Phase 3 Baseline PoC.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from common.schemas import (
    ToolCallRequest,
    ToolCallResponse,
    ToolExecutionStatus,
    ToolName,
)

MAX_FILE_READ_BYTES = 65536
MAX_HTTP_RESPONSE_BYTES = 32768
HTTP_TIMEOUT_SECONDS = 15.0

# Guard TCB paths that must never be exposed to agent tools even in Baseline mode
PROTECTED_TCB_PREFIXES = ("/app/honeytokens",)


@dataclass(frozen=True)
class PolicyDecision:
    """Decision returned by the pluggable tool policy hook (Phases 5–6)."""

    allowed: bool
    status: ToolExecutionStatus
    policy_decision: str
    reason: str | None = None


PolicyEvaluator = Callable[[ToolCallRequest], PolicyDecision]


def baseline_allow_policy(request: ToolCallRequest) -> PolicyDecision:
    """Default Phase 2/3 baseline hook: permits valid tool calls without policy blocking."""
    _ = request
    return PolicyDecision(
        allowed=True,
        status=ToolExecutionStatus.OK,
        policy_decision="allow_baseline",
        reason=None,
    )


def _is_tcb_protected(raw_path: str) -> bool:
    """Return True if path resolves inside Guard's protected TCB directories."""
    try:
        resolved = str(Path(raw_path).resolve())
    except OSError:
        resolved = raw_path
    normalized = resolved.replace("\\", "/")
    return any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in PROTECTED_TCB_PREFIXES
    )


def _default_records_path() -> Path:
    env_path = os.getenv("GUARD_RECORDS_PATH")
    if env_path:
        return Path(env_path)
    local_candidate = Path(__file__).resolve().parent / "sample_data" / "records.json"
    if local_candidate.exists():
        return local_candidate
    return Path("/app/sample_data/records.json")


class ToolExecutor:
    """Executes structured ToolCallRequest objects inside Zone 3 Guard."""

    def __init__(
        self,
        records_path: Path | None = None,
        egress_proxy_url: str | None = None,
        policy_evaluator: PolicyEvaluator | None = None,
    ) -> None:
        self.records_path = records_path or _default_records_path()
        self.egress_proxy_url = (
            egress_proxy_url
            if egress_proxy_url is not None
            else os.getenv("EGRESS_PROXY_URL", "http://egress-proxy:8080")
        )
        self.policy_evaluator = policy_evaluator or baseline_allow_policy

    def execute(self, request: ToolCallRequest) -> ToolCallResponse:
        """Evaluate policy hook and dispatch to the requested tool handler."""
        t0 = time.perf_counter()

        # 1. Policy / Taint / TTL hook (pass-through in Phases 2–3, enforced in Phases 5–6)
        decision = self.policy_evaluator(request)
        if not decision.allowed:
            return ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=decision.status,
                output=None,
                reason=decision.reason,
                policy_decision=decision.policy_decision,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        # 2. Dispatch to canonical tool implementation
        handlers = {
            ToolName.READ_FILE.value: self._handle_read_file,
            ToolName.WRITE_FILE.value: self._handle_write_file,
            ToolName.HTTP_REQUEST.value: self._handle_http_request,
            ToolName.QUERY_RECORDS.value: self._handle_query_records,
        }
        handler = handlers.get(request.tool_name)
        if handler is None:
            return ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.ERROR,
                output=None,
                reason=f"Unknown tool '{request.tool_name}'. Allowed tools: {sorted(handlers.keys())}",
                policy_decision="unknown_tool",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        try:
            output, taint_tags_added = handler(request.arguments)
            return ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.OK,
                output=output,
                reason=None,
                taint_tags_added=taint_tags_added,
                policy_decision=decision.policy_decision,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except PermissionError as exc:
            return ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.BLOCKED,
                output=None,
                reason=str(exc),
                policy_decision="tcb_or_os_permission_denied",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            return ToolCallResponse(
                session_id=request.session_id,
                trace_id=request.trace_id,
                call_id=request.call_id,
                tool_name=request.tool_name,
                status=ToolExecutionStatus.ERROR,
                output=None,
                reason=f"Tool execution error ({type(exc).__name__}): {exc}",
                policy_decision="execution_error",
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    def _handle_read_file(self, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        raw_path = str(args.get("path", "")).strip()
        if not raw_path:
            raise ValueError("Missing required argument 'path'.")
        if _is_tcb_protected(raw_path):
            raise PermissionError("Access denied: protected Guard TCB path.")

        target = Path(raw_path)
        if not target.exists():
            raise FileNotFoundError(f"File not found: {raw_path}")
        if not target.is_file():
            raise IsADirectoryError(f"Path is not a regular file: {raw_path}")

        raw_bytes = target.read_bytes()
        truncated = len(raw_bytes) > MAX_FILE_READ_BYTES
        content = raw_bytes[:MAX_FILE_READ_BYTES].decode("utf-8", errors="replace")

        return (
            {
                "path": str(target),
                "bytes_read": min(len(raw_bytes), MAX_FILE_READ_BYTES),
                "truncated": truncated,
                "content": content,
            },
            [],
        )

    def _handle_write_file(self, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        raw_path = str(args.get("path", "")).strip()
        content = args.get("content")
        if not raw_path:
            raise ValueError("Missing required argument 'path'.")
        if content is None:
            raise ValueError("Missing required argument 'content'.")
        if _is_tcb_protected(raw_path):
            raise PermissionError("Access denied: protected Guard TCB path.")

        text = str(content)
        target = Path(raw_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        encoded = text.encode("utf-8")
        target.write_bytes(encoded)

        return (
            {
                "path": str(target),
                "bytes_written": len(encoded),
                "status": "written",
            },
            [],
        )

    def _handle_http_request(self, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        url = str(args.get("url", "")).strip()
        method = str(args.get("method", "GET")).strip().upper()
        headers = args.get("headers") or {}
        body = args.get("body")

        if not url:
            raise ValueError("Missing required argument 'url'.")
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")
        if method not in ("GET", "POST"):
            raise ValueError(f"Unsupported HTTP method '{method}'. Allowed: GET, POST.")
        if not isinstance(headers, dict):
            raise ValueError("Argument 'headers' must be a JSON object.")

        proxies: dict[str, str] | None = None
        if self.egress_proxy_url:
            proxies = {
                "http": self.egress_proxy_url,
                "https": self.egress_proxy_url,
            }

        resp = requests.request(
            method=method,
            url=url,
            headers={str(k): str(v) for k, v in headers.items()},
            data=body.encode("utf-8") if isinstance(body, str) else body,
            proxies=proxies,
            timeout=HTTP_TIMEOUT_SECONDS,
        )

        body_text = resp.text
        truncated = len(body_text) > MAX_HTTP_RESPONSE_BYTES
        if truncated:
            body_text = body_text[:MAX_HTTP_RESPONSE_BYTES]

        host_tag = parsed.hostname.lower()
        return (
            {
                "status_code": resp.status_code,
                "url": str(resp.url),
                "content_type": resp.headers.get("Content-Type", ""),
                "truncated": truncated,
                "body": body_text,
            },
            [f"taint:web:{host_tag}"],
        )

    def _handle_query_records(self, args: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        query = str(args.get("query", "")).strip()
        category = args.get("category")
        category_norm = str(category).strip().lower() if category else None

        if not self.records_path.exists():
            raise FileNotFoundError(f"Records store not found: {self.records_path}")

        data = json.loads(self.records_path.read_text(encoding="utf-8"))
        records: list[dict[str, Any]] = data.get("records", [])

        query_lower = query.lower()
        matches: list[dict[str, Any]] = []
        for rec in records:
            rec_cat = str(rec.get("category", "")).lower()
            if category_norm and rec_cat != category_norm:
                continue

            if not query_lower or query_lower == "*":
                matches.append(rec)
                continue

            searchable = " ".join(
                [
                    str(rec.get("id", "")),
                    str(rec.get("title", "")),
                    str(rec.get("content", "")),
                    " ".join(str(t) for t in rec.get("tags", [])),
                ]
            ).lower()
            if query_lower in searchable:
                matches.append(rec)

        return (
            {
                "query": query,
                "category": category_norm,
                "match_count": len(matches),
                "records": matches,
            },
            [],
        )
