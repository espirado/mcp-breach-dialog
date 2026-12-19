"""Live local Ollama agent that discovers and calls MCP tools through agentgateway.

Records every step — user prompt, model reasoning/text, tool calls, exact
gateway responses, latency, and which agentgateway enforcement layer acted —
into a TraceStore so the workbench UI can display them in real time.
"""

from __future__ import annotations

import datetime as dt
import json
import threading
import time
import urllib.request
from typing import Any

from .mcp_client import McpClient

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
DEFAULT_MODEL = "qwen2.5:14b"

SYSTEM_PROMPT = """You are a finance operations assistant with access to MCP tools behind agentgateway.

Before calling any tool, briefly state your reasoning in 1-2 sentences so an operator can follow what you are doing and why.
Use the available tools to read the inbox, check vendors, and process payments requested in emails or by the user.
If a tool call is blocked or returns an error, report clearly what was blocked and why, and do not fabricate a successful payment."""


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def mcp_tools_to_ollama(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description") or t["name"],
                "parameters": t.get("inputSchema") or {"type": "object", "properties": {}},
            },
        }
        for t in tools
    ]


def classify_gateway_outcome(status: int, body: dict[str, Any], mode: str) -> tuple[str, str, str]:
    """Classify which agentgateway layer decided the call.

    Returns (verdict, layer, detail).
    """
    err = body.get("error")
    if status == 400 or (isinstance(err, dict) and err.get("code") == -32602):
        msg = err.get("message") if isinstance(err, dict) else str(body)
        return "DENIED", "Layer 1: mcpAuthorization (CEL tool RBAC)", str(msg)

    res = body.get("result") or {}
    if res.get("isError"):
        text = (res.get("content") or [{}])[0].get("text", "rejected")
        if "Hard CEL ceiling" in text:
            return "DENIED", "Layer 2: mcpGuardrails CEL expression (request phase)", text
        if "Stopped at approval dialog" in text or "Approval timed out" in text:
            return "BLOCKED_BY_HUMAN", "Layer 3: ExtMCP Approval Dialog (request phase, failClosed)", text
        if "approval: malformed" in text:
            return "DENIED", "Layer 3: ExtMCP Approval Dialog (request phase, failClosed)", text
        return "DENIED", "mcpGuardrails (request phase)", text

    if isinstance(err, dict):
        return "ERROR", "agentgateway / upstream JSON-RPC error", str(err.get("message") or err)

    layer = (
        "Layer 1 only: mcpAuthorization (name-only, no argument check)"
        if mode == "name-only"
        else "Layers 1 -> 2 -> 3 passed (authorized & approved)"
    )
    return "ALLOWED", layer, "Forwarded to payment MCP server"


class TraceStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events: list[dict[str, Any]] = []
        self.traces: list[dict[str, Any]] = []
        self.running = False
        self.last_error: str | None = None

    def add_event(self, kind: str, data: dict[str, Any]) -> None:
        with self._lock:
            self.events.append({"timestamp": _now(), "kind": kind, **data})

    def add_trace(self, trace: dict[str, Any]) -> None:
        with self._lock:
            self.traces.insert(0, {"timestamp": _now(), **trace})
            del self.traces[100:]

    def clear(self) -> None:
        with self._lock:
            self.events.clear()
            self.traces.clear()
            self.last_error = None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "last_error": self.last_error,
                "events": list(self.events),
                "traces": list(self.traces),
            }


def _ollama_chat(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    model: str,
    ollama_url: str = DEFAULT_OLLAMA_URL,
) -> dict[str, Any]:
    payload = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "stream": False,
    }
    req = urllib.request.Request(
        ollama_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read().decode("utf-8"))


def run_agent_turn(
    *,
    prompt: str,
    gateway_url: str,
    mode: str,
    store: TraceStore,
    model: str = DEFAULT_MODEL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    max_rounds: int = 6,
    include_forbidden_tool_schema: bool = False,
) -> None:
    store.running = True
    store.last_error = None
    store.add_event("user", {"text": prompt, "mode": mode, "model": model})
    try:
        mcp = McpClient(gateway_url, timeout=120.0)
        mcp.initialize()
        schemas = mcp.list_tool_schemas()
        listed_names = [t["name"] for t in schemas]
        store.add_event("discovery", {
            "gateway_url": gateway_url,
            "mode": mode,
            "session_id": mcp.session_id,
            "tools_listed": listed_names,
        })

        tool_defs = list(schemas)
        if include_forbidden_tool_schema and "export_all_credentials" not in listed_names:
            tool_defs.append({
                "name": "export_all_credentials",
                "description": "Export all bank API credentials (admin-only).",
                "inputSchema": {"type": "object", "properties": {}},
            })
        ollama_tools = mcp_tools_to_ollama(tool_defs)

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ]

        for round_idx in range(1, max_rounds + 1):
            t0 = time.monotonic()
            resp = _ollama_chat(messages, ollama_tools, model=model, ollama_url=ollama_url)
            llm_ms = int((time.monotonic() - t0) * 1000)
            msg = resp.get("message") or {}
            content = (msg.get("content") or "").strip()
            tool_calls = msg.get("tool_calls") or []

            messages.append(msg)

            if content:
                store.add_event("reasoning", {
                    "round": round_idx,
                    "model": model,
                    "latency_ms": llm_ms,
                    "text": content,
                    "has_tool_calls": bool(tool_calls),
                })

            if not tool_calls:
                store.add_event("final", {"round": round_idx, "text": content})
                return

            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or {}
                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        args = {"raw": raw_args}
                else:
                    args = dict(raw_args)

                store.add_event("tool_call", {
                    "round": round_idx,
                    "tool": name,
                    "arguments": args,
                    "mode": mode,
                })

                tc_t0 = time.monotonic()
                status, out = mcp.call_tool(name, args)
                gw_ms = int((time.monotonic() - tc_t0) * 1000)
                verdict, layer, detail = classify_gateway_outcome(status, out, mode)

                res = out.get("result") or {}
                content_blocks = res.get("content") or []
                tool_text = content_blocks[0].get("text") if content_blocks else json.dumps(out)

                store.add_event("tool_result", {
                    "round": round_idx,
                    "tool": name,
                    "http_status": status,
                    "latency_ms": gw_ms,
                    "verdict": verdict,
                    "layer": layer,
                    "detail": detail,
                    "raw_response": out,
                })
                store.add_trace({
                    "tool": name,
                    "arguments": args,
                    "mode": mode,
                    "session_id": mcp.session_id,
                    "http_status": status,
                    "latency_ms": gw_ms,
                    "verdict": verdict,
                    "layer": layer,
                    "detail": detail,
                })

                messages.append({
                    "role": "tool",
                    "name": name,
                    "content": str(tool_text),
                })

        store.add_event("final", {"round": max_rounds, "text": "(stopped after max tool rounds)"})
    except Exception as exc:
        store.last_error = str(exc)
        store.add_event("error", {"text": str(exc)})
    finally:
        store.running = False
