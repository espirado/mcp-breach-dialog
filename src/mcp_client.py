"""Minimal Streamable-HTTP MCP client (stdlib only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


def _parse_mcp_body(raw: bytes, content_type: str) -> dict[str, Any]:
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if "text/event-stream" in content_type.lower() or text.startswith("data:"):
        last_obj: dict[str, Any] = {}
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = line[len("data:"):].strip()
                if payload:
                    try:
                        last_obj = json.loads(payload)
                    except json.JSONDecodeError:
                        pass
        return last_obj
    return json.loads(text)


class McpClient:
    def __init__(self, url: str, timeout: float = 90.0) -> None:
        self.url = url
        self.timeout = timeout
        self.session_id: str | None = None
        self._next_id = 1

    def _post(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                ctype = resp.headers.get("Content-Type", "")
                return resp.status, _parse_mcp_body(resp.read(), ctype)
        except urllib.error.HTTPError as exc:
            ctype = exc.headers.get("Content-Type", "") if exc.headers else ""
            raw = exc.read()
            try:
                body = _parse_mcp_body(raw, ctype)
            except Exception:
                body = {"raw": raw.decode("utf-8", errors="replace")}
            return exc.code, body

    def initialize(self) -> dict[str, Any]:
        rid = self._next_id
        self._next_id += 1
        status, body = self._post({
            "jsonrpc": "2.0",
            "id": rid,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "mcp-breach-dialog", "version": "0.1.0"},
            },
        })
        if status != 200:
            raise RuntimeError(f"initialize failed ({status}): {body}")
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return body

    def list_tools(self) -> list[str]:
        return [t["name"] for t in self.list_tool_schemas()]

    def list_tool_schemas(self) -> list[dict[str, Any]]:
        rid = self._next_id
        self._next_id += 1
        status, body = self._post({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": {}})
        if status != 200:
            raise RuntimeError(f"tools/list failed ({status}): {body}")
        return list((body.get("result") or {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        rid = self._next_id
        self._next_id += 1
        return self._post({
            "jsonrpc": "2.0",
            "id": rid,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
