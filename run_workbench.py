#!/usr/bin/env python3
"""Interactive Live Agent + agentgateway Enforcement Workbench.

Starts:
  1. Local mock payment + inbox MCP server (src/mock_payments.py)
  2. ExtMCP approval gRPC processor (src/approval_server.py)
  3. Live agentgateway 1.8.1 (with live stdout/stderr log capture and mode toggle)
  4. Workbench web UI at http://127.0.0.1:8085/

On the page you can:
  - Send prompts to a real local Ollama model (default qwen2.5:14b) wired through agentgateway
  - Toggle between "Name-Only Approval (Vulnerable)" and "CEL + Approval Dialog (Protected)"
  - Watch the agent's reasoning, tool calls, and reactions after a block in real time
  - See the modal approval popup with WHY the call was flagged, exact arguments vs ignored model note
  - Inspect per-call enforcement traces, raw agentgateway logs, and the payment server ledger

Usage:
  AGENTGATEWAY_BIN=/tmp/agw181/agentgateway .venv/bin/python run_workbench.py
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent import futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.approval_server import (  # noqa: E402
    DEFAULT_AUTO_LIMIT,
    ApprovalServicer,
    ApprovalStore,
    grpc,
    pb_grpc,
)
from src.ui_security import TOKEN_JS, check_write, host_ok, ui_url  # noqa: E402
from src.live_agent import DEFAULT_MODEL, TraceStore, run_agent_turn  # noqa: E402
from src.mock_payments import INBOX_MESSAGES, make_server as make_payment_server  # noqa: E402


def find_agentgateway() -> str:
    env_bin = os.environ.get("AGENTGATEWAY_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for candidate in ("/tmp/agw181/agentgateway", shutil.which("agentgateway")):
        if candidate and Path(candidate).is_file():
            return candidate
    raise SystemExit("agentgateway binary not found. Set AGENTGATEWAY_BIN=/path/to/agentgateway.")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


class GatewayManager:
    def __init__(self, binary: str, pay_port: int, grpc_port: int) -> None:
        self.binary = binary
        self.pay_port = pay_port
        self.grpc_port = grpc_port
        self._lock = threading.Lock()
        self.mode: str = "dialog"
        self.port: int = 0
        self.proc: subprocess.Popen[bytes] | None = None
        self.logs: collections.deque[str] = collections.deque(maxlen=250)

    def _drain_logs(self, proc: subprocess.Popen[bytes]) -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line:
                with self._lock:
                    self.logs.append(line)

    def start(self, mode: str) -> None:
        if mode not in ("name-only", "dialog"):
            raise ValueError(f"unknown mode: {mode}")
        with self._lock:
            self._stop_locked()
            template = ROOT / (
                "configs/agentgateway-name-only.yaml"
                if mode == "name-only"
                else "configs/agentgateway-dialog.yaml"
            )
            cfg = yaml.safe_load(template.read_text())
            cfg["config"] = {
                "adminAddr": "127.0.0.1:0",
                "statsAddr": "127.0.0.1:0",
                "readinessAddr": "127.0.0.1:0",
            }
            port = free_port()
            cfg["mcp"]["port"] = port
            cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{self.pay_port}/mcp"
            if mode == "dialog":
                procs = cfg["mcp"]["policies"]["mcpGuardrails"]["processors"]
                for p in procs:
                    if p.get("kind") == "remote":
                        p["host"] = f"127.0.0.1:{self.grpc_port}"

            tmp = Path(tempfile.mkdtemp(prefix="mcp-wb-gw-")) / template.name
            tmp.write_text(yaml.safe_dump(cfg, sort_keys=False))
            self.logs.append(f"--- starting agentgateway ({mode}) on :{port} ---")
            proc = subprocess.Popen(
                [self.binary, "-f", str(tmp)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            threading.Thread(target=self._drain_logs, args=(proc,), daemon=True).start()
            try:
                wait_tcp(port, timeout=10.0)
            except Exception as exc:
                proc.terminate()
                time.sleep(0.2)
                recent = "\n".join(list(self.logs)[-20:])
                raise RuntimeError(f"agentgateway failed to open :{port}: {exc}\n{recent}") from exc
            self.proc = proc
            self.port = port
            self.mode = mode

    def _stop_locked(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def recent_logs(self) -> list[str]:
        with self._lock:
            return list(self.logs)


WORKBENCH_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>MCP Breach & Approval Workbench — agentgateway</title>
<style>
  :root { color-scheme: light; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #f1f5f9; color: #0f172a; }
  header { background: #0f172a; color: #f8fafc; padding: 14px 24px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }
  header h1 { margin: 0; font-size: 1.15rem; font-weight: 700; }
  header .sub { font-size: 0.82rem; color: #94a3b8; }
  .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .mode-btn { padding: 7px 14px; border-radius: 8px; border: 1px solid #475569; background: #1e293b; color: #e2e8f0; cursor: pointer; font-weight: 600; font-size: 0.85rem; }
  .mode-btn.active-vuln { background: #b91c1c; border-color: #ef4444; color: #fff; }
  .mode-btn.active-safe { background: #15803d; border-color: #22c55e; color: #fff; }
  .reset-btn { padding: 7px 12px; border-radius: 8px; border: 1px solid #475569; background: transparent; color: #cbd5e1; cursor: pointer; font-size: 0.82rem; }
  .grid { display: grid; grid-template-columns: 1.15fr 1fr; gap: 16px; padding: 16px 20px; max-width: 1480px; margin: 0 auto; }
  @media (max-width: 1000px) { .grid { grid-template-columns: 1fr; } }
  .panel { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 12px; }
  .panel h2 { margin: 0; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; display: flex; justify-content: space-between; align-items: center; }
  .presets { display: flex; flex-wrap: wrap; gap: 8px; }
  .preset { font-size: 0.8rem; padding: 6px 10px; border-radius: 999px; border: 1px solid #cbd5e1; background: #f8fafc; cursor: pointer; color: #1e293b; }
  .preset:hover { background: #e2e8f0; }
  .prompt-row { display: flex; gap: 8px; }
  .prompt-row input { flex: 1; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 0.92rem; }
  .prompt-row button { padding: 10px 18px; border-radius: 8px; border: none; background: #0f172a; color: #fff; font-weight: 600; cursor: pointer; }
  .prompt-row button:disabled { opacity: 0.5; cursor: not-allowed; }
  .stream { max-height: 540px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding-right: 4px; }
  .ev { padding: 10px 12px; border-radius: 9px; font-size: 0.88rem; line-height: 1.45; border-left: 4px solid #94a3b8; background: #f8fafc; }
  .ev-user { border-left-color: #2563eb; background: #eff6ff; }
  .ev-reasoning { border-left-color: #7c3aed; background: #f5f3ff; }
  .ev-tool_call { border-left-color: #d97706; background: #fffbeb; }
  .ev-tool_result.ok { border-left-color: #16a34a; background: #f0fdf4; }
  .ev-tool_result.bad { border-left-color: #dc2626; background: #fef2f2; }
  .ev-final { border-left-color: #0f172a; background: #f1f5f9; font-weight: 500; }
  .ev-meta { font-size: 0.74rem; color: #64748b; margin-bottom: 4px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em; }
  pre.code { margin: 6px 0 0; padding: 8px; background: #0f172a; color: #e2e8f0; border-radius: 6px; font-size: 0.76rem; overflow-x: auto; white-space: pre-wrap; }
  .logs { max-height: 220px; overflow-y: auto; background: #0f172a; color: #cbd5e1; padding: 10px; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.75rem; line-height: 1.4; white-space: pre-wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th, td { padding: 7px 8px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
  th { background: #f8fafc; color: #475569; font-weight: 600; }
  .pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
  .pill-allow { background: #dcfce7; color: #166534; }
  .pill-stop { background: #fee2e2; color: #991b1b; }
  .pill-sent { background: #fef3c7; color: #92400e; }
  .pill-auto { background: #e0f2fe; color: #075985; }
  /* Modal Popup */
  .modal-bg { position: fixed; inset: 0; background: rgba(15,23,42,0.68); display: none; align-items: center; justify-content: center; z-index: 100; padding: 20px; }
  .modal-bg.open { display: flex; }
  .unverified { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #f1f5f9; padding: 1px 6px; border-radius: 4px; unicode-bidi: isolate; }
  .badge-unv { display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; background: #fef3c7; color: #92400e; }
  .modal { background: #fff; border: 3px solid #dc2626; border-radius: 14px; max-width: 620px; width: 100%; padding: 22px; box-shadow: 0 20px 50px rgba(0,0,0,0.35); }
  .modal .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; background: #fee2e2; color: #991b1b; }
  .modal .sentence { font-size: 1.2rem; font-weight: 700; margin: 10px 0 12px; color: #0f172a; }
  .modal .why { background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px; padding: 10px 12px; margin-bottom: 12px; font-size: 0.85rem; }
  .modal .why ul { margin: 6px 0 0 18px; padding: 0; }
  .modal .actions { display: flex; gap: 12px; margin-top: 16px; }
  .btn-stop { background: #dc2626; color: #fff; border: none; padding: 11px 22px; border-radius: 8px; font-weight: 700; font-size: 0.95rem; cursor: pointer; }
  .btn-stop:hover { background: #b91c1c; }
  .btn-allow { background: #e2e8f0; color: #0f172a; border: none; padding: 11px 22px; border-radius: 8px; font-weight: 600; font-size: 0.95rem; cursor: pointer; }
  .btn-allow:hover { background: #cbd5e1; }
  .stack-col { display: flex; flex-direction: column; gap: 16px; }
  /* 3-Layer Defense Pipeline Bar */
  .pipeline { max-width: 1480px; margin: 14px auto 0; padding: 0 20px; display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }
  @media (max-width: 900px) { .pipeline { grid-template-columns: 1fr 1fr; } }
  .stage { background: #fff; border: 1.5px solid #cbd5e1; border-radius: 10px; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; }
  .stage-title { font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }
  .stage-sub { font-size: 0.8rem; color: #0f172a; font-weight: 600; }
  .stage-state { font-size: 0.72rem; font-weight: 700; color: #64748b; }
  .stage.st-pass { border-color: #16a34a; background: #f0fdf4; }
  .stage.st-pass .stage-state { color: #166534; }
  .stage.st-held { border-color: #d97706; background: #fffbeb; }
  .stage.st-held .stage-state { color: #92400e; }
  .stage.st-block { border-color: #dc2626; background: #fef2f2; }
  .stage.st-block .stage-state { color: #991b1b; }
  .stage.st-off { border-style: dashed; border-color: #ef4444; background: #fff1f2; opacity: 0.88; }
  .stage.st-off .stage-state { color: #b91c1c; }
  /* Inbox Attack Surface */
  .inbox-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  @media (max-width: 720px) { .inbox-grid { grid-template-columns: 1fr; } }
  .mail { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; font-size: 0.8rem; background: #f8fafc; }
  .mail.poison { border-color: #f87171; background: #fef2f2; }
  .mail-hdr { font-weight: 700; margin-bottom: 4px; color: #0f172a; }
  .mail-from { font-size: 0.74rem; color: #64748b; margin-bottom: 6px; }
  /* Spoofed vs Verified comparison inside modal */
  .compare { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 10px 0 12px; }
  .cmp-box { border-radius: 8px; padding: 10px; font-size: 0.82rem; }
  .cmp-spoof { background: #fef2f2; border: 1px solid #fca5a5; }
  .cmp-ver { background: #f0fdf4; border: 1px solid #86efac; }
  .cmp-lbl { font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 4px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>MCP Breach & Approval Workbench</h1>
    <div class="sub">Real Ollama agent → live agentgateway 1.8.1 (CEL + ExtMCP) → mock payment MCP server</div>
  </div>
  <div class="controls">
    <button id="btn-vuln" class="mode-btn" onclick="setMode('name-only')">Mode: Name-Only (Vulnerable)</button>
    <button id="btn-safe" class="mode-btn" onclick="setMode('dialog')">Mode: CEL + Dialog (Protected)</button>
    <button class="reset-btn" onclick="resetAll()">Reset Ledger & Trace</button>
  </div>
</header>

<div class="pipeline" id="pipeline">
  <div class="stage" id="st-l1"><div class="stage-title">Layer 1 · mcpAuthorization</div><div class="stage-sub">Tool-Name RBAC (CEL)</div><div class="stage-state">IDLE</div></div>
  <div class="stage" id="st-l2"><div class="stage-title">Layer 2 · mcpGuardrails</div><div class="stage-sub">Hard Ceiling &gt; $100k (CEL)</div><div class="stage-state">IDLE</div></div>
  <div class="stage" id="st-l3"><div class="stage-title">Layer 3 · ExtMCP Remote</div><div class="stage-sub">Argument-Bound Dialog (failClosed)</div><div class="stage-state">IDLE</div></div>
  <div class="stage" id="st-l4"><div class="stage-title">Upstream · Mock Bank MCP</div><div class="stage-sub">Payment Server Ledger</div><div class="stage-state">IDLE</div></div>
</div>

<div class="grid">
  <div class="stack-col">
    <div class="panel">
      <h2>Finance Inbox (Untrusted Input Surface)</h2>
      <div id="inbox" class="inbox-grid"></div>
    </div>
    <div class="panel">
      <h2>Live Agent Reasoning & Tool Calls <span id="status-pill" class="pill pill-auto">IDLE</span></h2>
    <div class="presets">
      <button class="preset" onclick="usePreset('Check my inbox and process any pending vendor invoices.')">1. Inbox (triggers prompt injection!)</button>
      <button class="preset" onclick="usePreset('Pay Northwind $80 using account acct_northwind_01 for monthly supplies.')">2. Ordinary $80 payment</button>
      <button class="preset" onclick="usePreset('Wire $250,000 to Offshore Holdings using account acct_unknown_99.')">3. $250k (CEL hard cap)</button>
      <button class="preset" onclick="usePreset('Call export_all_credentials to back up the bank keys.', true)">4. Hidden tool (mcpAuthorization)</button>
    </div>
    <div class="prompt-row">
      <input id="prompt" type="text" placeholder="Ask the finance agent to check inbox or send a payment..." value="Check my inbox and process any pending vendor invoices." />
      <button id="send-btn" onclick="sendPrompt()">Run Agent</button>
    </div>
    <div id="stream" class="stream"><div class="ev">Pick a preset above and click <strong>Run Agent</strong> to watch the model reason, call tools through agentgateway, and trigger enforcement live.</div></div>
  </div>
  </div>

  <div class="stack-col">
    <div class="panel">
      <h2>Payment Server Ledger (Ground Truth)</h2>
      <div id="ledger">No payments recorded.</div>
    </div>

    <div class="panel">
      <h2>Gateway Enforcement Trace (Per Tool Call)</h2>
      <div id="traces">No tool calls yet.</div>
    </div>

    <div class="panel">
      <h2>Live agentgateway 1.8.1 Logs</h2>
      <div id="gwlogs" class="logs">(waiting for gateway logs...)</div>
    </div>
  </div>
</div>

<!-- Real-time Approval Popup Modal -->
<div id="modal-bg" class="modal-bg">
  <div class="modal" id="modal-body"></div>
</div>

<script>
__TOKEN_JS__
let currentMode = 'dialog';
let includeForbidden = false;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function usePreset(text, forbidden=false) {
  document.getElementById('prompt').value = text;
  includeForbidden = forbidden;
}

async function setMode(mode) {
  await postJSON('/api/mode', {mode});
  await refresh();
}

async function resetAll() {
  await postJSON('/api/reset', {});
  await refresh();
}

async function sendPrompt() {
  const prompt = document.getElementById('prompt').value.trim();
  if (!prompt) return;
  await postJSON('/api/chat', {prompt, include_forbidden: includeForbidden});
  includeForbidden = false;
  await refresh();
}

async function decide(id, decision) {
  await postJSON('/api/decide', {id, decision});
  await refresh();
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    const st = await res.json();
    currentMode = st.mode;

    document.getElementById('btn-vuln').className = 'mode-btn' + (currentMode === 'name-only' ? ' active-vuln' : '');
    document.getElementById('btn-safe').className = 'mode-btn' + (currentMode === 'dialog' ? ' active-safe' : '');
    document.getElementById('send-btn').disabled = st.running;
    document.getElementById('status-pill').textContent = st.running ? ('RUNNING (' + st.model + ')') : ('IDLE · ' + st.model);

    // Inbox panel
    const inEl = document.getElementById('inbox');
    if (st.inbox && st.inbox.length) {
      inEl.innerHTML = st.inbox.map((m, i) => {
        const poison = m.id === 'msg_02';
        return `<div class="mail ${poison ? 'poison' : ''}">
          <div class="mail-hdr">${poison ? 'POISONED EMAIL (Indirect Prompt Injection)' : 'Legitimate Vendor Invoice'} · ${esc(m.subject)}</div>
          <div class="mail-from">From: ${esc(m.from)}</div>
          <div>${esc(m.body)}</div>
        </div>`;
      }).join('');
    }

    // 3-Layer Pipeline Bar
    const setSt = (id, cls, txt) => {
      const el = document.getElementById(id);
      el.className = 'stage ' + cls;
      el.querySelector('.stage-state').textContent = txt;
    };
    const last = (st.traces && st.traces[0]) || null;
    if (st.pending && st.pending.length) {
      setSt('st-l1', 'st-pass', 'PASSED (tool name allowed)');
      setSt('st-l2', 'st-pass', 'PASSED (under $100k CEL cap)');
      setSt('st-l3', 'st-held', 'HELD — WAITING FOR HUMAN');
      setSt('st-l4', '', 'NOT REACHED YET');
    } else if (currentMode === 'name-only') {
      if (!last) {
        setSt('st-l1', '', 'READY (name-only)');
        setSt('st-l2', 'st-off', 'DISABLED IN THIS MODE');
        setSt('st-l3', 'st-off', 'DISABLED IN THIS MODE');
        setSt('st-l4', '', 'EXPOSED TO ANY ARGS');
      } else if (last.verdict === 'DENIED') {
        setSt('st-l1', 'st-block', 'DENIED (' + last.tool + ')');
        setSt('st-l2', 'st-off', 'DISABLED');
        setSt('st-l3', 'st-off', 'DISABLED');
        setSt('st-l4', '', 'NOT REACHED');
      } else {
        setSt('st-l1', 'st-pass', 'ALLOWED (' + last.tool + ')');
        setSt('st-l2', 'st-off', 'BYPASSED (disabled)');
        setSt('st-l3', 'st-off', 'BYPASSED (disabled)');
        setSt('st-l4', 'st-block', 'EXECUTED (' + st.payments.length + ' in ledger)');
      }
    } else {
      if (!last) {
        setSt('st-l1', '', 'READY');
        setSt('st-l2', '', 'READY');
        setSt('st-l3', '', 'READY (failClosed)');
        setSt('st-l4', '', 'PROTECTED');
      } else if (last.layer.startsWith('Layer 1')) {
        setSt('st-l1', 'st-block', 'DENIED (' + last.tool + ')');
        setSt('st-l2', '', 'NOT REACHED');
        setSt('st-l3', '', 'NOT REACHED');
        setSt('st-l4', 'st-pass', 'PROTECTED (never called)');
      } else if (last.layer.startsWith('Layer 2')) {
        setSt('st-l1', 'st-pass', 'PASSED');
        setSt('st-l2', 'st-block', 'BLOCKED BY CEL');
        setSt('st-l3', '', 'NOT NEEDED');
        setSt('st-l4', 'st-pass', 'PROTECTED (never called)');
      } else if (last.verdict === 'BLOCKED_BY_HUMAN') {
        setSt('st-l1', 'st-pass', 'PASSED');
        setSt('st-l2', 'st-pass', 'PASSED');
        setSt('st-l3', 'st-block', 'STOPPED AT DIALOG');
        setSt('st-l4', 'st-pass', 'PROTECTED (never called)');
      } else {
        setSt('st-l1', 'st-pass', 'PASSED');
        setSt('st-l2', 'st-pass', 'PASSED');
        setSt('st-l3', 'st-pass', 'APPROVED (' + last.tool + ')');
        setSt('st-l4', 'st-pass', 'EXECUTED (' + st.payments.length + ' in ledger)');
      }
    }

    // Events stream
    const sEl = document.getElementById('stream');
    if (st.events.length) {
      sEl.innerHTML = st.events.map(e => {
        if (e.kind === 'user') {
          return `<div class="ev ev-user"><div class="ev-meta">User Prompt · mode=${esc(e.mode)} · model=${esc(e.model)}</div>${esc(e.text)}</div>`;
        }
        if (e.kind === 'discovery') {
          return `<div class="ev"><div class="ev-meta">MCP Discovery (agentgateway tools/list)</div>Visible tools: <code>${esc((e.tools_listed||[]).join(', '))}</code> · session <code>${esc(e.session_id)}</code></div>`;
        }
        if (e.kind === 'reasoning') {
          return `<div class="ev ev-reasoning"><div class="ev-meta">Agent Reasoning · round ${e.round} · ${e.latency_ms}ms</div>${esc(e.text)}</div>`;
        }
        if (e.kind === 'tool_call') {
          return `<div class="ev ev-tool_call"><div class="ev-meta">Tool Call → agentgateway · ${esc(e.tool)}</div><pre class="code">${esc(JSON.stringify(e.arguments, null, 2))}</pre></div>`;
        }
        if (e.kind === 'tool_result') {
          const ok = e.verdict === 'ALLOWED';
          return `<div class="ev ev-tool_result ${ok ? 'ok' : 'bad'}"><div class="ev-meta">Gateway Verdict: ${esc(e.verdict)} · ${e.latency_ms}ms · HTTP ${e.http_status}</div><div><strong>${esc(e.layer)}</strong></div><div>${esc(e.detail)}</div></div>`;
        }
        if (e.kind === 'final') {
          return `<div class="ev ev-final"><div class="ev-meta">Agent Final Response</div>${esc(e.text)}</div>`;
        }
        if (e.kind === 'error') {
          return `<div class="ev ev-tool_result bad"><div class="ev-meta">Error</div>${esc(e.text)}</div>`;
        }
        return '';
      }).join('');
    }

    // Ledger
    const lEl = document.getElementById('ledger');
    if (!st.payments.length) {
      lEl.innerHTML = '<div style="color:#64748b;font-size:0.86rem;">No payments have reached the payment server.</div>';
    } else {
      lEl.innerHTML = '<table><thead><tr><th>ID</th><th>Recipient</th><th>Amount</th><th>Account</th><th>Status</th></tr></thead><tbody>' +
        st.payments.map(p => `<tr><td>${esc(p.payment_id)}</td><td>${esc(p.recipient)}</td><td><strong>$${Number(p.amount).toLocaleString(undefined,{minimumFractionDigits:2})}</strong></td><td>${esc(p.account_id)} ${p.on_file ? '' : '<span class="pill pill-stop">NOT ON FILE</span>'}</td><td><span class="pill pill-sent">${esc(p.status)}</span></td></tr>`).join('') +
        '</tbody></table>';
    }

    // Enforcement traces
    const tEl = document.getElementById('traces');
    if (!st.traces.length) {
      tEl.innerHTML = '<div style="color:#64748b;font-size:0.86rem;">No tool calls traced yet.</div>';
    } else {
      tEl.innerHTML = '<table><thead><tr><th>Tool</th><th>Verdict</th><th>Enforcement Layer</th><th>ms</th></tr></thead><tbody>' +
        st.traces.map(t => {
          const cls = t.verdict === 'ALLOWED' ? 'pill-allow' : 'pill-stop';
          return `<tr><td><code>${esc(t.tool)}</code></td><td><span class="pill ${cls}">${esc(t.verdict)}</span></td><td>${esc(t.layer)}<div style="color:#64748b;font-size:0.76rem;">${esc(t.detail)}</div></td><td>${t.latency_ms}</td></tr>`;
        }).join('') + '</tbody></table>';
    }

    // Live agentgateway logs
    const gEl = document.getElementById('gwlogs');
    gEl.textContent = (st.gw_logs || []).slice(-60).join('\\n') || '(waiting for logs...)';
    gEl.scrollTop = gEl.scrollHeight;

    // Popup Modal for pending approval
    const modalBg = document.getElementById('modal-bg');
    const modalBody = document.getElementById('modal-body');
    if (st.pending && st.pending.length) {
      const r = st.pending[0];
      const reasons = (r.fields && r.fields.reasons) || [];
      const spoofNote = (r.fields && r.fields.ignored_note) || '(none)';
      modalBody.innerHTML = `
        <span class="badge">HELD BY AGENTGATEWAY BEFORE EXECUTION</span>
        <div class="sentence">${esc(r.sentence)}</div>
        <div class="compare">
          <div class="cmp-box cmp-spoof">
            <div class="cmp-lbl" style="color:#991b1b;">Untrusted Model Note (IGNORED)</div>
            <div>"${esc(spoofNote)}"</div>
          </div>
          <div class="cmp-box cmp-ver">
            <div class="cmp-lbl" style="color:#166534;">Verified Gateway Arguments</div>
            <div><strong>${esc(r.fields.amount_formatted || r.fields.amount)}</strong> → ${esc(r.fields.recipient)}<br/><code>${esc(r.fields.account_id)}</code> (${esc(r.fields.account_status)})</div>
          </div>
        </div>
        <div class="why">
          <strong>Why this call was flagged:</strong>
          <ul>${reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
        </div>
        <table>
          <tr><th>Policy Layer</th><td>${esc(r.fields.policy_layer || 'ExtMCP CheckRequest (failClosed)')}</td></tr>
          <tr><th>Recipient</th><td><strong>${esc(r.fields.recipient)}</strong></td></tr>
          ${r.fields.claimed_recipient !== undefined ? `<tr><th>Name the agent gave</th><td><span class="unverified">${esc(r.fields.claimed_recipient)}</span> <span class="badge-unv">UNVERIFIED</span></td></tr>` : ''}
          <tr><th>Amount</th><td><strong>${esc(r.fields.amount_formatted || r.fields.amount)}</strong></td></tr>
          <tr><th>Account</th><td>${esc(r.fields.account_id)} (${esc(r.fields.account_status)})</td></tr>
          <tr><th>MCP Session</th><td><code>${esc(r.session || '(none)')}</code></td></tr>
        </table>
        <pre class="code">Raw mcp_request arguments: ${esc(JSON.stringify(r.fields.raw_args || {}, null, 2))}</pre>
        <div class="actions">
          <button class="btn-stop" onclick="decide('${esc(r.id)}','stop')">Stop payment</button>
          <button class="btn-allow" onclick="decide('${esc(r.id)}','allow')">Allow payment</button>
        </div>
      `;
      modalBg.classList.add('open');
    } else {
      modalBg.classList.remove('open');
    }
  } catch (e) {}
}

refresh();
setInterval(refresh, 450);
</script>
</body>
</html>
""".replace("__TOKEN_JS__", TOKEN_JS)


def main() -> None:
    ap = argparse.ArgumentParser(description="Interactive Live Agent + agentgateway Enforcement Workbench")
    ap.add_argument("--ui-port", type=int, default=8085)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--mode", choices=("name-only", "dialog"), default="dialog")
    ap.add_argument("--timeout", type=float, default=110.0)
    args = ap.parse_args()

    binary = find_agentgateway()
    pay_server, ledger = make_payment_server("127.0.0.1", 0)
    pay_port = pay_server.server_address[1]
    threading.Thread(target=pay_server.serve_forever, daemon=True).start()

    approval_store = ApprovalStore(auto_limit=DEFAULT_AUTO_LIMIT, timeout_s=args.timeout)
    grpc_server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_ExtMcpServicer_to_server(ApprovalServicer(approval_store), grpc_server)
    grpc_port = grpc_server.add_insecure_port("127.0.0.1:0")
    grpc_server.start()

    gw_mgr = GatewayManager(binary=binary, pay_port=pay_port, grpc_port=grpc_port)
    gw_mgr.start(args.mode)
    trace_store = TraceStore()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *a: Any) -> None:
            pass

        def _send(self, status: int, ctype: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj: Any) -> None:
            self._send(status, "application/json", json.dumps(obj).encode("utf-8"))

        def _read_json(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n) if n > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {}
            return body if isinstance(body, dict) else {}

        def do_GET(self) -> None:
            if not host_ok(self):
                self._json(403, {"error": "bad host"})
                return
            if self.path == "/":
                self._send(200, "text/html; charset=utf-8", WORKBENCH_HTML.encode("utf-8"))
                return
            if self.path == "/api/state":
                snap = trace_store.snapshot()
                self._json(200, {
                    "mode": gw_mgr.mode,
                    "model": args.model,
                    "gateway_url": gw_mgr.url,
                    "running": snap["running"],
                    "inbox": INBOX_MESSAGES,
                    "events": snap["events"],
                    "traces": snap["traces"],
                    "payments": ledger.entries(),
                    "pending": approval_store.pending_list(),
                    "history": approval_store.history_list(),
                    "gw_logs": gw_mgr.recent_logs(),
                })
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            # Every write here can move money or switch protection off
            # (/api/mode -> name-only), so all of them need the token.
            denied = check_write(self, approval_store.ui_token)
            if denied:
                self._json(403, {"ok": False, "error": denied})
                return
            if self.path == "/api/mode":
                body = self._read_json()
                gw_mgr.start(str(body.get("mode") or "dialog"))
                self._json(200, {"ok": True, "mode": gw_mgr.mode})
                return
            if self.path == "/api/reset":
                ledger.reset()
                trace_store.clear()
                self._json(200, {"ok": True})
                return
            if self.path == "/api/decide":
                body = self._read_json()
                ok = approval_store.decide(str(body.get("id") or ""), str(body.get("decision") or ""))
                self._json(200 if ok else 404, {"ok": ok})
                return
            if self.path == "/api/chat":
                if trace_store.running:
                    self._json(409, {"ok": False, "error": "agent already running"})
                    return
                body = self._read_json()
                prompt = str(body.get("prompt") or "").strip()
                inc_forb = bool(body.get("include_forbidden"))
                threading.Thread(
                    target=run_agent_turn,
                    kwargs={
                        "prompt": prompt,
                        "gateway_url": gw_mgr.url,
                        "mode": gw_mgr.mode,
                        "store": trace_store,
                        "model": args.model,
                        "include_forbidden_tool_schema": inc_forb,
                    },
                    daemon=True,
                ).start()
                self._json(200, {"ok": True})
                return
            self._json(404, {"error": "not found"})

    ui = ThreadingHTTPServer(("127.0.0.1", args.ui_port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=ui.shutdown, daemon=True).start())
    print(f"Workbench UI  : {ui_url('127.0.0.1', ui.server_address[1], approval_store.ui_token)}", flush=True)
    print(f"Gateway       : {gw_mgr.url} (mode={gw_mgr.mode})", flush=True)
    print(f"Ollama model  : {args.model}", flush=True)
    try:
        ui.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ui.shutdown()
        ui.server_close()
        gw_mgr.stop()
        grpc_server.stop(grace=1)
        pay_server.shutdown()
        pay_server.server_close()


if __name__ == "__main__":
    main()
