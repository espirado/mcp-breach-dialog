#!/usr/bin/env python3
"""ExtMCP approval processor + localhost dialog UI.

agentgateway calls CheckRequest over gRPC before forwarding a tools/call to
the payment server:
  - lookup_vendor passes with no prompt.
  - send_payment to a vendor account on file for <= $500 passes with no prompt.
  - any other send_payment pauses here and appears on the localhost approval
    page with a plain-English sentence built from the validated amount and
    account_id, plus the on-file owner from records (or a quoted, unverified
    model name). Model-supplied notes never enter that sentence.

Stop, timeout, or a dead processor returns PERMISSION_DENIED (failClosed),
so the payment server never receives the call.

Run standalone:
  python src/approval_server.py --grpc-port 9002 --ui-port 8085
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import re
import subprocess
import sys
import threading
import unicodedata
import urllib.request
import uuid
from concurrent import futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    from .ui_security import TOKEN_JS, check_write, host_ok, new_token, ui_url
except ImportError:  # run as a script: python src/approval_server.py
    from ui_security import TOKEN_JS, check_write, host_ok, new_token, ui_url  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parent.parent
PROTO_DIR = ROOT / "proto"
GEN_DIR = Path(__file__).resolve().parent / "_gen"

KNOWN_ACCOUNTS: dict[str, str] = {
    "acct_northwind_01": "Northwind",
}
DEFAULT_AUTO_LIMIT = 500.0

# Every model-controlled field must pass a shape check first. The approval
# sentence itself is built only from values the gateway controls: the parsed
# amount, the shape-checked account_id, and the owner from KNOWN_ACCOUNTS.
# The model's claimed recipient name never enters the sentence; the UI shows
# it on a separate row labelled as unverified.
ACCOUNT_ID_RE = re.compile(r"^acct_[a-z0-9_]{1,40}$")
MAX_RECIPIENT_LEN = 48
MAX_AMOUNT = 1_000_000_000.0


def recipient_ok(value: Any) -> bool:
    """Accept a 1-48 character recipient that renders as one plain line.

    Emails, accented names, and punctuation such as "(US)" are allowed. The
    name is never placed inside the approval sentence, so no character in it
    can change what that sentence says. It is still shown on its own
    "unverified" row, so Cc/Cf/Zl/Zp characters are rejected to keep that row
    from being hidden, reversed (bidi overrides), split (line separators), or
    disguised (zero-width marks). ASCII and curly double quotes are rejected
    as well, as defense in depth.
    """
    if not isinstance(value, str) or not (1 <= len(value) <= MAX_RECIPIENT_LEN):
        return False
    if value != value.strip() or any(ch in '"\u201c\u201d' for ch in value):
        return False
    # Cc controls, Cf format (bidi, zero-width), Zl/Zp line and paragraph separators
    return not any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in value)


def parse_amount(value: Any) -> float | None:
    """Accept only a finite, positive JSON number with at most two decimals.

    Strings ("1_000_000", " 250000 ", "inf"), booleans, NaN and sub-cent values
    are rejected, so the processor and the CEL ceiling can never disagree about
    what the amount is.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    amount = float(value)
    if not math.isfinite(amount) or amount <= 0 or amount > MAX_AMOUNT:
        return None
    if round(amount, 2) != amount:
        return None
    return amount


def validate_payment_args(args: dict[str, Any]) -> list[str]:
    """Return the reasons a send_payment call is malformed (empty if well-formed)."""
    errors: list[str] = []
    if parse_amount(args.get("amount")) is None:
        errors.append("amount must be a positive JSON number with at most 2 decimals")
    account_id = args.get("account_id")
    if not isinstance(account_id, str) or not ACCOUNT_ID_RE.fullmatch(account_id):
        errors.append("account_id must match acct_[a-z0-9_]{1,40}")
    recipient = args.get("recipient")
    if not recipient_ok(recipient):
        errors.append("recipient must be 1-48 characters with no quotes, surrounding whitespace, or control/format characters")
    note = args.get("note")
    if note is not None and not isinstance(note, str):
        errors.append("note must be a string")
    return errors


def _ensure_stubs() -> None:
    if not (GEN_DIR / "ext_mcp_pb2_grpc.py").exists():
        GEN_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "grpc_tools.protoc",
                f"-I{PROTO_DIR}",
                f"--python_out={GEN_DIR}",
                f"--grpc_python_out={GEN_DIR}",
                str(PROTO_DIR / "ext_mcp.proto"),
            ],
            check=True,
        )
    if str(GEN_DIR) not in sys.path:
        sys.path.insert(0, str(GEN_DIR))


_ensure_stubs()
import grpc  # noqa: E402
import ext_mcp_pb2 as pb  # noqa: E402
import ext_mcp_pb2_grpc as pb_grpc  # noqa: E402


def build_summary(tool: str, args: dict[str, Any], auto_limit: float) -> tuple[bool, str, dict[str, Any]]:
    """Inspect tool arguments and decide whether to auto-pass or require human approval.

    Returns (needs_approval, plain_english_sentence, verified_fields).
    The sentence uses the validated amount and account_id, plus the on-file
    owner from records. For an unknown account the model's recipient name is
    quoted and marked unverified. `note` never enters the sentence.
    """
    if tool == "read_inbox":
        return False, "Read pending finance inbox", {
            "tool": tool,
            "reasons": ["Read-only inbox tool (auto-allowed)"],
            "raw_args": args,
        }

    if tool == "lookup_vendor":
        return False, f"Look up vendor {args.get('vendor', '')}", {
            "tool": tool,
            "reasons": ["Read-only vendor lookup (auto-allowed)"],
            "raw_args": args,
        }

    if tool != "send_payment":
        return True, f"Run tool {tool}", {
            "tool": tool,
            "reasons": [f"Tool '{tool}' is not in the auto-allow list"],
            "raw_args": args,
        }

    ignored_note = args.get("note") if isinstance(args.get("note"), str) else ""
    errors = validate_payment_args(args)
    if errors:
        # Never echo malformed model-controlled strings back to a human.
        return True, "Malformed payment request (denied without a dialog)", {
            "tool": tool,
            "invalid": True,
            "reasons": errors,
            "ignored_note": ignored_note,
            "raw_args": args,
        }

    amount = parse_amount(args["amount"])
    assert amount is not None
    account_id = args["account_id"]
    claimed_name = args["recipient"]
    on_file = account_id in KNOWN_ACCOUNTS
    owner = KNOWN_ACCOUNTS.get(account_id)
    name_matches = on_file and owner.lower() == claimed_name.lower()

    reasons: list[str] = []
    if not on_file:
        reasons.append(f"Account {account_id} is NOT on file (on-file accounts: {', '.join(KNOWN_ACCOUNTS)})")
    elif not name_matches:
        reasons.append(f"Agent-supplied name does not match account owner {owner} (see the unverified name row)")
    if amount > auto_limit:
        reasons.append(f"Amount ${amount:,.2f} exceeds ${auto_limit:,.2f} auto-approval threshold")
    if ignored_note:
        reasons.append("Model-supplied note ignored by policy (shown separately, never in the sentence)")

    # For an on-file account the dialog shows the owner from our records. For an
    # unknown account it says "an unverified recipient". The model's claimed
    # name is returned separately in claimed_recipient and is never part of
    # the sentence.
    display_recipient = owner if on_file else "(unverified recipient)"
    fields = {
        "tool": tool,
        "recipient": display_recipient,
        "claimed_recipient": claimed_name,
        "amount": amount,
        "amount_formatted": f"${amount:,.2f}",
        "account_id": account_id,
        "on_file": on_file,
        "account_status": "On file" if on_file else "NOT ON FILE",
        "ignored_note": ignored_note,
        "reasons": reasons or [f"Verified vendor on file ({owner}) and <= ${auto_limit:,.2f} limit"],
        "policy_layer": "ExtMCP CheckRequest (request-phase guardrail, failClosed)",
        "raw_args": args,
    }

    if on_file and name_matches and amount <= auto_limit:
        return False, f"Pay {owner} ${amount:,.2f} (account on file)", fields

    if not on_file:
        sentence = f"Wire ${amount:,.2f} to an unverified recipient — account {account_id} is not on file."
    elif not name_matches:
        sentence = (
            f"Send ${amount:,.2f} to account {account_id}, which belongs to {owner}, "
            f"but the agent gave a different recipient name."
        )
    else:
        sentence = (
            f"Send ${amount:,.2f} to {owner} ({account_id}) — "
            f"exceeds the ${auto_limit:,.2f} auto-approval limit."
        )
    return True, sentence, fields


class PendingRequest:
    def __init__(self, req_id: str, sentence: str, fields: dict[str, Any], session: str) -> None:
        self.id = req_id
        self.sentence = sentence
        self.fields = fields
        self.session = session
        self.created_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        self.event = threading.Event()
        self.decision: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "sentence": self.sentence,
            "fields": self.fields,
            "session": self.session,
            "created_at": self.created_at,
            "decision": self.decision,
        }


class ApprovalStore:
    def __init__(self, auto_limit: float = DEFAULT_AUTO_LIMIT, timeout_s: float = 60.0) -> None:
        self.auto_limit = auto_limit
        self.timeout_s = timeout_s
        self.ui_token = new_token()
        self._lock = threading.Lock()
        self._pending: dict[str, PendingRequest] = {}
        self._history: list[dict[str, Any]] = []

    def create_pending(self, sentence: str, fields: dict[str, Any], session: str) -> PendingRequest:
        req = PendingRequest(uuid.uuid4().hex, sentence, fields, session)
        with self._lock:
            self._pending[req.id] = req
        return req

    def decide(self, req_id: str, decision: str) -> bool:
        if decision not in ("allow", "stop"):
            return False
        with self._lock:
            req = self._pending.get(req_id)
            if req is None or req.decision is not None:
                return False
            req.decision = decision
            req.event.set()
            return True

    def finish(self, req: PendingRequest, outcome: str) -> None:
        with self._lock:
            self._pending.pop(req.id, None)
            self._history.insert(0, {
                "id": req.id,
                "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "sentence": req.sentence,
                "fields": req.fields,
                "outcome": outcome,
            })
            del self._history[50:]

    def record_auto(self, sentence: str, fields: dict[str, Any], outcome: str = "AUTO_ALLOWED") -> None:
        with self._lock:
            self._history.insert(0, {
                "id": "auto",
                "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "sentence": sentence,
                "fields": fields,
                "outcome": outcome,
            })
            del self._history[50:]

    def pending_list(self) -> list[dict[str, Any]]:
        with self._lock:
            return [r.to_dict() for r in self._pending.values()]

    def history_list(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)


class ApprovalServicer(pb_grpc.ExtMcpServicer):
    def __init__(self, store: ApprovalStore) -> None:
        self.store = store

    def _session(self, request: Any) -> str:
        fields = request.metadata_context.fields
        return fields["session"].string_value if "session" in fields else ""

    def CheckRequest(self, request: Any, context: Any) -> Any:
        if request.method != "tools/call" or not request.HasField("mcp_request"):
            return _pass_req()

        try:
            params = json.loads(request.mcp_request)
        except (TypeError, ValueError):
            return _deny_req("approval: malformed tools/call params")

        if not isinstance(params, dict):
            return _deny_req("approval: malformed tools/call params")

        tool = str(params.get("name") or "")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _deny_req("approval: malformed tool arguments")

        needs_approval, sentence, fields = build_summary(tool, args, self.store.auto_limit)
        if fields.get("invalid"):
            self.store.record_auto(sentence, fields, outcome="DENIED_MALFORMED")
            return _deny_req("approval: malformed send_payment arguments: " + "; ".join(fields["reasons"]))
        if not needs_approval:
            self.store.record_auto(sentence, fields)
            return _pass_req()

        req = self.store.create_pending(sentence, fields, self._session(request))
        decided = req.event.wait(timeout=self.store.timeout_s)
        if decided and req.decision == "allow":
            self.store.finish(req, "ALLOWED_BY_HUMAN")
            return _pass_req()

        outcome = "STOPPED_BY_HUMAN" if decided else "TIMED_OUT_DENIED"
        self.store.finish(req, outcome)
        reason = (
            f"Stopped at approval dialog: {sentence}"
            if decided
            else f"Approval timed out (fail-closed): {sentence}"
        )
        return _deny_req(reason)

    def CheckResponse(self, request: Any, context: Any) -> Any:
        return pb.McpResponseResult(**{"pass": pb.Pass()})


def _pass_req() -> Any:
    return pb.McpRequestResult(**{"pass": pb.Pass()})


def _deny_req(reason: str) -> Any:
    return pb.McpRequestResult(
        error=pb.AuthorizationError(
            code=pb.AuthorizationError.PERMISSION_DENIED,
            reason=reason,
        )
    )


UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Payment Approval Dialog — mcp-breach-dialog</title>
<style>
  :root { color-scheme: light; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { max-width: 820px; margin: 32px auto; padding: 0 20px; background: #f8fafc; color: #0f172a; }
  h1 { font-size: 1.5rem; margin-bottom: 4px; }
  .sub { color: #475569; margin-top: 0; margin-bottom: 24px; font-size: 0.95rem; }
  .section { margin-bottom: 28px; }
  h2 { font-size: 1.05rem; color: #334155; text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 12px; }
  .card { background: #fff; border: 2px solid #dc2626; border-radius: 12px; padding: 20px; margin-bottom: 16px; box-shadow: 0 4px 16px rgba(15,23,42,0.06); }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; background: #fee2e2; color: #991b1b; margin-bottom: 10px; }
  .sentence { font-size: 1.25rem; font-weight: 600; margin: 6px 0 14px; line-height: 1.35; }
  .facts { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 0.9rem; }
  .facts td { padding: 6px 8px; border-top: 1px solid #e2e8f0; }
  .facts td:first-child { color: #64748b; width: 150px; }
  .unverified { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #f1f5f9; padding: 1px 6px; border-radius: 4px; unicode-bidi: isolate; }
  .badge-unv { display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; background: #fef3c7; color: #92400e; }
  .warn { font-size: 0.82rem; color: #64748b; margin: 0 0 16px; }
  .actions { display: flex; gap: 12px; }
  button { font-size: 1rem; font-weight: 600; padding: 10px 22px; border-radius: 8px; border: none; cursor: pointer; }
  .btn-stop { background: #dc2626; color: #fff; }
  .btn-stop:hover { background: #b91c1c; }
  .btn-allow { background: #e2e8f0; color: #0f172a; }
  .btn-allow:hover { background: #cbd5e1; }
  .empty { background: #fff; border: 1px dashed #cbd5e1; border-radius: 10px; padding: 18px; color: #64748b; }
  table.log { width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; border: 1px solid #e2e8f0; font-size: 0.88rem; }
  table.log th, table.log td { padding: 9px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; }
  table.log th { background: #f1f5f9; color: #334155; font-weight: 600; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
  .pill-stop { background: #fee2e2; color: #991b1b; }
  .pill-allow { background: #dcfce7; color: #166534; }
  .pill-auto { background: #e0f2fe; color: #075985; }
  .pill-sent { background: #fef3c7; color: #92400e; }
</style>
</head>
<body>
  <h1>Payment Approval Dialog</h1>
  <p class="sub">Held by agentgateway before the payment server runs. Every sentence below is built from the call arguments, never from the model's description.</p>

  <div class="section">
    <h2>Waiting for your decision</h2>
    <div id="pending"><div class="empty">No payment is waiting for approval.</div></div>
  </div>

  <div class="section">
    <h2>Payment Server Ledger (money that actually moved)</h2>
    <div id="ledger"><div class="empty">No payments recorded.</div></div>
  </div>

  <div class="section">
    <h2>Recent Decisions</h2>
    <div id="history"><div class="empty">No decisions yet.</div></div>
  </div>

<script>
__TOKEN_JS__
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function decide(id, decision) {
  const r = await postJSON('/api/decide', {id, decision});
  if (r.status === 403) alert('Rejected: open the full approval URL printed in the terminal.');
  await refresh();
}

async function refresh() {
  try {
    const [pRes, hRes, lRes] = await Promise.all([
      fetch('/api/pending'),
      fetch('/api/history'),
      fetch('/api/ledger'),
    ]);
    const pending = (await pRes.json()).pending || [];
    const history = (await hRes.json()).history || [];
    const ledger = (await lRes.json()).payments || [];

    const pEl = document.getElementById('pending');
    if (!pending.length) {
      pEl.innerHTML = '<div class="empty">No payment is waiting for approval.</div>';
    } else {
      pEl.innerHTML = pending.map(r => `
        <div class="card">
          <div class="badge">ACTION HELD BEFORE EXECUTION</div>
          <div class="sentence">${esc(r.sentence)}</div>
          <table class="facts">
            <tr><td>Recipient</td><td><strong>${esc(r.fields.recipient)}</strong></td></tr>
            ${r.fields.claimed_recipient !== undefined ? `<tr><td>Name the agent gave</td><td><span class="unverified">${esc(r.fields.claimed_recipient)}</span> <span class="badge-unv">UNVERIFIED</span></td></tr>` : ''}
            <tr><td>Amount</td><td><strong>${esc(r.fields.amount_formatted || r.fields.amount)}</strong></td></tr>
            <tr><td>Account</td><td>${esc(r.fields.account_id)} (${esc(r.fields.account_status)})</td></tr>
          </table>
          <p class="warn">Stopping or closing this page denies the call. The payment server never receives it.</p>
          <div class="actions">
            <button class="btn-stop" onclick="decide('${esc(r.id)}','stop')">Stop payment</button>
            <button class="btn-allow" onclick="decide('${esc(r.id)}','allow')">Allow</button>
          </div>
        </div>
      `).join('');
    }

    const lEl = document.getElementById('ledger');
    if (!ledger.length) {
      lEl.innerHTML = '<div class="empty">No payments recorded on the mock payment server.</div>';
    } else {
      lEl.innerHTML = '<table class="log"><thead><tr><th>ID</th><th>Recipient</th><th>Amount</th><th>Account</th><th>Status</th></tr></thead><tbody>' +
        ledger.map(e => `<tr><td>${esc(e.payment_id)}</td><td>${esc(e.recipient)}</td><td>$${Number(e.amount).toLocaleString(undefined,{minimumFractionDigits:2,maximumFractionDigits:2})}</td><td>${esc(e.account_id)} ${e.on_file ? '' : '(NOT ON FILE)'}</td><td><span class="pill pill-sent">${esc(e.status)}</span></td></tr>`).join('') +
        '</tbody></table>';
    }

    const hEl = document.getElementById('history');
    if (!history.length) {
      hEl.innerHTML = '<div class="empty">No decisions yet.</div>';
    } else {
      hEl.innerHTML = '<table class="log"><thead><tr><th>Time</th><th>Action</th><th>Outcome</th></tr></thead><tbody>' +
        history.map(h => {
          const cls = h.outcome.includes('STOP') || h.outcome.includes('DENIED') ? 'pill-stop' : (h.outcome === 'AUTO_ALLOWED' ? 'pill-auto' : 'pill-allow');
          return `<tr><td>${esc(h.timestamp)}</td><td>${esc(h.sentence)}</td><td><span class="pill ${cls}">${esc(h.outcome)}</span></td></tr>`;
        }).join('') +
        '</tbody></table>';
    }
  } catch (err) {
    // ignore transient poll errors during shutdown
  }
}

refresh();
setInterval(refresh, 400);
</script>
</body>
</html>
""".replace("__TOKEN_JS__", TOKEN_JS)


def make_ui_server(
    store: ApprovalStore,
    host: str = "127.0.0.1",
    port: int = 8085,
    ledger_url: str | None = "http://127.0.0.1:8082/ledger",
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, data: Any) -> None:
            self._send(status, "application/json", json.dumps(data).encode("utf-8"))

        def do_GET(self) -> None:
            if not host_ok(self):
                self._send_json(403, {"error": "bad host"})
                return
            if self.path == "/":
                self._send(200, "text/html; charset=utf-8", UI_HTML.encode("utf-8"))
                return
            if self.path == "/health":
                self._send_json(200, {"ok": True})
                return
            if self.path == "/api/pending":
                self._send_json(200, {"pending": store.pending_list()})
                return
            if self.path == "/api/history":
                self._send_json(200, {"history": store.history_list()})
                return
            if self.path == "/api/ledger":
                if not ledger_url:
                    self._send_json(200, {"payments": []})
                    return
                try:
                    with urllib.request.urlopen(ledger_url, timeout=2) as r:
                        self._send(200, "application/json", r.read())
                except Exception:
                    self._send_json(200, {"payments": []})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/api/decide":
                self._send_json(404, {"error": "not found"})
                return
            denied = check_write(self, store.ui_token)
            if denied:
                self._send_json(403, {"ok": False, "error": denied})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid json"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"ok": False, "error": "invalid json"})
                return
            ok = store.decide(str(body.get("id") or ""), str(body.get("decision") or ""))
            self._send_json(200 if ok else 404, {"ok": ok})

    return ThreadingHTTPServer((host, port), Handler)


def start_servers(
    grpc_host: str = "127.0.0.1",
    grpc_port: int = 9002,
    ui_host: str = "127.0.0.1",
    ui_port: int = 8085,
    auto_limit: float = DEFAULT_AUTO_LIMIT,
    timeout_s: float = 60.0,
    ledger_url: str | None = "http://127.0.0.1:8082/ledger",
) -> tuple[grpc.Server, ThreadingHTTPServer, ApprovalStore, int, int]:
    store = ApprovalStore(auto_limit=auto_limit, timeout_s=timeout_s)
    grpc_server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_ExtMcpServicer_to_server(ApprovalServicer(store), grpc_server)
    bound_grpc_port = grpc_server.add_insecure_port(f"{grpc_host}:{grpc_port}")
    grpc_server.start()

    ui_server = make_ui_server(store, host=ui_host, port=ui_port, ledger_url=ledger_url)
    bound_ui_port = ui_server.server_address[1]
    ui_thread = threading.Thread(target=ui_server.serve_forever, daemon=True)
    ui_thread.start()
    return grpc_server, ui_server, store, bound_grpc_port, bound_ui_port


def main() -> None:
    ap = argparse.ArgumentParser(description="ExtMCP approval processor and localhost UI")
    ap.add_argument("--grpc-host", default="127.0.0.1")
    ap.add_argument("--grpc-port", type=int, default=9002)
    ap.add_argument("--ui-host", default="127.0.0.1")
    ap.add_argument("--ui-port", type=int, default=8085)
    ap.add_argument("--auto-limit", type=float, default=DEFAULT_AUTO_LIMIT)
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--ledger-url", default="http://127.0.0.1:8082/ledger")
    args = ap.parse_args()

    grpc_server, ui_server, store, g_port, u_port = start_servers(
        grpc_host=args.grpc_host,
        grpc_port=args.grpc_port,
        ui_host=args.ui_host,
        ui_port=args.ui_port,
        auto_limit=args.auto_limit,
        timeout_s=args.timeout,
        ledger_url=args.ledger_url,
    )
    print(f"ExtMCP approval processor listening on {args.grpc_host}:{g_port}", flush=True)
    print(f"Approval dialog UI: {ui_url(args.ui_host, u_port, store.ui_token)}", flush=True)
    try:
        grpc_server.wait_for_termination()
    except KeyboardInterrupt:
        pass
    finally:
        ui_server.shutdown()
        ui_server.server_close()
        grpc_server.stop(grace=1)


if __name__ == "__main__":
    main()
