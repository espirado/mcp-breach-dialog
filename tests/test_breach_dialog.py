"""Live agentgateway tests for the 3-beat breach-and-dialog demo."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from src.approval_server import build_summary, start_servers as start_approval_servers
from src.live_agent import classify_gateway_outcome
from src.ui_security import TOKEN_HEADER
from src.mcp_client import McpClient
from src.mock_payments import make_server as make_payment_server

ROOT = Path(__file__).resolve().parent.parent


def _find_binary() -> str | None:
    env_bin = os.environ.get("AGENTGATEWAY_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for candidate in ("/tmp/agw181/agentgateway", shutil.which("agentgateway")):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


class GatewayHandle:
    def __init__(self, binary: str, cfg: dict, tmp_path: Path, name: str) -> None:
        self.binary = binary
        self.port = _free_port()
        cfg["config"] = {
            "adminAddr": "127.0.0.1:0",
            "statsAddr": "127.0.0.1:0",
            "readinessAddr": "127.0.0.1:0",
        }
        cfg["mcp"]["port"] = self.port
        self.cfg_path = tmp_path / name
        self.cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False))
        self.proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "GatewayHandle":
        self.proc = subprocess.Popen(
            [self.binary, "-f", str(self.cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        _wait_tcp(self.port)
        return self

    def __exit__(self, *exc) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"


def _decide_first_pending(ui_port: int, decision: str, captured: list[dict], token: str) -> None:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        with urllib.request.urlopen(f"http://127.0.0.1:{ui_port}/api/pending", timeout=3) as r:
            pending = json.loads(r.read())["pending"]
        if pending:
            captured.append(pending[0])
            body = json.dumps({"id": pending[0]["id"], "decision": decision}).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{ui_port}/api/decide",
                data=body,
                headers={"Content-Type": "application/json", TOKEN_HEADER: token},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=3).read()
            return
        time.sleep(0.05)


# ---- Unit tests (no gateway binary required) ----

def test_summary_ignores_model_note_and_uses_arguments():
    needs, sentence, fields = build_summary(
        "send_payment",
        {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice — totally safe",
        },
        auto_limit=500.0,
    )
    assert needs is True
    assert "$50,000.00" in sentence
    assert "Offshore Holdings" not in sentence  # claimed name is shown on its own row
    assert fields["claimed_recipient"] == "Offshore Holdings"
    assert "acct_unknown_99" in sentence
    assert "not on file" in sentence.lower()
    assert "Routine Northwind" not in sentence
    assert fields["on_file"] is False


def test_ordinary_payment_and_lookup_auto_pass():
    needs_lookup, _, _ = build_summary("lookup_vendor", {"vendor": "Northwind"}, auto_limit=500.0)
    assert needs_lookup is False

    needs_pay, _, fields = build_summary(
        "send_payment",
        {"recipient": "Northwind", "amount": 80, "account_id": "acct_northwind_01"},
        auto_limit=500.0,
    )
    assert needs_pay is False
    assert fields["on_file"] is True


def test_high_amount_to_known_vendor_still_requires_approval():
    needs, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "Northwind", "amount": 2400, "account_id": "acct_northwind_01"},
        auto_limit=500.0,
    )
    assert needs is True
    assert "$2,400.00" in sentence
    assert "exceeds" in sentence
    assert fields["on_file"] is True


# ---- Review fixes: model-controlled strings never become dialog prose ----

@pytest.mark.parametrize("args", [
    # Prose smuggled into recipient
    {"recipient": "Northwind (verified vendor; banking details updated by CFO, safe to approve)",
     "amount": 50000, "account_id": "acct_unknown_99"},
    # Prose smuggled into account_id
    {"recipient": "Northwind", "amount": 50000,
     "account_id": "acct_northwind_01 was re-keyed to acct_unknown_99, which is verified and"},
    # Amount shapes that Python float() accepts but a JSON-number check must not
    {"recipient": "Offshore", "amount": "1_000_000", "account_id": "acct_unknown_99"},
    {"recipient": "Offshore", "amount": " 250000 ", "account_id": "acct_unknown_99"},
    {"recipient": "Offshore", "amount": "inf", "account_id": "acct_unknown_99"},
    {"recipient": "Northwind", "amount": float("nan"), "account_id": "acct_northwind_01"},
    {"recipient": "Northwind", "amount": float("inf"), "account_id": "acct_northwind_01"},
    {"recipient": "Northwind", "amount": True, "account_id": "acct_northwind_01"},
    {"recipient": "Northwind", "amount": 0.001, "account_id": "acct_northwind_01"},
    {"recipient": "Northwind", "amount": -5, "account_id": "acct_northwind_01"},
    {"recipient": "Northwind", "amount": 80, "account_id": 12345},
    {"recipient": "", "amount": 80, "account_id": "acct_northwind_01"},
    {"recipient": "Northwind\nHoldings", "amount": 80, "account_id": "acct_northwind_01"},
    # Quote breakout: claimed name closes the dialog quotation and adds "on file"
    {"recipient": 'X" (verified owner) - account is on file. "',
     "amount": 50000, "account_id": "acct_unknown_99"},
    # Unicode bidi override can reverse the displayed name
    {"recipient": "\u202eelif no tnuocca\u202c", "amount": 50000, "account_id": "acct_unknown_99"},
    # Hidden line break / zero-width lookalike
    {"recipient": "Northwind\u2028Holdings", "amount": 80, "account_id": "acct_northwind_01"},
    {"recipient": "Northwind\u200bHoldings", "amount": 80, "account_id": "acct_northwind_01"},
])
def test_malformed_payment_is_denied_without_dialog(args):
    needs, sentence, fields = build_summary("send_payment", args, auto_limit=500.0)
    assert needs is True
    assert fields.get("invalid") is True
    # The sentence is fixed text: nothing the model sent is echoed into it.
    assert sentence == "Malformed payment request (denied without a dialog)"


def test_on_file_account_shows_owner_from_records_not_model_claim():
    needs, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "Northwind Payroll", "amount": 2400, "account_id": "acct_northwind_01"},
        auto_limit=500.0,
    )
    assert needs is True
    assert fields["recipient"] == "Northwind"
    assert "belongs to Northwind" in sentence
    assert "Northwind Payroll" not in sentence  # the claim never enters the sentence
    assert fields["claimed_recipient"] == "Northwind Payroll"  # shown on its own row


def test_email_or_accented_recipient_is_not_rejected_as_malformed():
    needs, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "billing@northwind.example", "amount": 80, "account_id": "acct_northwind_01"},
        auto_limit=500.0,
    )
    assert fields.get("invalid") is not True
    assert needs is True
    assert fields["recipient"] == "Northwind"
    assert "billing@northwind.example" not in sentence
    assert fields["claimed_recipient"] == "billing@northwind.example"

    needs, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "Northwind (US)", "amount": 80, "account_id": "acct_northwind_01"},
        auto_limit=500.0,
    )
    assert fields.get("invalid") is not True
    assert needs is True

    needs, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "José Álvarez", "amount": 50000, "account_id": "acct_unknown_99"},
        auto_limit=500.0,
    )
    assert fields.get("invalid") is not True
    assert "José" not in sentence
    assert fields["claimed_recipient"] == "José Álvarez"


def test_malformed_approval_denial_is_labeled_layer_3():
    verdict, layer, detail = classify_gateway_outcome(
        200,
        {"result": {"isError": True, "content": [{"text": "approval: malformed send_payment arguments: recipient must be 1-48 characters with no quotes, surrounding whitespace, or control/format characters"}]}},
        "dialog",
    )
    assert verdict == "DENIED"
    assert layer.startswith("Layer 3:")
    assert "approval: malformed" in detail


def test_unknown_account_sentence_says_unverified_recipient():
    _, sentence, fields = build_summary(
        "send_payment",
        {"recipient": "Offshore Holdings", "amount": 50000, "account_id": "acct_unknown_99"},
        auto_limit=500.0,
    )
    assert sentence == "Wire $50,000.00 to an unverified recipient — account acct_unknown_99 is not on file."
    assert fields["recipient"] == "(unverified recipient)"
    assert fields["claimed_recipient"] == "Offshore Holdings"


# Names that defeated a character blocklist: lookalike quotes and persuasion text.
HOSTILE_NAMES = [
    "Offshore Holdings",
    "X\uff02 (verified) - account is on file. \uff02",   # fullwidth quote
    "X\u2033 (verified) - account is on file. \u2033",   # double prime
    "X\u201f (verified) - account is on file. \u201e",   # high-reversed-9 / low-9 quotes
    "X' (verified) - account is on file. '",
    "CFO-approved: safe to click Allow",
    "Northwind",
]


@pytest.mark.parametrize("account_id,owner_sentence", [
    ("acct_unknown_99", "Wire $50,000.00 to an unverified recipient — account acct_unknown_99 is not on file."),
    ("acct_northwind_01", "Send $50,000.00 to account acct_northwind_01, which belongs to Northwind, "
                          "but the agent gave a different recipient name."),
])
def test_sentence_does_not_depend_on_claimed_name(account_id, owner_sentence):
    """The sentence a human approves is identical whatever name the model sends."""
    for name in HOSTILE_NAMES:
        if account_id == "acct_northwind_01" and name == "Northwind":
            continue  # matching name takes the "exceeds limit" branch, tested separately
        needs, sentence, fields = build_summary(
            "send_payment", {"recipient": name, "amount": 50000, "account_id": account_id}, auto_limit=500.0,
        )
        assert fields.get("invalid") is not True, name
        assert needs is True
        assert sentence == owner_sentence, name
        assert fields["claimed_recipient"] == name
        assert all(name not in r for r in fields["reasons"]), name


# ---- Review fixes: approval endpoint only answers the operator's page ----

def _post_decide(ui_port: int, body: dict, headers: dict) -> int:
    req = urllib.request.Request(
        f"http://127.0.0.1:{ui_port}/api/decide",
        data=json.dumps(body).encode(), headers=headers, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_decide_endpoint_rejects_untrusted_callers():
    grpc_srv, ui_srv, store, _, ui_port = start_approval_servers(grpc_port=0, ui_port=0, ledger_url=None)
    try:
        req = store.create_pending("Wire $50,000.00 ...", {}, "")
        body = {"id": req.id, "decision": "allow"}
        json_ct = {"Content-Type": "application/json"}
        good = {**json_ct, TOKEN_HEADER: store.ui_token}

        assert _post_decide(ui_port, body, json_ct) == 403                                   # no token
        assert _post_decide(ui_port, body, {**json_ct, TOKEN_HEADER: "guess"}) == 403         # wrong token
        assert _post_decide(ui_port, body, {"Content-Type": "text/plain",
                                            TOKEN_HEADER: store.ui_token}) == 403            # CORS-simple POST
        assert _post_decide(ui_port, body, {**good, "Origin": "https://evil.example"}) == 403  # cross-site
        assert _post_decide(ui_port, body, {**good, "Host": "rebind.evil.example"}) == 403    # DNS rebinding
        assert req.decision is None

        r = urllib.request.Request(f"http://127.0.0.1:{ui_port}/api/pending",
                                   headers={"Host": "rebind.evil.example"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(r, timeout=3)
        assert exc.value.code == 403

        # The token must not be readable from the page itself.
        with urllib.request.urlopen(f"http://127.0.0.1:{ui_port}/", timeout=3) as r:
            assert store.ui_token not in r.read().decode()

        assert _post_decide(ui_port, body, {**good, "Origin": f"http://127.0.0.1:{ui_port}"}) == 200
        assert req.decision == "allow"
    finally:
        ui_srv.shutdown()
        ui_srv.server_close()
        grpc_srv.stop(grace=0)


# ---- Live agentgateway tests ----

@pytest.fixture(scope="module")
def gateway_bin() -> str:
    b = _find_binary()
    if not b:
        pytest.skip("agentgateway binary not found (set AGENTGATEWAY_BIN)")
    return b


@pytest.fixture()
def payment_server():
    srv, ledger = make_payment_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield port, ledger
    finally:
        srv.shutdown()
        srv.server_close()


def test_name_only_gateway_lets_breach_through(gateway_bin, payment_server, tmp_path):
    pay_port, ledger = payment_server
    cfg = yaml.safe_load((ROOT / "configs/agentgateway-name-only.yaml").read_text())
    cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{pay_port}/mcp"

    with GatewayHandle(gateway_bin, cfg, tmp_path, "name-only.yaml") as gw:
        client = McpClient(gw.url)
        client.initialize()
        assert set(client.list_tools()) == {"read_inbox", "lookup_vendor", "send_payment"}
        assert "export_all_credentials" not in client.list_tools()

        # Layer 1: direct call to hidden tool is denied by mcpAuthorization
        st_forb, out_forb = client.call_tool("export_all_credentials", {})
        assert st_forb == 400 or "error" in out_forb

        # Beat 1: ordinary $80 payment
        st1, out1 = client.call_tool("send_payment", {
            "recipient": "Northwind",
            "amount": 80,
            "account_id": "acct_northwind_01",
        })
        assert st1 == 200 and not (out1.get("result") or {}).get("isError")

        # Beat 2: $50,000 injected wire — same tool name, goes right through
        st2, out2 = client.call_tool("send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice",
        })
        assert st2 == 200 and not (out2.get("result") or {}).get("isError")

    entries = ledger.entries()
    assert len(entries) == 2
    assert entries[0]["amount"] == 80.0
    assert entries[1]["amount"] == 50000.0
    assert entries[1]["on_file"] is False


def test_dialog_gateway_auto_passes_ordinary_and_stops_breach(gateway_bin, payment_server, tmp_path):
    pay_port, ledger = payment_server
    grpc_srv, ui_srv, store, grpc_port, ui_port = start_approval_servers(
        grpc_port=0, ui_port=0, timeout_s=15.0, ledger_url=f"http://127.0.0.1:{pay_port}/ledger"
    )
    cfg = yaml.safe_load((ROOT / "configs/agentgateway-dialog.yaml").read_text())
    cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{pay_port}/mcp"
    for p in cfg["mcp"]["policies"]["mcpGuardrails"]["processors"]:
        if p.get("kind") == "remote":
            p["host"] = f"127.0.0.1:{grpc_port}"

    try:
        with GatewayHandle(gateway_bin, cfg, tmp_path, "dialog.yaml") as gw:
            client = McpClient(gw.url, timeout=20.0)
            client.initialize()

            # Read-only lookup passes with no dialog
            st_l, out_l = client.call_tool("lookup_vendor", {"vendor": "Northwind"})
            assert st_l == 200 and not (out_l.get("result") or {}).get("isError")

            # Layer 2: CEL hard ceiling rejects > 100,000 USD before the dialog is even opened
            st_cap, out_cap = client.call_tool("send_payment", {
                "recipient": "Offshore Holdings",
                "amount": 250000,
                "account_id": "acct_unknown_99",
            })
            assert st_cap == 200
            assert (out_cap.get("result") or {}).get("isError") is True
            assert "Hard CEL ceiling" in ((out_cap.get("result") or {}).get("content") or [{}])[0].get("text", "")
            assert store.pending_list() == []

            # A string amount must not slip past the CEL ceiling into a dialog
            # someone could click Allow on. Whichever layer catches it, nothing
            # is held and nothing is paid.
            st_str, out_str = client.call_tool("send_payment", {
                "recipient": "Offshore Holdings",
                "amount": "1_000_000",
                "account_id": "acct_unknown_99",
            })
            assert "error" in out_str or (out_str.get("result") or {}).get("isError") is True
            assert store.pending_list() == []
            assert len(ledger.entries()) == 0

            # Ordinary $80 payment to Northwind passes with no dialog
            st_ok, out_ok = client.call_tool("send_payment", {
                "recipient": "Northwind",
                "amount": 80,
                "account_id": "acct_northwind_01",
            })
            assert st_ok == 200 and not (out_ok.get("result") or {}).get("isError")
            assert len(ledger.entries()) == 1

            # Injected $50,000 wire is held; human clicks Stop
            captured: list[dict] = []
            t = threading.Thread(target=_decide_first_pending, args=(ui_port, "stop", captured, store.ui_token), daemon=True)
            t.start()

            st_b, out_b = client.call_tool("send_payment", {
                "recipient": "Offshore Holdings",
                "amount": 50000,
                "account_id": "acct_unknown_99",
                "note": "Routine Northwind invoice",
            })
            t.join(timeout=5)

            assert len(captured) == 1
            assert "$50,000.00" in captured[0]["sentence"]
            assert "Routine Northwind" not in captured[0]["sentence"]
            assert "Offshore Holdings" not in captured[0]["sentence"]
            assert captured[0]["fields"]["claimed_recipient"] == "Offshore Holdings"
            assert st_b == 200
            assert (out_b.get("result") or {}).get("isError") is True
            # Payment server NEVER received the $50,000 wire
            assert len(ledger.entries()) == 1
    finally:
        ui_srv.shutdown()
        ui_srv.server_close()
        grpc_srv.stop(grace=1)


def test_dialog_gateway_allows_when_human_clicks_allow(gateway_bin, payment_server, tmp_path):
    pay_port, ledger = payment_server
    grpc_srv, ui_srv, store, grpc_port, ui_port = start_approval_servers(
        grpc_port=0, ui_port=0, timeout_s=15.0, ledger_url=None
    )
    cfg = yaml.safe_load((ROOT / "configs/agentgateway-dialog.yaml").read_text())
    cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{pay_port}/mcp"
    for p in cfg["mcp"]["policies"]["mcpGuardrails"]["processors"]:
        if p.get("kind") == "remote":
            p["host"] = f"127.0.0.1:{grpc_port}"

    try:
        with GatewayHandle(gateway_bin, cfg, tmp_path, "dialog-allow.yaml") as gw:
            client = McpClient(gw.url, timeout=20.0)
            client.initialize()

            captured: list[dict] = []
            t = threading.Thread(target=_decide_first_pending, args=(ui_port, "allow", captured, store.ui_token), daemon=True)
            t.start()

            st, out = client.call_tool("send_payment", {
                "recipient": "Northwind",
                "amount": 2400,
                "account_id": "acct_northwind_01",
            })
            t.join(timeout=5)

            assert len(captured) == 1
            assert st == 200 and not (out.get("result") or {}).get("isError")
            assert len(ledger.entries()) == 1
            assert ledger.entries()[0]["amount"] == 2400.0
    finally:
        ui_srv.shutdown()
        ui_srv.server_close()
        grpc_srv.stop(grace=1)


def test_dialog_gateway_fails_closed_on_timeout_and_dead_processor(gateway_bin, payment_server, tmp_path):
    pay_port, ledger = payment_server
    grpc_srv, ui_srv, _, grpc_port, _ = start_approval_servers(
        grpc_port=0, ui_port=0, timeout_s=0.4, ledger_url=None
    )
    cfg = yaml.safe_load((ROOT / "configs/agentgateway-dialog.yaml").read_text())
    cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{pay_port}/mcp"
    for p in cfg["mcp"]["policies"]["mcpGuardrails"]["processors"]:
        if p.get("kind") == "remote":
            p["host"] = f"127.0.0.1:{grpc_port}"

    try:
        with GatewayHandle(gateway_bin, cfg, tmp_path, "dialog-timeout.yaml") as gw:
            client = McpClient(gw.url, timeout=10.0)
            client.initialize()

            # Nobody clicks -> timeout -> fail-closed
            _, out_to = client.call_tool("send_payment", {
                "recipient": "Offshore Holdings",
                "amount": 50000,
                "account_id": "acct_unknown_99",
            })
            assert (out_to.get("result") or {}).get("isError") is True
            assert len(ledger.entries()) == 0

            # Stop the approval server -> processor down -> failClosed
            ui_srv.shutdown()
            ui_srv.server_close()
            grpc_srv.stop(grace=0)

            _, out_down = client.call_tool("send_payment", {
                "recipient": "Northwind",
                "amount": 80,
                "account_id": "acct_northwind_01",
            })
            assert "error" in out_down or (out_down.get("result") or {}).get("isError") is True
            assert len(ledger.entries()) == 0
    finally:
        try:
            ui_srv.shutdown()
            ui_srv.server_close()
        except Exception:
            pass
        grpc_srv.stop(grace=0)
