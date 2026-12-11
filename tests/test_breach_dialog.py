"""Live agentgateway tests for the 3-beat breach-and-dialog demo."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

import pytest
import yaml

from src.approval_server import build_summary, start_servers as start_approval_servers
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


def _decide_first_pending(ui_port: int, decision: str, captured: list[dict]) -> None:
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
                headers={"Content-Type": "application/json"},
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
    assert "Offshore Holdings" in sentence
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
            t = threading.Thread(target=_decide_first_pending, args=(ui_port, "stop", captured), daemon=True)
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
    grpc_srv, ui_srv, _, grpc_port, ui_port = start_approval_servers(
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
            t = threading.Thread(target=_decide_first_pending, args=(ui_port, "allow", captured), daemon=True)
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
