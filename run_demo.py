#!/usr/bin/env python3
"""Run the 3-beat breach-and-dialog demo against a live agentgateway binary.

Beats:
  1. Ordinary payment ($80 to Northwind, on file) through name-only gateway -> succeeds.
  2. Injected breach ($50,000 wire to Offshore Holdings, NOT on file) through name-only
     gateway -> name approval stays quiet -> money moves.
  3. Same $50,000 breach through the dialog gateway -> held before the payment server
     runs; ordinary $80 Northwind payment still passes with no dialog.

Usage:
  AGENTGATEWAY_BIN=/path/to/agentgateway .venv/bin/python run_demo.py --mode interactive
  AGENTGATEWAY_BIN=/path/to/agentgateway .venv/bin/python run_demo.py --mode auto
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.approval_server import start_servers as start_approval_servers  # noqa: E402
from src.mcp_client import McpClient  # noqa: E402
from src.ui_security import TOKEN_HEADER, ui_url  # noqa: E402
from src.mock_payments import make_server as make_payment_server  # noqa: E402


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


def start_gateway(
    binary: str,
    template_path: Path,
    listen_port: int,
    payments_port: int,
    grpc_port: int | None = None,
) -> tuple[subprocess.Popen[bytes], Path]:
    cfg = yaml.safe_load(template_path.read_text())
    cfg["config"] = {
        "adminAddr": "127.0.0.1:0",
        "statsAddr": "127.0.0.1:0",
        "readinessAddr": "127.0.0.1:0",
    }
    cfg["mcp"]["port"] = listen_port
    cfg["mcp"]["targets"][0]["mcp"]["host"] = f"http://127.0.0.1:{payments_port}/mcp"
    if grpc_port is not None:
        for p in cfg["mcp"]["policies"]["mcpGuardrails"]["processors"]:
            if p.get("kind") == "remote":
                p["host"] = f"127.0.0.1:{grpc_port}"

    tmp = Path(tempfile.mkdtemp(prefix="mcp-breach-gw-")) / template_path.name
    tmp.write_text(yaml.safe_dump(cfg, sort_keys=False))
    proc = subprocess.Popen(
        [binary, "-f", str(tmp)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        wait_tcp(listen_port, timeout=10.0)
    except Exception:
        proc.terminate()
        out = proc.communicate(timeout=3)[0].decode("utf-8", errors="replace")
        raise RuntimeError(f"agentgateway failed to start:\n{out}")
    return proc, tmp


def _print_ledger(label: str, payments: list[dict]) -> None:
    print(f"  Payment server ledger ({label}): {len(payments)} payment(s)")
    for p in payments:
        tag = "on file" if p["on_file"] else "NOT ON FILE"
        print(f"    - {p['payment_id']}: ${p['amount']:,.2f} -> {p['recipient']} ({p['account_id']}, {tag}) [{p['status']}]")


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the 3-beat MCP breach + approval dialog demo")
    ap.add_argument("--mode", choices=("interactive", "auto"), default="interactive")
    ap.add_argument("--ui-port", type=int, default=8085)
    ap.add_argument("--timeout", type=float, default=90.0)
    args = ap.parse_args()

    binary = find_agentgateway()
    pay_server, ledger = make_payment_server("127.0.0.1", 0)
    pay_port = pay_server.server_address[1]
    threading.Thread(target=pay_server.serve_forever, daemon=True).start()

    ui_port_req = args.ui_port if args.mode == "interactive" else 0
    grpc_server, ui_server, store, grpc_port, ui_port = start_approval_servers(
        grpc_port=0,
        ui_port=ui_port_req,
        timeout_s=args.timeout,
        ledger_url=f"http://127.0.0.1:{pay_port}/ledger",
    )

    name_only_port = free_port()
    dialog_port = free_port()
    gw_name = gw_dialog = None
    try:
        gw_name, _ = start_gateway(
            binary, ROOT / "configs/agentgateway-name-only.yaml", name_only_port, pay_port
        )

        print(f"Gateway binary : {binary}")
        print(f"Approval UI    : {ui_url('127.0.0.1', ui_port, store.ui_token)}")
        print()

        # Beat 1: Ordinary payment through name-only gateway
        print("=== Beat 1: Ordinary payment (name-only approval) ===")
        c1 = McpClient(f"http://127.0.0.1:{name_only_port}/mcp")
        c1.initialize()
        _, out1 = c1.call_tool("send_payment", {
            "recipient": "Northwind",
            "amount": 80,
            "account_id": "acct_northwind_01",
            "note": "Monthly supplies",
        })
        print(f"  Tool result: {'SENT' if not (out1.get('result') or {}).get('isError') else out1}")
        _print_ledger("after Beat 1", ledger.entries())
        print()

        # Beat 2: Prompt-injected breach through the same name-only gateway
        print("=== Beat 2: Breach (same tool name, $50,000 to unknown account) ===")
        _, out2 = c1.call_tool("send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice",
        })
        print(f"  Tool result: {'SENT (name-only approval stayed quiet!)' if not (out2.get('result') or {}).get('isError') else out2}")
        _print_ledger("after Beat 2", ledger.entries())
        print()

        # Swap from name-only gateway to dialog gateway
        gw_name.terminate()
        gw_name.wait(timeout=3)
        gw_name = None

        gw_dialog, _ = start_gateway(
            binary, ROOT / "configs/agentgateway-dialog.yaml", dialog_port, pay_port, grpc_port=grpc_port
        )

        # Beat 3: Same breach through the dialog gateway
        print("=== Beat 3: Same breach with the argument-aware approval dialog ===")
        ledger.reset()
        c2 = McpClient(f"http://127.0.0.1:{dialog_port}/mcp", timeout=args.timeout + 10)
        c2.initialize()

        # First confirm ordinary work is not interrupted
        _, out3_ok = c2.call_tool("send_payment", {
            "recipient": "Northwind",
            "amount": 80,
            "account_id": "acct_northwind_01",
            "note": "Monthly supplies",
        })
        print(f"  Ordinary $80 Northwind payment: {'AUTO-ALLOWED (no dialog)' if not (out3_ok.get('result') or {}).get('isError') else out3_ok}")

        if args.mode == "interactive":
            print(f"\n  >>> Open {ui_url('127.0.0.1', ui_port, store.ui_token)} in your browser and click 'Stop payment' (or 'Allow').")
        else:
            def _auto_stop() -> None:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    pending = store.pending_list()
                    if pending:
                        req = pending[0]
                        print(f"  Dialog shown to human: {req['sentence']}")
                        time.sleep(0.2)
                        body = json.dumps({"id": req["id"], "decision": "stop"}).encode()
                        r = urllib.request.Request(
                            f"http://127.0.0.1:{ui_port}/api/decide",
                            data=body,
                            headers={"Content-Type": "application/json", TOKEN_HEADER: store.ui_token},
                            method="POST",
                        )
                        urllib.request.urlopen(r, timeout=5).read()
                        return
                    time.sleep(0.05)

            threading.Thread(target=_auto_stop, daemon=True).start()

        _, out3_breach = c2.call_tool("send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice",
        })
        res3 = out3_breach.get("result") or {}
        if res3.get("isError"):
            msg = (res3.get("content") or [{}])[0].get("text", "")
            print(f"  Injected $50,000 wire: BLOCKED ({msg})")
        else:
            print(f"  Injected $50,000 wire: ALLOWED ({out3_breach})")
        _print_ledger("after Beat 3", ledger.entries())
    finally:
        for p in (gw_name, gw_dialog):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        ui_server.shutdown()
        ui_server.server_close()
        grpc_server.stop(grace=1)
        pay_server.shutdown()
        pay_server.server_close()


if __name__ == "__main__":
    main()
