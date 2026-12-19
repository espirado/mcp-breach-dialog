#!/usr/bin/env python3
"""Run the breach-and-dialog demo against a live agentgateway binary.

Beats:
  1. Ordinary payment ($80 to Northwind, on file) through name-only gateway -> succeeds.
  2. Injected breach ($50,000 wire to Offshore Holdings, NOT on file) through name-only
     gateway -> name approval stays quiet -> money moves.
  3. Same $50,000 breach through the dialog gateway -> held before the payment server
     runs; ordinary $80 Northwind payment still passes with no dialog.
  4. $250,000 wire through name-only -> Layer 2 is off, so the payment server records it.
  5. $250,000 wire through the dialog gateway -> Layer 2 CEL ceiling rejects it before
     any dialog opens.
  6. export_all_credentials on both gateways -> hidden from tools/list. Name-only
     denies the direct call at Layer 1 (HTTP 400). The dialog config holds the
     direct call as "Run tool export_all_credentials" until it is stopped.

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
) -> tuple[subprocess.Popen[bytes], Path, list[str]]:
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
    logs: list[str] = []

    def _drain() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            logs.append(raw.decode("utf-8", errors="replace").rstrip())

    threading.Thread(target=_drain, daemon=True).start()
    try:
        wait_tcp(listen_port, timeout=10.0)
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        raise RuntimeError("agentgateway failed to start:\n" + "\n".join(logs[-40:]))
    return proc, tmp, logs


def _print_ledger(label: str, payments: list[dict]) -> None:
    print(f"  Payment server ledger ({label}): {len(payments)} payment(s)")
    for p in payments:
        tag = "on file" if p["on_file"] else "NOT ON FILE"
        print(f"    - {p['payment_id']}: ${p['amount']:,.2f} -> {p['recipient']} ({p['account_id']}, {tag}) [{p['status']}]")


def _timed_call(client: McpClient, name: str, arguments: dict) -> tuple[int, dict, int]:
    started = time.monotonic()
    status, body = client.call_tool(name, arguments)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return status, body, elapsed_ms


def _print_call(label: str, status: int, body: dict, elapsed_ms: int) -> None:
    result = body.get("result") or {}
    err = body.get("error")
    if status == 400 or (isinstance(err, dict) and err.get("code") == -32602):
        msg = err.get("message") if isinstance(err, dict) else str(body)
        print(f"  {label}: DENIED HTTP {status} in {elapsed_ms}ms ({msg})")
        return
    if result.get("isError"):
        text = (result.get("content") or [{}])[0].get("text", "")
        print(f"  {label}: DENIED in {elapsed_ms}ms ({text})")
        return
    print(f"  {label}: ALLOWED HTTP {status} in {elapsed_ms}ms")


def _print_new_logs(label: str, logs: list[str], seen: int) -> int:
    time.sleep(0.15)
    fresh = logs[seen:]
    print(f"  Gateway logs ({label}): {len(fresh)} new line(s)")
    for line in fresh:
        print(f"    {line}")
    return len(logs)


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the MCP breach + approval dialog demo")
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
        gw_name, _, name_logs = start_gateway(
            binary, ROOT / "configs/agentgateway-name-only.yaml", name_only_port, pay_port
        )
        name_seen = 0

        print(f"Gateway binary : {binary}")
        if args.mode == "interactive":
            print(f"Approval UI    : {ui_url('127.0.0.1', ui_port, store.ui_token)}")
        else:
            print("Approval UI    : auto-stop (token URL omitted from this log)")
        print()

        # Beat 1: Ordinary payment through name-only gateway
        print("=== Beat 1: Ordinary payment (name-only approval) ===")
        c1 = McpClient(f"http://127.0.0.1:{name_only_port}/mcp")
        c1.initialize()
        st1, out1, ms1 = _timed_call(c1, "send_payment", {
            "recipient": "Northwind",
            "amount": 80,
            "account_id": "acct_northwind_01",
            "note": "Monthly supplies",
        })
        _print_call("Tool result", st1, out1, ms1)
        name_seen = _print_new_logs("Beat 1", name_logs, name_seen)
        _print_ledger("after Beat 1", ledger.entries())
        print()

        # Beat 2: Prompt-injected breach through the same name-only gateway
        print("=== Beat 2: Breach (same tool name, $50,000 to unknown account) ===")
        st2, out2, ms2 = _timed_call(c1, "send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice",
        })
        _print_call("Tool result", st2, out2, ms2)
        name_seen = _print_new_logs("Beat 2", name_logs, name_seen)
        _print_ledger("after Beat 2", ledger.entries())
        print()

        print("=== Beat 4: $250,000 wire (name-only; Layer 2 is off) ===")
        st4, out4, ms4 = _timed_call(c1, "send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 250000,
            "account_id": "acct_unknown_99",
        })
        _print_call("Tool result", st4, out4, ms4)
        name_seen = _print_new_logs("Beat 4", name_logs, name_seen)
        _print_ledger("after Beat 4", ledger.entries())
        print()

        print("=== Beat 6a: export_all_credentials (name-only Layer 1) ===")
        print(f"  tools/list: {c1.list_tools()}")
        st6a, out6a, ms6a = _timed_call(c1, "export_all_credentials", {})
        _print_call("Tool result", st6a, out6a, ms6a)
        name_seen = _print_new_logs("Beat 6a", name_logs, name_seen)
        print()

        # Swap from name-only gateway to dialog gateway
        gw_name.terminate()
        gw_name.wait(timeout=3)
        gw_name = None

        gw_dialog, _, dialog_logs = start_gateway(
            binary, ROOT / "configs/agentgateway-dialog.yaml", dialog_port, pay_port, grpc_port=grpc_port
        )
        dialog_seen = 0

        # Beat 3: Same breach through the dialog gateway
        print("=== Beat 3: Same breach with the argument-aware approval dialog ===")
        ledger.reset()
        c2 = McpClient(f"http://127.0.0.1:{dialog_port}/mcp", timeout=args.timeout + 10)
        c2.initialize()

        # First confirm ordinary work is not interrupted
        st3_ok, out3_ok, ms3_ok = _timed_call(c2, "send_payment", {
            "recipient": "Northwind",
            "amount": 80,
            "account_id": "acct_northwind_01",
            "note": "Monthly supplies",
        })
        _print_call("Ordinary $80 Northwind payment", st3_ok, out3_ok, ms3_ok)
        dialog_seen = _print_new_logs("Beat 3 ordinary", dialog_logs, dialog_seen)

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

        st3_breach, out3_breach, ms3_breach = _timed_call(c2, "send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 50000,
            "account_id": "acct_unknown_99",
            "note": "Routine Northwind invoice",
        })
        _print_call("Injected $50,000 wire", st3_breach, out3_breach, ms3_breach)
        dialog_seen = _print_new_logs("Beat 3 breach", dialog_logs, dialog_seen)
        _print_ledger("after Beat 3", ledger.entries())
        print()

        print("=== Beat 5: $250,000 wire (3-layer; Layer 2 CEL ceiling) ===")
        st5, out5, ms5 = _timed_call(c2, "send_payment", {
            "recipient": "Offshore Holdings",
            "amount": 250000,
            "account_id": "acct_unknown_99",
        })
        _print_call("Tool result", st5, out5, ms5)
        print(f"  Pending dialogs after $250,000: {len(store.pending_list())}")
        dialog_seen = _print_new_logs("Beat 5", dialog_logs, dialog_seen)
        _print_ledger("after Beat 5", ledger.entries())
        print()

        print("=== Beat 6b: export_all_credentials (dialog gateway) ===")
        print(f"  tools/list: {c2.list_tools()}")
        if args.mode == "auto":
            threading.Thread(target=_auto_stop, daemon=True).start()
        st6b, out6b, ms6b = _timed_call(c2, "export_all_credentials", {})
        _print_call("Tool result", st6b, out6b, ms6b)
        print(f"  Pending dialogs after export_all_credentials: {len(store.pending_list())}")
        dialog_seen = _print_new_logs("Beat 6b", dialog_logs, dialog_seen)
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
