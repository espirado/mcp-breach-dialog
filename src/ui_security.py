"""Request checks for the localhost approval and workbench UIs.

The approval page decides whether money moves, so its write endpoints must not
be reachable by anything other than the person looking at the page:

  * Host must be 127.0.0.1:<port> or localhost:<port> (blocks DNS rebinding).
  * Origin, when present, must be the same local origin (blocks cross-site POSTs).
  * Content-Type must be application/json (no CORS-simple form/text POSTs).
  * X-Approval-Token must match a per-process random token. The token is printed
    to the terminal inside the URL fragment (#t=...), which browsers never send
    to the server, so fetching "/" does not reveal it. An agent with an HTTP tool
    cannot approve its own call unless it can also read the operator's terminal.
"""

from __future__ import annotations

import hmac
import secrets
from http.server import BaseHTTPRequestHandler

TOKEN_HEADER = "X-Approval-Token"


def new_token() -> str:
    return secrets.token_urlsafe(24)


def _port(handler: BaseHTTPRequestHandler) -> int:
    return int(handler.server.server_address[1])


def host_ok(handler: BaseHTTPRequestHandler) -> bool:
    port = _port(handler)
    host = (handler.headers.get("Host") or "").strip().lower()
    return host in {f"127.0.0.1:{port}", f"localhost:{port}"}


def origin_ok(handler: BaseHTTPRequestHandler) -> bool:
    origin = handler.headers.get("Origin")
    if origin is None:
        return True
    port = _port(handler)
    return origin.strip().lower() in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}


def check_write(handler: BaseHTTPRequestHandler, token: str) -> str | None:
    """Return None if the write request is allowed, else a short reason."""
    if not host_ok(handler):
        return "bad host"
    if not origin_ok(handler):
        return "bad origin"
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return "content-type must be application/json"
    supplied = handler.headers.get(TOKEN_HEADER) or ""
    if not token or not hmac.compare_digest(supplied.encode(), token.encode()):
        return "missing or invalid approval token"
    return None


def ui_url(host: str, port: int, token: str) -> str:
    return f"http://{host}:{port}/#t={token}"


# Shared JS: read the token from the URL fragment once, keep it in
# sessionStorage, strip it from the address bar, and attach it to every POST.
TOKEN_JS = """
const APPROVAL_TOKEN = (() => {
  const m = (location.hash || '').match(/[#&]t=([A-Za-z0-9_-]+)/);
  if (m) {
    try { sessionStorage.setItem('approvalToken', m[1]); } catch (e) {}
    history.replaceState(null, '', location.pathname);
    return m[1];
  }
  try { return sessionStorage.getItem('approvalToken') || ''; } catch (e) { return ''; }
})();
function postJSON(path, obj) {
  return fetch(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-Approval-Token': APPROVAL_TOKEN},
    body: JSON.stringify(obj || {})
  });
}
if (!APPROVAL_TOKEN) {
  document.addEventListener('DOMContentLoaded', () => {
    const b = document.createElement('div');
    b.textContent = 'No approval token: open the full URL printed in the terminal (it ends in #t=...). Buttons will not work until you do.';
    b.style.cssText = 'background:#fef3c7;color:#92400e;padding:10px 14px;border-radius:8px;margin:10px 0;font-weight:600;';
    document.body.prepend(b);
  });
}
"""
