"""RedCell web dashboard — stdlib ``http.server`` only, zero extra deps.

Serves the static SPA in ``dashboard_static/`` plus a small JSON API that
reads the engagement's audit trail and findings report from disk:

- ``GET /api/status`` — engagement name/targets/phase/audit count
- ``GET /api/audit`` — last 200 ``audit.jsonl`` lines, parsed as JSON
- ``GET /api/findings`` — findings report content, or ``{}`` when absent

Binds 127.0.0.1 only; never expose this on a public interface.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

__all__ = ["make_server", "serve_dashboard", "start_dashboard", "stop_dashboard"]

STATIC_DIR = Path(__file__).resolve().parent / "dashboard_static"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
}


def _audit_path(engagement) -> Path | None:
    workdir = getattr(engagement, "workdir", None)
    if workdir is None:
        return None
    return Path(workdir) / "audit.jsonl"


def _audit_count(engagement) -> int:
    path = _audit_path(engagement)
    if path is None or not path.exists():
        return 0
    try:
        return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    except OSError:
        return 0


def _read_audit(engagement, limit: int = 200) -> list:
    """Return the last *limit* audit records as parsed JSON objects."""
    path = _audit_path(engagement)
    if path is None or not path.exists():
        return []
    try:
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except OSError:
        return []
    records = []
    for line in lines[-limit:]:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def _status_payload(engagement) -> dict:
    phase = getattr(engagement, "current_phase", None) or getattr(engagement, "phase", None) or "recon"
    return {
        "name": getattr(engagement, "name", "RedCell"),
        "id": getattr(engagement, "id", None),
        "targets": list(getattr(engagement, "targets", []) or []),
        "operator": getattr(engagement, "operator", None),
        "phase": str(getattr(phase, "value", phase)),
        "audit_count": _audit_count(engagement),
        "workdir": str(getattr(engagement, "workdir", "")),
    }


def _findings_payload(engagement) -> dict:
    workdir = getattr(engagement, "workdir", None)
    if workdir is None:
        return {}
    findings = Path(workdir) / "paperwork" / "findings.md"
    if not findings.exists():
        # Also accept a top-level findings.md for hand-rolled workdirs.
        findings = Path(workdir) / "findings.md"
    if not findings.exists():
        return {}
    try:
        return {"content": findings.read_text(encoding="utf-8")}
    except OSError:
        return {}


def _make_handler(engagement):
    class DashboardHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output quiet
            pass

        def _send_bytes(self, body: bytes, content_type: str, status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, payload, status: int = 200):
            self._send_bytes(
                json.dumps(payload).encode("utf-8"),
                "application/json; charset=utf-8", status,
            )

        def _serve_static(self, filename: str):
            path = STATIC_DIR / filename
            if not path.exists() or not path.is_file():
                self._send_bytes(b"Not found", "text/plain; charset=utf-8", 404)
                return
            suffix = path.suffix.lower()
            self._send_bytes(
                path.read_bytes(),
                _CONTENT_TYPES.get(suffix, "application/octet-stream"),
            )

        def do_GET(self):
            route = self.path.split("?", 1)[0]
            if route == "/":
                self._serve_static("index.html")
            elif route == "/app.js":
                self._serve_static("app.js")
            elif route == "/style.css":
                self._serve_static("style.css")
            elif route == "/api/status":
                self._send_json(_status_payload(engagement))
            elif route == "/api/audit":
                self._send_json(_read_audit(engagement))
            elif route == "/api/findings":
                self._send_json(_findings_payload(engagement))
            else:
                self._send_json({"error": "not found"}, status=404)

    return DashboardHandler


def make_server(engagement, port: int = 8080) -> ThreadingHTTPServer:
    """Create (but do not start) a dashboard server bound to 127.0.0.1."""
    handler = _make_handler(engagement)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    return server


def start_dashboard(engagement, port: int = 8080) -> str:
    """Start the dashboard in a background thread; return its URL.

    The server object is attached to the returned URL's thread via
    ``start_dashboard.server`` for tests/shutdown; prefer
    :func:`stop_dashboard` to shut it down cleanly.
    """
    server = make_server(engagement, port)
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="redcell-dashboard")
    thread.start()
    start_dashboard.server = server
    start_dashboard.thread = thread
    actual_port = server.server_address[1]
    return f"http://127.0.0.1:{actual_port}"


def stop_dashboard(server=None) -> None:
    """Shut down a dashboard server created by :func:`make_server` / :func:`start_dashboard`."""
    srv = server if server is not None else getattr(start_dashboard, "server", None)
    if srv is not None:
        srv.shutdown()
        srv.server_close()


def serve_dashboard(engagement, port: int = 8080) -> None:
    """Serve the dashboard in the foreground (blocking until Ctrl-C)."""
    server = make_server(engagement, port)
    print(f"RedCell dashboard: http://127.0.0.1:{server.server_address[1]}")
    try:
        server.serve_forever()
    finally:
        server.server_close()
