"""Shared fixtures for RedCell tests (usable by every builder's tests).

- ``fixture_http_server``: a threaded local HTTP server on 127.0.0.1 serving
  a fixed JSON payload at ``/json`` and fixed HTML at ``/``. This is the
  ONLY network target tests may use — never a live internet host.
- ``tmp_config_path``: a config file path inside a tmp dir.
- ``tmp_engagement``: a fake engagement (SimpleNamespace) backed by a tmp
  workdir containing a small ``audit.jsonl`` and ``paperwork/findings.md``.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

FIXTURE_JSON = {"hello": "world", "port": 8000}
FIXTURE_HTML = "<html><body><h1>RedCell fixture</h1></body></html>"


class _FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body: bytes, content_type: str):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/json":
            self._send(json.dumps(FIXTURE_JSON).encode(), "application/json")
        else:
            self._send(FIXTURE_HTML.encode(), "text/html; charset=utf-8")


@pytest.fixture()
def fixture_http_server():
    """Start the fixture server on an ephemeral 127.0.0.1 port; yield base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def tmp_config_path(tmp_path):
    """A config file path inside a fresh tmp dir (parent may not exist yet)."""
    return tmp_path / "config" / "redcell" / "config.json"


@pytest.fixture()
def tmp_engagement(tmp_path):
    """A fake engagement backed by a tmp workdir with audit + findings."""
    workdir = tmp_path / "engagement"
    (workdir / "paperwork").mkdir(parents=True)
    records = [
        {"ts": "2026-11-30T14:00:00", "engagement": "test-eng", "phase": "recon",
         "actor": "agent", "tool": "port_scan", "args": {"host": "127.0.0.1"},
         "result_hash": "aa", "exit_code": 0, "approved": True},
        {"ts": "2026-11-30T14:01:00", "engagement": "test-eng", "phase": "recon",
         "actor": "agent", "tool": "http_fetch", "args": {"url": "http://127.0.0.1:8000/"},
         "result_hash": "bb", "exit_code": 0, "approved": True},
        {"ts": "2026-11-30T14:02:00", "engagement": "test-eng", "phase": "exploitation",
         "actor": "operator", "tool": "shell_exec", "args": {"cmd": "id"},
         "result_hash": "cc", "exit_code": 0, "approved": False},
    ]
    (workdir / "audit.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in records), encoding="utf-8"
    )
    (workdir / "paperwork" / "findings.md").write_text(
        "# Findings\n\n| Severity | Finding |\n|---|---|\n| Low | Test finding |\n",
        encoding="utf-8",
    )
    engagement = SimpleNamespace(
        id="test-eng",
        name="test-engagement",
        targets=["127.0.0.1:8000"],
        scope="Local lab fixture only",
        exclusions=[],
        window_start="2026-11-30T14:00:00",
        window_end="2026-11-30T16:00:00",
        operator="tester",
        created_at="2026-11-30T14:00:00",
        workdir=workdir,
    )
    engagement.audit_records = records
    return engagement


@pytest.fixture()
def tmp_engagement_no_findings(tmp_path):
    """Like ``tmp_engagement`` but with an empty audit trail and no findings file."""
    workdir = tmp_path / "engagement-empty"
    workdir.mkdir(parents=True)
    (workdir / "audit.jsonl").write_text("", encoding="utf-8")
    return SimpleNamespace(
        id="empty-eng",
        name="empty-engagement",
        targets=["127.0.0.1:8000"],
        scope="Local lab fixture only",
        exclusions=[],
        window_start="2026-11-30T14:00:00",
        window_end="2026-11-30T16:00:00",
        operator="tester",
        created_at="2026-11-30T14:00:00",
        workdir=workdir,
    )
