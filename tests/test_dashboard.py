"""Tests for the RedCell web dashboard (redcell.dashboard)."""

from __future__ import annotations

import json
import urllib.request

import pytest

from redcell import dashboard as dash


def _get(url):
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


@pytest.fixture()
def running_dashboard(tmp_engagement):
    url = dash.start_dashboard(tmp_engagement, port=0)
    server = dash.start_dashboard.server
    try:
        yield url
    finally:
        dash.stop_dashboard(server)


def test_index_serves_html(running_dashboard):
    status, body = _get(running_dashboard + "/")
    assert status == 200
    assert "RedCell Dashboard" in body
    assert "/app.js" in body


def test_static_assets(running_dashboard):
    status, body = _get(running_dashboard + "/app.js")
    assert status == 200
    assert "MITRE" in body
    status, body = _get(running_dashboard + "/style.css")
    assert status == 200
    assert "body" in body


def test_api_status(running_dashboard):
    status, body = _get(running_dashboard + "/api/status")
    assert status == 200
    data = json.loads(body)
    assert data["name"] == "test-engagement"
    assert data["targets"] == ["127.0.0.1:8000"]
    assert data["audit_count"] == 3
    assert data["phase"] == "recon"


def test_api_audit_returns_parsed_records(running_dashboard):
    status, body = _get(running_dashboard + "/api/audit")
    assert status == 200
    data = json.loads(body)
    assert isinstance(data, list)
    assert len(data) == 3
    assert data[0]["tool"] == "port_scan"
    assert data[2]["tool"] == "shell_exec"
    assert data[2]["approved"] is False


def test_api_findings(running_dashboard):
    status, body = _get(running_dashboard + "/api/findings")
    assert status == 200
    data = json.loads(body)
    assert "Test finding" in data["content"]


def test_api_findings_absent_returns_empty_object(tmp_engagement_no_findings):
    url = dash.start_dashboard(tmp_engagement_no_findings, port=0)
    server = dash.start_dashboard.server
    try:
        status, body = _get(url + "/api/findings")
        assert status == 200
        assert json.loads(body) == {}
        status, body = _get(url + "/api/audit")
        assert json.loads(body) == []
        status, body = _get(url + "/api/status")
        assert json.loads(body)["audit_count"] == 0
    finally:
        dash.stop_dashboard(server)


def test_unknown_route_404(running_dashboard):
    with pytest.raises(Exception):
        _get(running_dashboard + "/nope")


def test_dashboard_binds_loopback_only(tmp_engagement):
    server = dash.make_server(tmp_engagement, port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()
