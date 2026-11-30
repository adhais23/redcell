"""Tests for the RedCell CLI (redcell.cli) and config (redcell.config)."""

from __future__ import annotations

import io
import json
import stat

import pytest
from rich.console import Console

import redcell
from redcell import config as config_mod
from redcell.cli import ReplContext, handle_command, main


def _ctx(engagement=None, orchestrator=None, runtime=None):
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=100)
    ctx = ReplContext(console=console, engagement=engagement,
                      orchestrator=orchestrator, runtime=runtime)
    ctx._buf = buf
    return ctx


def _out(ctx):
    return ctx._buf.getvalue()


class FakeOrchestrator:
    def __init__(self):
        self.planned = []
        self.ran = []

    def plan_only(self, phase):
        self.planned.append(phase)
        return {"phase": phase, "steps": ["scan 127.0.0.1:8000"], "summary": "dry-run plan"}

    def run_phase(self, phase):
        self.ran.append(phase)
        return {"phase": phase, "steps": [], "summary": f"{phase} done"}


class FakeRuntime:
    def __init__(self):
        self.stopped = False

    def stop(self):
        self.stopped = True


# --- argparse smoke tests -------------------------------------------------

def test_help_exits_zero():
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_version_prints_version(capsys):
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "0.1.0" in out


def test_version_flag(capsys):
    assert main(["--version"]) == 0
    assert "0.1.0" in capsys.readouterr().out


def test_onboard_help_exits_zero():
    with pytest.raises(SystemExit) as exc:
        main(["onboard", "--help"])
    assert exc.value.code == 0


def test_no_subcommand_prints_help(capsys):
    assert main([]) == 0
    assert "redcell" in capsys.readouterr().out.lower()


def test_unknown_subcommand_exits_nonzero():
    with pytest.raises(SystemExit) as exc:
        main(["nope"])
    assert exc.value.code != 0


# --- handle_command unit tests (non-interactive) --------------------------

def test_handle_help(tmp_engagement):
    ctx = _ctx(engagement=tmp_engagement)
    assert handle_command("/help", ctx) is True
    assert "/quit" in _out(ctx)


def test_handle_status(tmp_engagement):
    ctx = _ctx(engagement=tmp_engagement)
    assert handle_command("/status", ctx) is True
    out = _out(ctx)
    assert "test-engagement" in out
    assert "127.0.0.1:8000" in out
    assert "Audit records: 3" in out
    assert "Current phase: recon" in out


def test_handle_phase_and_unknown(tmp_engagement):
    ctx = _ctx(engagement=tmp_engagement)
    assert handle_command("/phase", ctx) is True
    assert "recon" in _out(ctx)
    assert handle_command("/bogus", ctx) is True
    assert "Unknown command" in _out(ctx)
    assert handle_command("", ctx) is True
    assert handle_command("hello", ctx) is True


def test_handle_plan_and_run(tmp_engagement):
    orch = FakeOrchestrator()
    ctx = _ctx(engagement=tmp_engagement, orchestrator=orch)
    assert handle_command("/plan", ctx) is True
    assert orch.planned == ["recon"]
    assert "dry-run plan" in _out(ctx)
    assert handle_command("/run", ctx) is True
    assert orch.ran == ["recon"]
    assert ctx.current_phase == "exploitation"  # advanced to the next phase


def test_handle_plan_without_orchestrator(tmp_engagement):
    ctx = _ctx(engagement=tmp_engagement)
    assert handle_command("/plan", ctx) is True
    assert "No orchestrator" in _out(ctx)
    assert handle_command("/run", ctx) is True
    assert "No orchestrator" in _out(ctx)


def test_handle_approve_sets_flag_consumed_by_approver(tmp_engagement):
    ctx = _ctx(engagement=tmp_engagement)
    assert ctx.approve_next is False
    assert handle_command("/approve", ctx) is True
    assert ctx.approve_next is True
    # The approver callback consumes the flag and returns True without prompting.
    assert ctx.approver("run destructive step?") is True
    assert ctx.approve_next is False


def test_handle_quit_stops_runtime(tmp_engagement):
    runtime = FakeRuntime()
    ctx = _ctx(engagement=tmp_engagement, runtime=runtime)
    assert handle_command("/quit", ctx) is False
    assert runtime.stopped is True


def test_handle_dashboard_prints_url(monkeypatch, tmp_engagement):
    opened = []
    monkeypatch.setattr("redcell.cli.webbrowser.open", lambda url: opened.append(url))
    ctx = _ctx(engagement=tmp_engagement)
    ctx.dashboard_port = 8080
    assert handle_command("/dashboard", ctx) is True
    assert "http://127.0.0.1:8080" in _out(ctx)
    assert opened == ["http://127.0.0.1:8080"]


def test_handle_report_without_paperwork_module(tmp_engagement, monkeypatch):
    # If Builder B's paperwork module exists, /report regenerates for real;
    # if it does not, the command degrades gracefully. Either way it must
    # not crash and must keep the REPL running.
    ctx = _ctx(engagement=tmp_engagement)
    assert handle_command("/report", ctx) is True


# --- config round-trip ----------------------------------------------------

def test_config_default_shape():
    cfg = config_mod.get_default_config()
    assert cfg["providers"][0]["kind"] == "openai-compatible"
    assert cfg["providers"][0]["base_url"] == "http://localhost:11434/v1"
    assert cfg["providers"][0]["model"] == "llama3.1"
    assert cfg["runtime"] == {"kind": "docker", "image": "python:3.12-slim"}
    assert cfg["dashboard_port"] == 8080


def test_config_save_load_round_trip_mode_0600(tmp_config_path):
    cfg = config_mod.get_default_config()
    cfg["providers"][0]["api_key"] = "sk-test-not-a-real-key"
    path = config_mod.save_config(cfg, tmp_config_path)
    assert path == tmp_config_path
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = config_mod.load_config(tmp_config_path)
    assert loaded == cfg
    assert loaded["providers"][0]["api_key"] == "sk-test-not-a-real-key"


def test_config_missing_file_returns_default(tmp_config_path):
    assert config_mod.load_config(tmp_config_path) == config_mod.get_default_config()


def test_config_default_path_under_home(monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", lambda: __import__("pathlib").Path("/tmp/fakehome"))
    assert str(config_mod.default_config_path()) == "/tmp/fakehome/.config/redcell/config.json"


def test_config_invalid_json_raises(tmp_config_path):
    tmp_config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_config_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        config_mod.load_config(tmp_config_path)


def test_package_version():
    assert redcell.__version__ == "0.1.0"


def test_lazy_import_error_for_missing_symbol():
    # __init__ must still import when Builder A/B modules are absent; using
    # a missing symbol raises a clear ImportError, not at import time.
    import redcell as rc

    assert rc.__version__ == "0.1.0"
    # If Builder A/B modules exist this passes through; if not, ImportError.
    try:
        rc.make_provider({"kind": "mock", "script": []})
    except ImportError as exc:
        assert "not available" in str(exc) or "could not be imported" in str(exc)
