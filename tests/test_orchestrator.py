"""Tests for redcell.orchestrator.

Uses the real MockProvider/MockRuntime from redcell.providers /
redcell.runtimes when Builder A has built them; otherwise falls back to
minimal local fakes implementing the same contracts (PLAN.md §2.1–2.2).
Either way, these tests exercise the orchestrator code itself.
"""

import hashlib
import json
from dataclasses import dataclass

import pytest

from redcell.engagement import audit_path, create_engagement
from redcell.orchestrator import PHASES, Orchestrator, Phase

try:  # Real Builder A modules, when individually importable.
    from redcell.errors import ScopeError as _RealScopeError

    _HAVE_REAL_ERRORS = True
except Exception:
    _HAVE_REAL_ERRORS = False

try:
    from redcell.providers import MockProvider as _RealMockProvider

    _HAVE_REAL_PROVIDER = True
except Exception:
    _HAVE_REAL_PROVIDER = False

try:
    from redcell.runtimes import ExecResult as _RealExecResult
    from redcell.runtimes import MockRuntime as _RealMockRuntime

    _HAVE_REAL_RUNTIME = True
except Exception:
    # NOTE (2026-11-30): redcell.runtimes currently fails to import —
    # SyntaxError at runtimes.py line 308 — which also breaks
    # redcell.tools (it imports runtimes). Not a Builder B file; the
    # orchestrator falls back to its internal tool dispatch and these
    # tests fall back to FakeRuntime until Builder A fixes it.
    _HAVE_REAL_RUNTIME = False


# --- Local fakes (used only when Builder A modules are absent) -------------

@dataclass
class _FakeExecResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""


class FakeProvider:
    """Scripted provider: returns replies in order, repeats the last."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def complete(self, messages, tools=None):
        idx = min(self.calls, len(self.script) - 1)
        self.calls += 1
        reply = dict(self.script[idx])
        reply.setdefault("content", "")
        reply.setdefault("tool_calls", [])
        reply.setdefault("model", "fake")
        reply.setdefault("usage", {})
        return reply


class FakeRuntime:
    """Substring-matched scripted runtime."""

    def __init__(self, script=None):
        self.script = dict(script or {})
        self.executed = []
        self.files = {}

    def exec(self, cmd, timeout=60):
        joined = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        self.executed.append(joined)
        for needle, result in self.script.items():
            if needle in joined:
                return result
        return _FakeExecResult(0, f"mock: {joined}")

    def read_file(self, path):
        return self.files.get(str(path), "")

    def write_file(self, path, content):
        self.files[str(path)] = content

    def http_get(self, url, timeout=10):
        return 200, f"fake body for {url}"

    def scan_ports(self, host, ports):
        return [{"port": p, "open": False, "service": ""} for p in (ports or [])]


def _provider(script):
    if _HAVE_REAL_PROVIDER:
        return _RealMockProvider(script)
    return FakeProvider(script)


def _runtime(script=None):
    if _HAVE_REAL_RUNTIME:
        return _RealMockRuntime(script or {})
    return FakeRuntime(script)


def _exec_result(stdout, exit_code=0):
    if _HAVE_REAL_RUNTIME:
        return _RealExecResult(exit_code, stdout)
    return _FakeExecResult(exit_code, stdout)


def _scope_error():
    if _HAVE_REAL_ERRORS:
        return _RealScopeError
    from redcell.orchestrator import ScopeError

    return ScopeError


def _files_of(runtime):
    """Files written through a runtime (FakeRuntime.files / MockRuntime._files)."""
    return getattr(runtime, "files", getattr(runtime, "_files", None))


def _executed_of(runtime):
    """Commands executed (FakeRuntime only; real MockRuntime has no log)."""
    return getattr(runtime, "executed", None)


# --- Helpers ----------------------------------------------------------------

WINDOW = ("2026-12-01T09:00:00+07:00", "2026-12-01T17:00:00+07:00")


def _eng(tmp_path, targets=("10.0.0.5", "lab.local"), exclusions=("10.0.0.99",)):
    return create_engagement(
        name="Lab Test",
        targets=list(targets),
        scope="Test the lab web service.",
        exclusions=list(exclusions),
        window_start=WINDOW[0],
        window_end=WINDOW[1],
        operator="alesha",
        base_dir=tmp_path,
    )


def _tool_reply(tool_name, args, content=""):
    return {
        "content": content,
        "tool_calls": [{"id": "call-1", "name": tool_name, "arguments": args}],
        "model": "fake",
        "usage": {},
    }


def _summary_reply(text):
    return {"content": text, "tool_calls": [], "model": "fake", "usage": {}}


def _audit_records(eng):
    text = audit_path(eng).read_text()
    return [json.loads(line) for line in text.splitlines() if line.strip()]


# --- Tests ------------------------------------------------------------------

def test_run_all_completes_all_phases(tmp_path):
    eng = _eng(tmp_path)
    script = []
    for phase in PHASES:
        script.append(
            _tool_reply("shell_exec", {"command": f"echo {phase.value} 10.0.0.5"})
        )
        script.append(_summary_reply(f"{phase.value} done"))
    provider = _provider(script)
    runtime = _runtime()
    orch = Orchestrator(eng, provider, runtime, approver=lambda p: True)
    results = orch.run_all()
    assert [r["phase"] for r in results] == [p.value for p in PHASES]
    assert all(r["summary"] for r in results)
    assert all(r["steps"] for r in results)
    assert all("error" not in r for r in results)
    records = _audit_records(eng)
    assert len(records) == len(PHASES)
    assert {r["phase"] for r in records} == {p.value for p in PHASES}


def test_approval_gate_destructive_refused_in_auto_mode(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("file_write", {"path": "/work/pwned.txt", "content": "x"}),
        _summary_reply("phase done"),
    ]
    provider = _provider(script)
    runtime = _runtime()
    orch = Orchestrator(eng, provider, runtime, auto=True)
    result = orch.run_phase(Phase.RECON)
    step = result["steps"][0]
    assert step["approved"] is False
    assert step["tool"] == "file_write"
    files = _files_of(runtime)
    if files is not None:
        assert files == {}  # nothing was written
    records = _audit_records(eng)
    assert len(records) == 1
    assert records[0]["approved"] is False


def test_approval_gate_destructive_command_refused_in_auto_mode(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("shell_exec", {"command": "rm -rf /work"}),
        _summary_reply("phase done"),
    ]
    provider = _provider(script)
    runtime = _runtime()
    orch = Orchestrator(eng, provider, runtime, auto=True)
    result = orch.run_phase(Phase.RECON)
    assert result["steps"][0]["approved"] is False
    executed = _executed_of(runtime)
    if executed is not None:
        assert executed == []  # command never ran


def test_out_of_scope_call_stops_phase(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("shell_exec", {"command": "nmap 203.0.113.99"}),
        _summary_reply("phase done"),
    ]
    provider = _provider(script)
    runtime = _runtime()
    orch = Orchestrator(eng, provider, runtime, approver=lambda p: True)
    with pytest.raises(_scope_error()):
        orch.run_phase(Phase.RECON)
    executed = _executed_of(runtime)
    if executed is not None:
        assert executed == []  # out-of-scope call never ran
    records = _audit_records(eng)
    assert len(records) == 1
    assert records[0]["approved"] is False
    assert records[0]["tool"] == "shell_exec"


def test_excluded_target_is_out_of_scope(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("port_scan", {"host": "10.0.0.99", "ports": [22, 80]}),
        _summary_reply("phase done"),
    ]
    orch = Orchestrator(eng, _provider(script), _runtime(), approver=lambda p: True)
    with pytest.raises(_scope_error()):
        orch.run_phase(Phase.RECON)


def test_operator_refusal_stops_phase(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("shell_exec", {"command": "echo hi 10.0.0.5"}),
        _summary_reply("phase done"),
    ]
    orch = Orchestrator(eng, _provider(script), _runtime(), approver=lambda p: False)
    result = orch.run_phase(Phase.RECON)
    assert result["steps"][0]["approved"] is False
    assert _audit_records(eng)[0]["approved"] is False


def test_dry_run_and_plan_only_execute_nothing(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("shell_exec", {"command": "echo recon 10.0.0.5"}),
        _summary_reply("phase done"),
    ]
    runtime = _runtime()
    orch = Orchestrator(eng, _provider(script), runtime, dry_run=True)
    result = orch.run_phase(Phase.RECON)
    assert len(result["steps"]) == 1  # proposed call, not executed
    assert result["steps"][0]["tool"] == "shell_exec"
    assert audit_path(eng).read_text() == ""  # audit stays empty
    executed = _executed_of(runtime)
    if executed is not None:
        assert executed == []

    plan = Orchestrator(eng, _provider(script), _runtime()).plan_only(Phase.RECON)
    assert plan["phase"] == "recon"
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["tool"] == "shell_exec"
    assert audit_path(eng).read_text() == ""


def test_audit_records_have_required_fields(tmp_path):
    eng = _eng(tmp_path)
    script = [
        _tool_reply("shell_exec", {"command": "echo hello 10.0.0.5"}),
        _summary_reply("recon done"),
    ]
    runtime = _runtime({"echo hello": _exec_result("hello\n")})
    orch = Orchestrator(eng, _provider(script), runtime, approver=lambda p: True)
    result = orch.run_phase(Phase.RECON)
    records = _audit_records(eng)
    assert len(records) == 1
    rec = records[0]
    for key in ("ts", "engagement", "phase", "actor", "tool", "args",
               "result_hash", "exit_code", "approved"):
        assert key in rec, key
    assert rec["phase"] == "recon"
    assert rec["tool"] == "shell_exec"
    assert rec["exit_code"] == 0
    assert rec["approved"] is True
    # result_hash is the sha256 of the tool's returned output (raw stdout
    # via the internal dispatch, or the tool handler's formatted string
    # via the real tools module — either way it must match the step output).
    assert rec["result_hash"] == hashlib.sha256(
        result["steps"][0]["output"].encode()
    ).hexdigest()
    assert rec["engagement"] == eng.id
