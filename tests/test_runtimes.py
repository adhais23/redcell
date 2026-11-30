"""Tests for redcell.runtimes — MockRuntime, LocalRuntime and the
DockerRuntime availability/error paths.

No test here talks to a real Docker daemon: this VM cannot run
containers, so DockerRuntime is exercised only through is_available()
and its fail-fast construction error.
"""

from __future__ import annotations

import pytest

from redcell import errors
from redcell.runtimes import (
    DockerRuntime,
    ExecResult,
    LocalRuntime,
    MockRuntime,
    make_runtime,
)


# ---------------------------------------------------------------------------
# MockRuntime
# ---------------------------------------------------------------------------


def test_mock_runtime_exec_matched_by_substring():
    runtime = MockRuntime(script={"nmap": ExecResult(0, "22 open\n80 open")})
    result = runtime.exec("nmap -sV 10.0.0.1")
    assert result.exit_code == 0
    assert result.stdout == "22 open\n80 open"


def test_mock_runtime_exec_list_command_joined_for_matching():
    runtime = MockRuntime(script={"cat /work/a.txt": ExecResult(0, "hello")})
    assert runtime.exec(["cat", "/work/a.txt"]).stdout == "hello"


def test_mock_runtime_exec_unmatched_returns_echo():
    runtime = MockRuntime()
    result = runtime.exec("id")
    assert result == ExecResult(0, "mock: id")


def test_mock_runtime_read_write_roundtrip():
    runtime = MockRuntime()
    runtime.write_file("/work/note.txt", "secret-note")
    assert runtime.read_file("/work/note.txt") == "secret-note"


def test_mock_runtime_read_file_unscripted_returns_echo():
    runtime = MockRuntime()
    assert runtime.read_file("/work/missing.txt") == "mock: cat /work/missing.txt"


def test_mock_runtime_http_get_default_and_scripted():
    runtime = MockRuntime(script={"example.com": ExecResult(0, "<html>hi</html>")})
    assert runtime.http_get("http://example.com/") == (200, "<html>hi</html>")
    assert runtime.http_get("http://other.invalid/") == (
        200,
        "mock: http://other.invalid/",
    )


def test_mock_runtime_scan_ports_scripted_and_default_closed():
    runtime = MockRuntime(script_ports={22: {"open": True, "service": "ssh"}})
    results = runtime.scan_ports("10.0.0.1", [22, 80, 443])
    assert results == [
        {"port": 22, "open": True, "service": "ssh"},
        {"port": 80, "open": False, "service": "http"},
        {"port": 443, "open": False, "service": "https"},
    ]


def test_mock_runtime_scan_ports_all_closed_without_script():
    runtime = MockRuntime()
    assert runtime.scan_ports("10.0.0.1", [22]) == [
        {"port": 22, "open": False, "service": "ssh"}
    ]


def test_mock_runtime_start_stop_are_noops():
    runtime = MockRuntime()
    runtime.start()
    runtime.stop()


# ---------------------------------------------------------------------------
# LocalRuntime
# ---------------------------------------------------------------------------


def test_local_runtime_refuses_without_allow_unsafe(tmp_path):
    with pytest.raises(errors.RuntimeError, match="allow_unsafe"):
        LocalRuntime(workdir=tmp_path)


def test_local_runtime_warns_and_runs_with_allow_unsafe(tmp_path, capsys):
    runtime = LocalRuntime(workdir=tmp_path, allow_unsafe=True)
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "LocalRuntime" in captured.err

    result = runtime.exec("echo hello")
    assert result.exit_code == 0
    assert result.stdout.strip() == "hello"

    result = runtime.exec(["false"])
    assert result.exit_code != 0

    runtime.write_file("a.txt", "content")
    assert runtime.read_file("a.txt") == "content"
    assert runtime.read_file(str(tmp_path / "a.txt")) == "content"


def test_local_runtime_read_missing_file_raises(tmp_path):
    runtime = LocalRuntime(workdir=tmp_path, allow_unsafe=True)
    with pytest.raises(errors.RuntimeError, match="could not read"):
        runtime.read_file("nope.txt")


def test_local_runtime_scan_ports_closed_on_loopback(tmp_path):
    runtime = LocalRuntime(workdir=tmp_path, allow_unsafe=True)
    # Port 1 on loopback is (essentially) never listening.
    assert runtime.scan_ports("127.0.0.1", [1]) == [
        {"port": 1, "open": False, "service": "unknown"}
    ]


# ---------------------------------------------------------------------------
# DockerRuntime (no daemon on this VM)
# ---------------------------------------------------------------------------


def test_docker_runtime_is_available_returns_false_without_raising():
    assert DockerRuntime.is_available() is False


def test_docker_runtime_construction_raises_clear_error_without_daemon():
    if DockerRuntime.is_available():
        pytest.skip("a Docker daemon is unexpectedly available here")
    with pytest.raises(errors.RuntimeError, match="Docker daemon is not reachable"):
        DockerRuntime()


def test_docker_runtime_start_raises_without_daemon():
    if DockerRuntime.is_available():
        pytest.skip("a Docker daemon is unexpectedly available here")
    with pytest.raises(errors.RuntimeError):
        runtime = DockerRuntime()
        runtime.start()


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def test_make_runtime_mock():
    assert isinstance(make_runtime("mock"), MockRuntime)


def test_make_runtime_local_refuses_by_default(tmp_path):
    with pytest.raises(errors.RuntimeError):
        make_runtime("local", workdir=tmp_path)


def test_make_runtime_unknown_kind_raises():
    with pytest.raises(ValueError, match="unknown runtime kind"):
        make_runtime("lxc")
