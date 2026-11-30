"""Tests for redcell.tools — schema shape, built-in handlers running
through a (mock) runtime, destructive-command detection, and the
register_tool plugin interface.
"""

from __future__ import annotations

import pytest

from redcell.runtimes import ExecResult, MockRuntime
from redcell.tools import (
    Tool,
    get_tool,
    get_tools,
    is_destructive_command,
    register_tool,
    tool_schemas,
)


# ---------------------------------------------------------------------------
# A MockRuntime that records what it was asked to do
# ---------------------------------------------------------------------------


class RecordingRuntime(MockRuntime):
    """MockRuntime that logs every exec / scan_ports / http_get call."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.exec_calls: list[str] = []
        self.scan_calls: list[tuple[str, list[int]]] = []
        self.http_calls: list[str] = []

    def exec(self, cmd, timeout=60):
        self.exec_calls.append(self._join_cmd(cmd))
        return super().exec(cmd, timeout=timeout)

    def scan_ports(self, host, ports):
        self.scan_calls.append((host, list(ports)))
        return super().scan_ports(host, ports)

    def http_get(self, url, timeout=10):
        self.http_calls.append(url)
        return super().http_get(url, timeout=timeout)


def _run_tool(name: str, runtime, args: dict) -> str:
    tool = get_tool(name)
    assert tool is not None, f"tool {name!r} is not registered"
    return tool.handler(runtime, args)


# ---------------------------------------------------------------------------
# Schema shape
# ---------------------------------------------------------------------------


def test_tool_schemas_openai_shape():
    schemas = tool_schemas()
    assert len(schemas) >= 6
    for schema in schemas:
        assert schema["type"] == "function"
        fn = schema["function"]
        assert isinstance(fn["name"], str) and fn["name"]
        assert isinstance(fn["description"], str) and fn["description"]
        assert fn["parameters"]["type"] == "object"
        assert "properties" in fn["parameters"]
        assert "required" in fn["parameters"]
    names = {s["function"]["name"] for s in schemas}
    assert names == {
        "shell_exec",
        "file_read",
        "file_write",
        "http_fetch",
        "port_scan",
        "banner_grab",
    }


def test_get_tools_returns_all_builtins():
    tools = get_tools()
    assert {t.name for t in tools} == {
        "shell_exec",
        "file_read",
        "file_write",
        "http_fetch",
        "port_scan",
        "banner_grab",
    }
    by_name = {t.name: t for t in tools}
    assert by_name["file_write"].destructive is True
    assert by_name["shell_exec"].destructive is False
    assert all(isinstance(t, Tool) for t in tools)


# ---------------------------------------------------------------------------
# Built-in handlers execute through the runtime, not the host
# ---------------------------------------------------------------------------


def test_shell_exec_goes_to_runtime():
    runtime = RecordingRuntime(script={"uname": ExecResult(0, "Linux mock\n")})
    out = _run_tool("shell_exec", runtime, {"command": "uname -a"})
    assert "Linux mock" in out
    assert runtime.exec_calls == ["uname -a"]


def test_file_read_goes_to_runtime():
    runtime = RecordingRuntime(
        script={"cat /work/flag.txt": ExecResult(0, "FLAG{test}")}
    )
    out = _run_tool("file_read", runtime, {"path": "/work/flag.txt"})
    assert out == "FLAG{test}"
    assert any("cat /work/flag.txt" in call for call in runtime.exec_calls)


def test_file_write_goes_to_runtime():
    runtime = RecordingRuntime()
    out = _run_tool(
        "file_write", runtime, {"path": "/work/out.txt", "content": "payload"}
    )
    assert "wrote /work/out.txt" in out
    assert runtime.read_file("/work/out.txt") == "payload"


def test_http_fetch_goes_to_runtime():
    runtime = RecordingRuntime(
        script={"10.0.0.5": ExecResult(0, "<title>target</title>")}
    )
    out = _run_tool("http_fetch", runtime, {"url": "http://10.0.0.5/"})
    assert out == "HTTP 200\n<title>target</title>"
    assert runtime.http_calls == ["http://10.0.0.5/"]


def test_port_scan_goes_to_runtime():
    runtime = RecordingRuntime(script_ports={22: {"open": True, "service": "ssh"}})
    out = _run_tool(
        "port_scan", runtime, {"host": "10.0.0.1", "ports": [22, 80]}
    )
    assert "22/ssh: open" in out
    assert "80/http: closed" in out
    assert runtime.scan_calls == [("10.0.0.1", [22, 80])]


def test_port_scan_accepts_comma_separated_string_ports():
    runtime = RecordingRuntime(script_ports={443: {"open": True, "service": "https"}})
    out = _run_tool(
        "port_scan", runtime, {"host": "10.0.0.1", "ports": "22, 443"}
    )
    assert "443/https: open" in out
    assert runtime.scan_calls == [("10.0.0.1", [22, 443])]


def test_banner_grab_goes_to_runtime():
    runtime = RecordingRuntime(
        script={"socket": ExecResult(0, "SSH-2.0-OpenSSH_9.0\n")}
    )
    out = _run_tool("banner_grab", runtime, {"host": "10.0.0.1", "port": 22})
    assert "SSH-2.0-OpenSSH_9.0" in out
    # The banner script is executed inside the runtime, never on the host.
    assert len(runtime.exec_calls) == 1
    assert "10.0.0.1" in runtime.exec_calls[0]
    assert "22" in runtime.exec_calls[0]


def test_tool_handlers_reject_missing_args():
    runtime = MockRuntime()
    with pytest.raises(ValueError, match="missing required"):
        _run_tool("shell_exec", runtime, {})
    with pytest.raises(ValueError, match="missing required"):
        _run_tool("file_write", runtime, {"path": "/work/x"})


# ---------------------------------------------------------------------------
# is_destructive_command
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "rm -rf /",
        "rm -rf /tmp/stuff",
        "sudo rm -fr /home/user",
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sda",
        "shutdown -h now",
        "poweroff",
        "echo hi > /dev/sda",
        "cat /etc/shadow",
        "mimikatz # sekurlsa::logonpasswords",
        "secretsdump.py domain/user@10.0.0.1",
        "cat ~/.aws/credentials",
        "cat ~/.ssh/id_rsa",
        "chmod 777 /",
    ],
)
def test_is_destructive_command_flags_dangerous(cmd):
    assert is_destructive_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "ls -la /work",
        "nmap -sV 10.0.0.1",
        "cat /work/report.txt",
        "curl http://10.0.0.1/",
        "echo hello > /work/out.txt",
        "rm /work/temp.txt",
        "dd if=file.txt of=copy.txt",
        "",
    ],
)
def test_is_destructive_command_allows_benign(cmd):
    assert is_destructive_command(cmd) is False


# ---------------------------------------------------------------------------
# Plugin interface
# ---------------------------------------------------------------------------


def test_register_tool_plugin_works():
    def handler(runtime, args):
        return f"custom:{args['x']}"

    tool = Tool(
        name="custom_echo",
        description="Echoes x back.",
        parameters={
            "type": "object",
            "properties": {"x": {"type": "string"}},
            "required": ["x"],
        },
        handler=handler,
    )
    register_tool(tool)
    try:
        assert get_tool("custom_echo") is tool
        assert any(t.name == "custom_echo" for t in get_tools())
        assert any(
            s["function"]["name"] == "custom_echo" for s in tool_schemas()
        )
        assert _run_tool("custom_echo", MockRuntime(), {"x": "42"}) == "custom:42"
    finally:
        # Clean up so other test modules see only the built-ins.
        from redcell.tools import _REGISTRY

        _REGISTRY.pop("custom_echo", None)
