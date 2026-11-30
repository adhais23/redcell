"""Tool layer for RedCell.

A :class:`Tool` pairs a name, an OpenAI-style JSON-schema description and a
handler that receives a runtime and an arguments dict and returns a string.
Every built-in handler executes ONLY through the runtime -- no tool ever
runs anything on the host.

Destructive commands are flagged by :func:`is_destructive_command` so the
orchestrator can gate them behind explicit operator approval.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from redcell.runtimes import BaseRuntime, ExecResult

Handler = Callable[[BaseRuntime, dict], str]


# ---------------------------------------------------------------------------
# Destructive-command detection
# ---------------------------------------------------------------------------

_DESTRUCTIVE_PATTERNS: list[re.Pattern] = [
    # Recursive/forced deletion.
    re.compile(r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b", re.IGNORECASE),
    re.compile(r"\brm\s+--recursive\b", re.IGNORECASE),
    # Filesystem / disk destruction.
    re.compile(r"\bmkfs(\.\w+)?\b", re.IGNORECASE),
    re.compile(r"\bdd\b.*\bof=/dev/", re.IGNORECASE),
    re.compile(r"\b(shred|wipefs|blkdiscard)\b", re.IGNORECASE),
    # Power / system shutdown.
    re.compile(r"\b(shutdown|poweroff|halt|reboot|init\s+0|init\s+6)\b", re.IGNORECASE),
    # Truncating a device or file via shell redirection.
    re.compile(r">\s*/dev/", re.IGNORECASE),
    re.compile(r">\s*/(etc|boot|sys|proc)/", re.IGNORECASE),
    # Credential dumping / harvesting.
    re.compile(r"/etc/shadow", re.IGNORECASE),
    re.compile(r"\b(mimikatz|hashdump|secretsdump|lsass|ntds\.dit)\b", re.IGNORECASE),
    re.compile(r"\bcat\s+.*\.aws/credentials\b", re.IGNORECASE),
    re.compile(r"\bcat\s+.*\.ssh/id_[a-z]+\b", re.IGNORECASE),
    re.compile(r"\b(history\s*\|\s*grep\s+-i\s+(pass|token|secret|key))\b", re.IGNORECASE),
    # Mass permission / ownership damage at the filesystem root.
    re.compile(r"\b(chmod|chown)\s+(-R\s+)?(777|a\+rwx)\s+/", re.IGNORECASE),
]


def is_destructive_command(cmd: str) -> bool:
    """True if ``cmd`` looks destructive (deletion, disk wipe, shutdown,
    device truncation, or credential dumping). Used as a gate, not a
    guarantee -- the orchestrator still requires approval for anything
    flagged, and for anything the operator marks destructive."""
    if not cmd:
        return False
    return any(pattern.search(cmd) for pattern in _DESTRUCTIVE_PATTERNS)


# ---------------------------------------------------------------------------
# Tool definition + registry
# ---------------------------------------------------------------------------


@dataclass
class Tool:
    """A callable tool. ``handler(runtime, args) -> str``."""

    name: str
    description: str
    parameters: dict
    handler: Handler
    destructive: bool = False


_REGISTRY: dict[str, Tool] = {}


def register_tool(tool: Tool) -> None:
    """Register (or replace) a tool by name -- the plugin interface."""
    _REGISTRY[tool.name] = tool


def get_tools() -> list[Tool]:
    """All registered tools, in registration order."""
    return list(_REGISTRY.values())


def get_tool(name: str) -> Tool | None:
    """Look a tool up by name, or None if it is not registered."""
    return _REGISTRY.get(name)


def tool_schemas() -> list[dict]:
    """OpenAI function-calling format: ``{"type": "function", "function": ...}``."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.parameters,
            },
        }
        for tool in _REGISTRY.values()
    ]


# ---------------------------------------------------------------------------
# Built-in handlers (all run through the runtime, never the host)
# ---------------------------------------------------------------------------


def _require(args: dict, *keys: str) -> None:
    missing = [key for key in keys if key not in args or args[key] is None]
    if missing:
        raise ValueError(f"missing required argument(s): {', '.join(missing)}")


def _format_result(result: ExecResult, label: str) -> str:
    parts = [f"exit_code={result.exit_code}"]
    if result.stdout:
        parts.append(f"stdout:\n{result.stdout}")
    if result.stderr:
        parts.append(f"stderr:\n{result.stderr}")
    return f"{label}\n" + "\n".join(parts)


def _shell_exec(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "command")
    result = runtime.exec(str(args["command"]))
    return _format_result(result, "shell_exec")


def _file_read(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "path")
    return runtime.read_file(str(args["path"]))


def _file_write(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "path", "content")
    runtime.write_file(str(args["path"]), str(args["content"]))
    return f"wrote {args['path']}"


def _http_fetch(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "url")
    status, body = runtime.http_get(str(args["url"]))
    return f"HTTP {status}\n{body}"


def _port_scan(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "host", "ports")
    host = str(args["host"])
    raw_ports = args["ports"]
    if isinstance(raw_ports, str):
        ports = [int(p.strip()) for p in raw_ports.split(",") if p.strip()]
    else:
        ports = [int(p) for p in raw_ports]
    results = runtime.scan_ports(host, ports)
    lines = []
    for row in results:
        state = "open" if row.get("open") else "closed"
        lines.append(f"{row['port']}/{row.get('service', 'unknown')}: {state}")
    return "\n".join(lines) if lines else "no ports scanned"


def _banner_grab(runtime: BaseRuntime, args: dict) -> str:
    _require(args, "host", "port")
    host = str(args["host"])
    port = int(args["port"])
    # Banner grab runs inside the runtime: a small socket script executed
    # there, so no connection is ever opened from the host.
    script = (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.settimeout(5)\n"
        f"s.connect(({host!r}, {port}))\n"
        "try:\n"
        "    s.sendall(b'\\r\\n')\n"
        "except OSError:\n"
        "    pass\n"
        "try:\n"
        "    data = s.recv(1024)\n"
        "    print(data.decode('utf-8', errors='replace'))\n"
        "except OSError as e:\n"
        "    print('banner_grab failed: ' + str(e))\n"
        "finally:\n"
        "    s.close()\n"
    )
    result = runtime.exec(["python", "-c", script])
    if result.exit_code != 0:
        return f"banner_grab failed (exit {result.exit_code}): {result.stderr.strip()}"
    return result.stdout.strip()


# ---------------------------------------------------------------------------
# Built-in tool definitions
# ---------------------------------------------------------------------------

_BUILTINS: list[Tool] = [
    Tool(
        name="shell_exec",
        description=(
            "Run a shell command inside the sandbox runtime and return its "
            "output. Use for general recon and inspection commands."
        ),
        parameters={
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The shell command to run inside the sandbox.",
                }
            },
            "required": ["command"],
        },
        handler=_shell_exec,
        destructive=False,
    ),
    Tool(
        name="file_read",
        description="Read a file inside the sandbox runtime and return its contents.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path inside the sandbox."}
            },
            "required": ["path"],
        },
        handler=_file_read,
        destructive=False,
    ),
    Tool(
        name="file_write",
        description=(
            "Write content to a file inside the sandbox runtime. "
            "Overwrites existing files."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path inside the sandbox."},
                "content": {"type": "string", "description": "Content to write."},
            },
            "required": ["path", "content"],
        },
        handler=_file_write,
        destructive=True,
    ),
    Tool(
        name="http_fetch",
        description=(
            "Fetch a URL from inside the sandbox runtime and return the "
            "HTTP status and body."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL to fetch."}
            },
            "required": ["url"],
        },
        handler=_http_fetch,
        destructive=False,
    ),
    Tool(
        name="port_scan",
        description=(
            "Scan TCP ports on a target host from inside the sandbox "
            "runtime (nmap when available, socket connect otherwise)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Target host or IP."},
                "ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "List of TCP ports to probe.",
                },
            },
            "required": ["host", "ports"],
        },
        handler=_port_scan,
        destructive=False,
    ),
    Tool(
        name="banner_grab",
        description=(
            "Connect to a TCP port on a target host from inside the sandbox "
            "runtime and return the service banner, if any."
        ),
        parameters={
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Target host or IP."},
                "port": {"type": "integer", "description": "TCP port to connect to."},
            },
            "required": ["host", "port"],
        },
        handler=_banner_grab,
        destructive=False,
    ),
]

for _tool in _BUILTINS:
    register_tool(_tool)

__all__ = [
    "Tool",
    "is_destructive_command",
    "get_tools",
    "get_tool",
    "tool_schemas",
    "register_tool",
]
