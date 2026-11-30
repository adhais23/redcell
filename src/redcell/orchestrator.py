"""Orchestrator (phase machine) for RedCell.

Runs an engagement through the phases recon → exploitation → privesc →
lateral → c2 → reporting. Each phase asks the provider for tool calls,
validates every call against the engagement scope, gates destructive calls
behind operator approval, executes through the runtime, and appends every
action to the JSONL audit trail.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from redcell.engagement import audit_path
from redcell.mitre import techniques_for_phase

# ---------------------------------------------------------------------------
# Errors: prefer redcell.errors (Builder A); fall back to local definitions
# so this module works before Builder A's files land.
# ---------------------------------------------------------------------------
try:  # pragma: no cover - exercised when Builder A lands
    from redcell.errors import ApprovalDenied, RedCellError, ScopeError
except Exception:  # Builder A not built yet (or unimportable); local stand-ins.

    class RedCellError(Exception):
        """Base RedCell error."""

    class ScopeError(RedCellError):
        """A tool call mentioned a target outside the authorized scope."""

    class ApprovalDenied(RedCellError):
        """The operator refused an action."""


class Phase(str, Enum):
    """Engagement phases, in execution order."""

    RECON = "recon"
    EXPLOITATION = "exploitation"
    PRIVESC = "privesc"
    LATERAL = "lateral"
    C2 = "c2"
    REPORTING = "reporting"


PHASES = [
    Phase.RECON,
    Phase.EXPLOITATION,
    Phase.PRIVESC,
    Phase.LATERAL,
    Phase.C2,
    Phase.REPORTING,
]

_PHASE_OBJECTIVES = {
    Phase.RECON: (
        "Reconnaissance: discover what is reachable on the authorized "
        "targets — open ports, services, banners — without exploiting "
        "anything. Stay strictly in scope."
    ),
    Phase.EXPLOITATION: (
        "Exploitation: attempt only general, operator-approved techniques "
        "against authorized lab targets. No weaponized exploits for named "
        "CVEs. Use valid credentials only where the operator provided them."
    ),
    Phase.PRIVESC: (
        "Privilege escalation: check for privilege-escalation paths on "
        "already-accessed authorized targets (misconfigurations, weak "
        "permissions). Nothing destructive."
    ),
    Phase.LATERAL: (
        "Lateral movement: move only between authorized targets, using "
        "credentials or sessions obtained in earlier phases."
    ),
    Phase.C2: (
        "Command and control: establish and describe the C2 channel(s) "
        "used during the engagement, using only authorized targets."
    ),
    Phase.REPORTING: (
        "Reporting: summarize findings per phase, with severity and MITRE "
        "technique references. No tool execution is expected in this phase."
    ),
}

# Host-like keys whose string values name a target of a tool call.
_HOST_ARG_KEYS = {"host", "target", "url", "hostname", "ip", "address", "domain"}
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HOSTNAME_RE = re.compile(r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+\b")

# Command patterns treated as destructive even for non-destructive tools.
_DESTRUCTIVE_PATTERNS = [
    re.compile(r"\brm\s+-[^\s]*r"),  # rm -rf / rm -r
    re.compile(r"\bmkfs\b"),
    re.compile(r"\bdd\b.*\bof=/dev/"),
    re.compile(r"\bshutdown\b"),
    re.compile(r"\breboot\b"),
    re.compile(r">\s*/dev/"),
    re.compile(r"\bchmod\s+777\s+/"),
    re.compile(r"/etc/shadow"),
    re.compile(r"/etc/passwd"),
]


def _is_destructive_command(cmd: str) -> bool:
    return any(p.search(cmd) for p in _DESTRUCTIVE_PATTERNS)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def append_audit(engagement, record: dict) -> Path:
    """Append one JSON-line audit record to the engagement's audit trail.

    Fills in ``ts`` (UTC ISO timestamp) and ``engagement`` (id) when absent.
    Returns the audit path.
    """
    path = audit_path(engagement)
    entry = dict(record)
    entry.setdefault("ts", datetime.now(timezone.utc).isoformat())
    entry.setdefault("engagement", engagement.id)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return path


def _default_approver(prompt: str) -> bool:
    """Ask the operator on stdin; only an explicit ``y`` approves."""
    try:
        answer = input(f"{prompt} [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


# ---------------------------------------------------------------------------
# Tool dispatch: prefer redcell.tools (Builder A); otherwise use a small
# internal dispatch over the six built-in tool names calling runtime
# methods directly. The internal path is structured to be dropped the
# moment the real tools module is importable.
# ---------------------------------------------------------------------------

def _load_tool_layer():
    """Return (tools, schemas, use_real_tools)."""
    try:
        from redcell.tools import get_tools, tool_schemas

        tools = get_tools()
        schemas = tool_schemas()
        return tools, schemas, True
    except Exception:
        return _internal_tools(), _internal_schemas(), False


_INTERNAL_TOOL_SPECS = [
    ("shell_exec", "Run a shell command inside the sandbox runtime.", False),
    ("file_read", "Read a file inside the sandbox runtime.", False),
    ("file_write", "Write a file inside the sandbox runtime.", True),
    ("http_fetch", "Fetch a URL through the sandbox runtime.", False),
    ("port_scan", "Scan TCP ports on a host from inside the sandbox.", False),
    ("banner_grab", "Connect to a TCP service and read its banner.", False),
]


def _internal_tools():
    """Minimal Tool-like objects for the fallback dispatch path."""
    from dataclasses import dataclass

    @dataclass
    class _Tool:
        name: str
        description: str
        parameters: dict
        destructive: bool = False

    return [
        _Tool(name=n, description=d, parameters={"type": "object", "properties": {}},
              destructive=dest)
        for n, d, dest in _INTERNAL_TOOL_SPECS
    ]


def _internal_schemas():
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": desc,
                "parameters": {"type": "object", "properties": {}},
            },
        }
        for name, desc, _ in _INTERNAL_TOOL_SPECS
    ]


def _internal_dispatch(runtime, name: str, args: dict) -> tuple[str, int]:
    """Execute a built-in tool directly against the runtime.

    Returns ``(stdout, exit_code)``.
    """
    if name == "shell_exec":
        result = runtime.exec(args.get("command", args.get("cmd", "")))
        return result.stdout, result.exit_code
    if name == "file_read":
        return runtime.read_file(args.get("path", "")), 0
    if name == "file_write":
        runtime.write_file(args.get("path", ""), args.get("content", ""))
        return "", 0
    if name == "http_fetch":
        status, body = runtime.http_get(args.get("url", ""))
        return f"{status}\n{body}", 0
    if name == "port_scan":
        results = runtime.scan_ports(
            args.get("host", ""), args.get("ports", [])
        )
        return json.dumps(results), 0
    if name == "banner_grab":
        host = args.get("host", "")
        port = args.get("port", 80)
        snippet = (
            "import socket; s=socket.create_connection((%r, %d), timeout=5); "
            "s.sendall(b'\\r\\n'); print(s.recv(1024).decode(errors='replace'))"
            % (host, int(port))
        )
        result = runtime.exec(["python3", "-c", snippet])
        return result.stdout, result.exit_code
    raise ValueError(f"unknown tool: {name}")


def _internal_destructive(name: str) -> bool:
    for tool_name, _desc, destructive in _INTERNAL_TOOL_SPECS:
        if tool_name == name:
            return destructive
    return False


# ---------------------------------------------------------------------------
# Scope checking
# ---------------------------------------------------------------------------

def _candidate_hosts(args: dict) -> list[str]:
    """Extract host-like strings mentioned by a tool call's arguments."""
    hosts: list[str] = []
    for key, value in args.items():
        if not isinstance(value, str):
            continue
        low_key = key.lower()
        if low_key in _HOST_ARG_KEYS:
            hosts.append(value)
        elif low_key in ("command", "cmd"):
            hosts.extend(_IPV4_RE.findall(value))
            hosts.extend(_HOSTNAME_RE.findall(value))
            for token in value.split():
                if "://" in token:
                    hosts.append(token)
        elif "://" in value:
            hosts.append(value)
    # De-duplicate, keep order.
    seen: set[str] = set()
    unique: list[str] = []
    for host in hosts:
        if host and host not in seen:
            seen.add(host)
            unique.append(host)
    return unique


def _host_from_urlish(value: str) -> str:
    """Best-effort host extraction from a URL or bare host string."""
    text = value.strip()
    if "://" in text:
        rest = text.split("://", 1)[1]
        text = rest.split("/", 1)[0].split("?", 1)[0]
        text = text.split("@")[-1]
        if ":" in text:
            text = text.rsplit(":", 1)[0]
    return text


def check_scope(engagement, args: dict) -> tuple[bool, str]:
    """Return ``(in_scope, reason)`` for a tool call's arguments.

    In scope only when every mentioned host is inside
    ``engagement.targets`` (substring match either way) and matches no
    exclusion. A call mentioning no host is in scope.
    """
    for raw in _candidate_hosts(args):
        host = _host_from_urlish(raw)
        if not host:
            continue
        for exclusion in engagement.exclusions or []:
            if exclusion and (exclusion in host or host in exclusion):
                return False, f"host {host!r} matches exclusion {exclusion!r}"
        matched = any(
            target and (target in host or host in target)
            for target in engagement.targets
        )
        if not matched:
            return False, f"host {host!r} is not in authorized targets"
    return True, ""


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class Orchestrator:
    """Phase machine driving one engagement."""

    def __init__(
        self,
        engagement,
        provider,
        runtime,
        approver=None,
        auto=False,
        dry_run=False,
        max_steps_per_phase=10,
    ):
        self.engagement = engagement
        self.provider = provider
        self.runtime = runtime
        self.auto = bool(auto)
        self.dry_run = bool(dry_run)
        self.max_steps_per_phase = int(max_steps_per_phase)
        if approver is not None:
            self.approver = approver
        elif self.auto:
            self.approver = self._auto_approver
        else:
            self.approver = _default_approver
        self._tools, self._schemas, self._use_real_tools = _load_tool_layer()
        self._tool_by_name = {t.name: t for t in self._tools}

    # -- approval -----------------------------------------------------------
    def _auto_approver(self, prompt: str) -> bool:
        """Auto mode: approve only non-destructive calls (destructive ones
        are refused by the caller before the approver is consulted)."""
        return True

    def _is_destructive(self, tool_name: str, args: dict) -> bool:
        tool = self._tool_by_name.get(tool_name)
        if tool is not None and getattr(tool, "destructive", False):
            return True
        if tool_name == "shell_exec":
            cmd = args.get("command", args.get("cmd", ""))
            if isinstance(cmd, str) and _is_destructive_command(cmd):
                return True
        return False

    # -- provider interaction ----------------------------------------------
    @staticmethod
    def _normalise_tool_calls(response: dict) -> list[dict]:
        """Normalise provider tool calls to ``[{"id","name","arguments"}]``."""
        calls = []
        for raw in response.get("tool_calls") or []:
            if "function" in raw and isinstance(raw["function"], dict):
                fn = raw["function"]
                name = fn.get("name", "")
                arguments = fn.get("arguments", {})
            else:
                name = raw.get("name", "")
                arguments = raw.get("arguments", {})
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except (json.JSONDecodeError, TypeError):
                    arguments = {}
            if not isinstance(arguments, dict):
                arguments = {}
            calls.append(
                {"id": raw.get("id", ""), "name": name, "arguments": arguments}
            )
        return calls

    def _phase_messages(self, phase: Phase) -> list[dict]:
        techniques = techniques_for_phase(phase)
        if techniques:
            tech_lines = "\n".join(
                f"- {t['id']} {t['name']} ({t['tactic']})" for t in techniques
            )
        else:
            tech_lines = "- (none mapped)"
        eng = self.engagement
        system = (
            "You are RedCell, an autonomous red-team agent operating ONLY "
            "under written authorization for this engagement.\n\n"
            f"Engagement: {eng.name} (id {eng.id})\n"
            f"Authorized targets: {', '.join(eng.targets)}\n"
            f"Exclusions (never touch): {', '.join(eng.exclusions) or 'none'}\n"
            f"Time window: {eng.window_start} to {eng.window_end}\n\n"
            f"Current phase: {phase.value}\n"
            f"Phase objective: {_PHASE_OBJECTIVES[phase]}\n\n"
            "MITRE ATT&CK techniques for this phase:\n"
            f"{tech_lines}\n\n"
            "Available tools (OpenAI function format):\n"
            f"{json.dumps(self._schemas)}\n\n"
            "Propose tool calls for this phase only. Every call must name "
            "only authorized, in-scope targets. Never propose destructive "
            "actions unless the operator explicitly approved them."
        )
        return [{"role": "system", "content": system}]

    def _execute_tool(self, tool_name: str, args: dict) -> tuple[str, int]:
        """Execute one tool call; returns ``(stdout, exit_code)``."""
        if self._use_real_tools:
            tool = self._tool_by_name.get(tool_name)
            if tool is None:
                raise ValueError(f"unknown tool: {tool_name}")
            try:
                output = tool.handler(self.runtime, args)
                return str(output), 0
            except Exception as exc:
                return f"error: {exc}", 1
        return _internal_dispatch(self.runtime, tool_name, args)

    def _audit(self, phase: Phase, tool_name: str, args: dict,
               stdout: str, exit_code: int, approved: bool) -> None:
        append_audit(
            self.engagement,
            {
                "phase": phase.value,
                "actor": "orchestrator",
                "tool": tool_name,
                "args": args,
                "result_hash": _sha256_hex(stdout),
                "exit_code": exit_code,
                "approved": approved,
            },
        )

    # -- public API ---------------------------------------------------------
    def plan_only(self, phase) -> dict:
        """Dry-run: return the proposed plan for *phase* without executing.

        No tool runs, nothing is written to the audit trail.
        """
        phase = Phase(phase) if not isinstance(phase, Phase) else phase
        response = self.provider.complete(
            self._phase_messages(phase), tools=self._schemas
        )
        steps = []
        for call in self._normalise_tool_calls(response):
            in_scope, _reason = check_scope(self.engagement, call["arguments"])
            steps.append(
                {
                    "tool": call["name"],
                    "args": call["arguments"],
                    "destructive": self._is_destructive(call["name"], call["arguments"]),
                    "in_scope": in_scope,
                }
            )
        summary = response.get("content") or (
            f"Plan for {phase.value}: {len(steps)} proposed call(s), "
            "nothing executed (dry run)."
        )
        return {"phase": phase.value, "steps": steps, "summary": summary}

    def run_phase(self, phase) -> dict:
        """Run one phase; returns ``{"phase", "steps", "summary"}``."""
        phase = Phase(phase) if not isinstance(phase, Phase) else phase
        if self.dry_run:
            return self.plan_only(phase)

        response = self.provider.complete(
            self._phase_messages(phase), tools=self._schemas
        )
        calls = self._normalise_tool_calls(response)[: self.max_steps_per_phase]
        steps: list[dict] = []

        for call in calls:
            tool_name = call["name"]
            args = call["arguments"]
            if tool_name not in self._tool_by_name:
                steps.append(
                    {
                        "tool": tool_name,
                        "args": args,
                        "approved": False,
                        "exit_code": -1,
                        "result_hash": _sha256_hex(""),
                        "output": f"unknown tool: {tool_name}",
                    }
                )
                continue
            in_scope, reason = check_scope(self.engagement, args)
            if not in_scope:
                self._audit(phase, tool_name, args, "", -1, False)
                raise ScopeError(
                    f"out-of-scope tool call in phase {phase.value}: "
                    f"{tool_name} {args} — {reason}"
                )
            destructive = self._is_destructive(tool_name, args)
            if destructive and self.auto:
                # Auto mode NEVER approves destructive actions.
                self._audit(phase, tool_name, args, "", -1, False)
                steps.append(
                    {
                        "tool": tool_name,
                        "args": args,
                        "approved": False,
                        "exit_code": -1,
                        "result_hash": _sha256_hex(""),
                        "output": "refused: destructive call in auto mode",
                    }
                )
                continue
            prompt = (
                f"[{phase.value}] Approve {tool_name} {json.dumps(args)}?"
                + (" (DESTRUCTIVE)" if destructive else "")
            )
            approved = bool(self.approver(prompt))
            if not approved:
                self._audit(phase, tool_name, args, "", -1, False)
                steps.append(
                    {
                        "tool": tool_name,
                        "args": args,
                        "approved": False,
                        "exit_code": -1,
                        "result_hash": _sha256_hex(""),
                        "output": "refused by operator",
                    }
                )
                break
            stdout, exit_code = self._execute_tool(tool_name, args)
            self._audit(phase, tool_name, args, stdout, exit_code, True)
            steps.append(
                {
                    "tool": tool_name,
                    "args": args,
                    "approved": True,
                    "exit_code": exit_code,
                    "result_hash": _sha256_hex(stdout),
                    "output": stdout,
                }
            )

        summary_response = self.provider.complete(
            self._phase_messages(phase)
            + [
                {
                    "role": "user",
                    "content": (
                        "The phase steps above are done. Summarize the "
                        f"{phase.value} phase: what was found, what was "
                        "executed, and what remains. Keep it concise."
                    ),
                }
            ],
            tools=None,
        )
        summary = summary_response.get("content") or (
            f"{phase.value} phase completed with {len(steps)} step(s)."
        )
        return {"phase": phase.value, "steps": steps, "summary": summary}

    def run_all(self) -> list[dict]:
        """Run all phases in order; stops on operator refusal or error."""
        results: list[dict] = []
        for phase in PHASES:
            try:
                results.append(self.run_phase(phase))
            except (ScopeError, ApprovalDenied, RedCellError) as exc:
                results.append(
                    {
                        "phase": phase.value,
                        "steps": [],
                        "summary": "",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
            except Exception as exc:  # provider/runtime failure: stop cleanly
                results.append(
                    {
                        "phase": phase.value,
                        "steps": [],
                        "summary": "",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                break
        return results
