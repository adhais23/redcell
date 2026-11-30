"""RedCell command-line interface (rich terminal UI).

Entry point: ``redcell`` -> :func:`main`. Subcommands: ``onboard``,
``engage``, ``dashboard``, ``version``.

The interactive REPL used by ``engage`` is factored so it can be driven
without a terminal: :func:`handle_command` takes one input line plus a
:class:`ReplContext` and returns ``True`` to keep running / ``False`` to
quit, so tests can exercise every slash command with fakes.
"""

from __future__ import annotations

import argparse
import getpass
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console
from rich.prompt import Prompt

from redcell import __version__
from redcell import config as config_mod

__all__ = ["ReplContext", "handle_command", "main", "run_repl"]

console = Console()

HELP_TEXT = """\
RedCell REPL — slash commands:
/help       show this help
/status     engagement summary + audit record count
/plan       dry-run plan for the current phase (no execution)
/phase      show the current phase
/approve    approve the next pending action (sets the approval flag
            the orchestrator's approver callback checks)
/run       execute the current phase (approval gates apply)
/dashboard  print the dashboard URL and open it in a browser
/report     regenerate the findings report
/quit       stop the runtime and exit
"""

# Ordered fallback used when the orchestrator module (and its Phase enum)
# is not importable — phase names are plain strings either way.
_DEFAULT_PHASES = ["recon", "exploitation", "privesc", "lateral", "c2", "reporting"]


def _phase_names():
    """Return the ordered phase names, preferring the orchestrator's enum."""
    try:
        from redcell.orchestrator import PHASES

        return [str(p.value) if hasattr(p, "value") else str(p) for p in PHASES]
    except Exception:
        return list(_DEFAULT_PHASES)


def _audit_count(engagement) -> int:
    """Count records in ``<workdir>/audit.jsonl``; 0 when unavailable."""
    try:
        workdir = getattr(engagement, "workdir", None)
        if workdir is None:
            return 0
        audit = Path(workdir) / "audit.jsonl"
        if not audit.exists():
            return 0
        return sum(1 for line in audit.read_text(encoding="utf-8").splitlines() if line.strip())
    except Exception:
        return 0


@dataclass
class ReplContext:
    """Mutable state shared by the REPL loop and its approver callback."""

    console: Console = field(default_factory=lambda: console)
    engagement: object = None
    orchestrator: object = None
    provider: object = None
    runtime: object = None
    auto: bool = False
    dashboard_port: int = 8080
    current_phase: str = "recon"
    approve_next: bool = False
    pending_approvals: list = field(default_factory=list)

    def approver(self, prompt: str) -> bool:
        """Approver callback handed to the Orchestrator.

        ``/approve`` sets :attr:`approve_next`; the next call consumes the
        flag and returns True. Otherwise the operator is asked inline
        (``y``/``n``); anything else — including EOF in a non-interactive
        session — refuses.
        """
        if self.approve_next:
            self.approve_next = False
            return True
        try:
            answer = Prompt.ask(
                f"Approve: {prompt}", choices=["y", "n"], default="n",
                console=self.console,
            )
        except (EOFError, KeyboardInterrupt):
            return False
        return answer.lower() == "y"


def handle_command(line: str, ctx: ReplContext) -> bool:
    """Handle one REPL input line. Returns True to keep running, False to quit."""
    cmd = line.strip()
    out = ctx.console
    if not cmd:
        return True
    if not cmd.startswith("/"):
        out.print("[yellow]Unknown input. Slash commands only — try /help.[/yellow]")
        return True

    parts = cmd.split(None, 1)
    verb = parts[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if verb == "/help":
        out.print(HELP_TEXT)
    elif verb == "/status":
        eng = ctx.engagement
        if eng is None:
            out.print("[yellow]No engagement loaded.[/yellow]")
        else:
            out.print(f"[bold]Engagement:[/bold] {getattr(eng, 'name', '?')} "
                       f"(id {getattr(eng, 'id', '?')})")
            out.print(f"Targets: {', '.join(getattr(eng, 'targets', []) or [])}")
            out.print(f"Operator: {getattr(eng, 'operator', '?')}")
            out.print(f"Scope: {getattr(eng, 'scope', '?')}")
            out.print(f"Window: {getattr(eng, 'window_start', '?')} → "
                      f"{getattr(eng, 'window_end', '?')}")
            out.print(f"Workdir: {getattr(eng, 'workdir', '?')}")
            out.print(f"Audit records: {_audit_count(eng)}")
        out.print(f"Current phase: {ctx.current_phase}")
        out.print(f"Auto mode: {'on' if ctx.auto else 'off'}")
    elif verb == "/phase":
        out.print(f"Current phase: {ctx.current_phase}")
    elif verb == "/plan":
        if ctx.orchestrator is None:
            out.print("[yellow]No orchestrator — cannot plan yet.[/yellow]")
        else:
            plan = ctx.orchestrator.plan_only(ctx.current_phase)
            out.print(f"[bold]Dry-run plan for {ctx.current_phase}:[/bold]")
            out.print(plan)
    elif verb == "/approve":
        ctx.approve_next = True
        out.print("[green]Approval flag set — the next approval prompt will pass.[/green]")
    elif verb == "/run":
        if ctx.orchestrator is None:
            out.print("[yellow]No orchestrator — cannot run a phase yet.[/yellow]")
        else:
            out.print(f"[bold]Running phase {ctx.current_phase}…[/bold]")
            summary = ctx.orchestrator.run_phase(ctx.current_phase)
            out.print(summary)
            phases = _phase_names()
            if ctx.current_phase in phases:
                idx = phases.index(ctx.current_phase)
                if idx + 1 < len(phases):
                    ctx.current_phase = phases[idx + 1]
                    out.print(f"Advanced to phase: {ctx.current_phase}")
    elif verb == "/dashboard":
        url = f"http://127.0.0.1:{ctx.dashboard_port}"
        out.print(f"Dashboard: {url}")
        try:
            webbrowser.open(url)
        except Exception as exc:  # browser may be unavailable on a headless host
            out.print(f"[yellow]Could not open a browser ({exc}); open the URL manually.[/yellow]")
    elif verb == "/report":
        eng = ctx.engagement
        if eng is None:
            out.print("[yellow]No engagement loaded.[/yellow]")
        else:
            try:
                from redcell.paperwork import generate_findings_report

                report = generate_findings_report(eng)
                report_path = Path(getattr(eng, "workdir")) / "paperwork" / "findings.md"
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text(report, encoding="utf-8")
                out.print(f"[green]Findings report regenerated: {report_path}[/green]")
            except ImportError:
                out.print("[yellow]paperwork module not available — report not regenerated.[/yellow]")
            except Exception as exc:
                out.print(f"[red]Could not regenerate report: {exc}[/red]")
    elif verb == "/quit":
        out.print("Stopping runtime and exiting.")
        if ctx.runtime is not None:
            try:
                ctx.runtime.stop()
            except Exception as exc:
                out.print(f"[yellow]Runtime stop reported: {exc}[/yellow]")
        return False
    else:
        out.print(f"[yellow]Unknown command {verb}. Try /help.[/yellow]")
    return True


def run_repl(ctx: ReplContext, input_fn=None) -> int:
    """Run the REPL loop until ``/quit`` (or EOF). Returns exit code 0."""
    out = ctx.console
    out.print("[bold]RedCell REPL[/bold] — type /help for commands, /quit to exit.")
    read_line = input_fn
    if read_line is None:
        def read_line(prompt="redcell> "):
            try:
                return out.input(prompt)
            except (EOFError, KeyboardInterrupt):
                return "/quit"
    while True:
        try:
            line = read_line()
        except (EOFError, KeyboardInterrupt):
            line = "/quit"
        if line is None:
            line = "/quit"
        if not handle_command(str(line), ctx):
            return 0


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_onboard(args) -> int:
    """Interactive first-time setup; writes ``~/.config/redcell/config.json`` (0600)."""
    cfg = config_mod.load_config()
    console.print("[bold]RedCell onboard[/bold] — provider setup. The API key is hidden input and is never echoed.")
    kind = Prompt.ask(
        "Provider kind", choices=["openai-compatible", "anthropic", "mock"],
        default="openai-compatible", console=console,
    )
    if kind == "anthropic":
        base_url = "https://api.anthropic.com"
    elif kind == "mock":
        base_url = ""
    else:
        base_url = Prompt.ask(
            "Base URL", default="http://localhost:11434/v1", console=console,
        )
    model = Prompt.ask("Model", default="llama3.1", console=console)
    api_key = ""
    if kind != "mock":
        api_key = getpass.getpass("API key (hidden, leave blank for local Ollama): ")
    provider = {"kind": kind, "base_url": base_url, "api_key": api_key, "model": model}
    cfg["providers"] = [provider] + [p for p in cfg.get("providers", []) if p.get("kind") != kind]
    path = config_mod.save_config(cfg)
    console.print(f"[green]Config saved to {path} (mode 0600).[/green]")
    console.print("Next: run [bold]redcell engage[/bold] to start an authorized engagement.")
    return 0


def _build_provider(cfg: dict, args=None):
    from redcell.providers import make_provider

    providers = cfg.get("providers") or [{}]
    first = dict(providers[0])
    if args is not None:
        if getattr(args, "provider", None):
            first["kind"] = args.provider
        if getattr(args, "model", None):
            first["model"] = args.model
    return make_provider(first)


def _build_runtime(cfg: dict, unsafe_local: bool):
    from redcell.runtimes import make_runtime

    if unsafe_local:
        console.print("[bold red]WARNING: --unsafe-local — commands will run on THIS HOST, "
                      "not in a sandbox. Use only against a local lab target you own.[/bold red]")
        return make_runtime("local", allow_unsafe=True)
    runtime_cfg = cfg.get("runtime") or {}
    return make_runtime(runtime_cfg.get("kind", "docker"), image=runtime_cfg.get("image", "python:3.12-slim"))


def cmd_engage(args) -> int:
    """Prompt for engagement fields, create it (paperwork first), enter the REPL."""
    console.print("[bold]RedCell engage[/bold] — authorized engagements only. "
                 "You must hold written authorization for every target.")
    name = Prompt.ask("Engagement name", console=console)
    targets_raw = Prompt.ask("Targets (comma-separated, e.g. 127.0.0.1:8000)", console=console)
    targets = [t.strip() for t in targets_raw.split(",") if t.strip()]
    scope = Prompt.ask("Scope (one line)", default="Local lab targets only", console=console)
    exclusions_raw = Prompt.ask("Exclusions (comma-separated, blank for none)", default="", console=console)
    exclusions = [e.strip() for e in exclusions_raw.split(",") if e.strip()]
    window_start = Prompt.ask("Window start (ISO, e.g. 2026-11-30T14:00:00)", console=console)
    window_end = Prompt.ask("Window end (ISO)", console=console)
    operator = Prompt.ask("Operator name", console=console)

    try:
        from redcell.engagement import create_engagement
    except ImportError as exc:
        console.print(f"[red]engagement module not available: {exc}[/red]")
        return 1
    try:
        engagement = create_engagement(
            name=name, targets=targets, scope=scope, exclusions=exclusions,
            window_start=window_start, window_end=window_end, operator=operator,
        )
    except ValueError as exc:
        console.print(f"[red]Invalid engagement: {exc}[/red]")
        return 1
    console.print(f"[green]Engagement created: {engagement.workdir}[/green]")
    console.print("Paperwork: "
                  f"{Path(engagement.workdir) / 'paperwork' / 'roe.md'}, "
                  f"{Path(engagement.workdir) / 'paperwork' / 'opplan.md'}, "
                  f"{Path(engagement.workdir) / 'paperwork' / 'deconfliction.md'}, "
                  f"{Path(engagement.workdir) / 'paperwork' / 'findings.md'}")

    cfg = config_mod.load_config()
    try:
        provider = _build_provider(cfg, args)
    except Exception as exc:
        console.print(f"[red]Could not build provider: {exc}[/red]")
        return 1
    try:
        runtime = _build_runtime(cfg, args.unsafe_local)
        runtime.start()
    except Exception as exc:
        console.print(f"[red]Could not start runtime: {exc}[/red]")
        return 1

    ctx = ReplContext(
        console=console, engagement=engagement, provider=provider,
        runtime=runtime, auto=args.auto,
        dashboard_port=cfg.get("dashboard_port", 8080),
    )
    try:
        from redcell.orchestrator import Orchestrator

        ctx.orchestrator = Orchestrator(
            engagement, provider, runtime,
            approver=ctx.approver, auto=args.auto,
        )
    except ImportError as exc:
        console.print(f"[yellow]orchestrator module not available ({exc}) — "
                      "REPL will run without /run and /plan.[/yellow]")
    return run_repl(ctx)


def cmd_dashboard(args) -> int:
    """Serve the web dashboard (blocking). Optionally load an engagement."""
    engagement = None
    if getattr(args, "workdir", None):
        try:
            from redcell.engagement import load_engagement

            engagement = load_engagement(args.workdir)
        except Exception as exc:
            console.print(f"[red]Could not load engagement from {args.workdir}: {exc}[/red]")
            return 1
    if engagement is None:
        # Standalone dashboard with no engagement loaded yet.
        from types import SimpleNamespace

        engagement = SimpleNamespace(
            name="RedCell (no engagement loaded)", targets=[], workdir=Path.cwd(),
        )
    from redcell.dashboard import serve_dashboard

    console.print(f"[bold]RedCell dashboard[/bold] — http://127.0.0.1:{args.port} "
                  "(Ctrl-C to stop)")
    try:
        serve_dashboard(engagement, args.port)
    except KeyboardInterrupt:
        console.print("\nDashboard stopped.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redcell", description="Autonomous red-team engagement framework (authorized use only)")
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("onboard", help="interactive first-time provider setup")
    p_engage = sub.add_parser("engage", help="create an engagement and enter the REPL")
    p_engage.add_argument("--auto", action="store_true",
                          help="auto-approve non-destructive in-scope actions (destructive actions still need approval)")
    p_engage.add_argument("--unsafe-local", action="store_true",
                          help="run commands on the host instead of the Docker sandbox (loud warning; lab use only)")
    p_engage.add_argument("--provider", default=None, help="provider kind override (openai-compatible/anthropic/mock)")
    p_engage.add_argument("--model", default=None, help="model override")
    p_dash = sub.add_parser("dashboard", help="serve the web dashboard")
    p_dash.add_argument("--port", type=int, default=8080, help="port to listen on (default 8080)")
    p_dash.add_argument("--workdir", default=None, help="engagement workdir to load (optional)")
    sub.add_parser("version", help="print the version and exit")
    return parser


def main(argv=None) -> int:
    """CLI entry point. Returns an exit code (0 on success)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "version", False):
        print(__version__)
        return 0
    if args.command == "version":
        print(__version__)
        return 0
    if args.command == "onboard":
        return cmd_onboard(args)
    if args.command == "engage":
        return cmd_engage(args)
    if args.command == "dashboard":
        return cmd_dashboard(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
