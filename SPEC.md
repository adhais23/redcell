# RedCell — Specification

## 1. What this is

**RedCell** is an original, from-scratch Python framework for autonomous red-team
engagements on assets the operator owns or has written authorization for.
Package name `redcell`, CLI command `redcell`, Python 3.11+.

It is NOT a copy of any existing tool. It is inspired only by the general idea of
an autonomous red-team agent: an operator-approved engagement, a phase machine
(recon → exploitation → privilege escalation → lateral movement → command &
control → reporting), tool execution inside an isolated sandbox, and engagement
paperwork generated before anything runs.

## 2. Hard environment facts (design constraints)

- This build VM **cannot run Docker containers** (no CAP_NET_ADMIN). The Docker
  sandbox path must be verified by code review + a MockRuntime, never by
  claiming a container ran here. Docker integration tests are
  `skip-if-no-docker`.
- The operator has **no paid LLM key**. The provider layer must work with
  local/free options (Ollama via its OpenAI-compatible endpoint) and a mock
  provider for tests. No test may require a real key or live internet.
- Installs go through the egress proxy (`http://hatch-egress-proxy:3128`).
  System Python is PEP 668 — use a venv (`~/workspace/.venvs/redcell/`).
- Dependency versions verified live 2026-11-30: `docker 7.2.0`, `rich 15.0.0`,
  `httpx 0.29.0`, `pytest 9.2.0`, Python 3.12.3. Docs checked:
  docker-py.readthedocs.io (Containers API: `docker.from_env()`,
  `client.containers.run`, `client.networks.create`, `container.exec_run`).

## 3. Safety model (load-bearing, not bolted on)

1. **No engagement = no execution, ever.** An engagement (name, authorized
   targets, scope, exclusions, time window, operator) must exist and its
   paperwork must be generated BEFORE any tool runs.
2. **Sandbox-only execution.** All target commands run inside the runtime
   (Docker sandbox by default). Nothing runs on the host. `LocalRuntime` is
   DISABLED by default and requires an explicit `--unsafe-local` flag plus a
   loud warning.
3. **Approval gates between phases by default.** `--auto` may proceed within
   the approved scope but NEVER for destructive actions.
4. **Destructive actions always need explicit operator approval**, even in
   `--auto` mode.
5. **Dry-run / plan mode** shows the plan without executing anything.
6. **Full audit trail.** Every action is appended to a JSONL audit trail with
   timestamp, phase, tool, args, result hash, exit code, approval flag.
7. **No weaponized exploits for named CVEs are shipped.** The agent proposes
   general techniques and operator-defined steps against authorized lab
   targets.
8. **Scope honesty:** `docs/safety.md` states the tool is for authorized
   engagements only, and that pointing it at bug-bounty program assets would
   violate most programs' rules (AI-assisted discovery bans, scope rules).
   The operator's own bounty work is human-led and stays that way.

## 4. Architecture

```
redcell (CLI, rich) ──> Engagement ──> Orchestrator (phase machine)
                              │              │  │
                              │              │  ├─ BaseProvider (OpenAI-compat / Anthropic / Mock)
                              │              │  └─ BaseRuntime  (Docker / Local* / Mock)
                              │              │       └─ Tools (shell, file, http, port-scan, banner, plugins)
                              │              └─ Audit trail (JSONL)
                              └─ Paperwork (RoE, OPPLAN, Deconfliction, Findings)
                                   └─ MITRE ATT&CK mapping (data/mitre.json, editable)
Web dashboard (stdlib http.server) reads the same audit trail + findings.
```

Swap points: a new provider subclasses `BaseProvider` and registers in
`providers.make_provider`; a new runtime subclasses `BaseRuntime` and
registers in `runtimes.make_runtime`. See `docs/architecture.md`.

## 5. Components

### 5.1 Providers (`providers.py`)
- `BaseProvider.complete(messages, tools=None) -> dict` returning
  `{"content": str, "tool_calls": [{"id","name","arguments": dict}], "model": str, "usage": dict}`.
- `OpenAICompatibleProvider(base_url, api_key, model)` — covers OpenAI,
  OpenRouter, Ollama, LM Studio, vLLM via base URL + key. POST
  `{base_url}/chat/completions` with OpenAI chat-completions schema.
- `AnthropicProvider(api_key, model)` — POST `https://api.anthropic.com/v1/messages`
  with header `anthropic-version: 2023-06-01`, converts OpenAI-style tool
  schemas to Anthropic tool format and back.
- `MockProvider(script)` — scripted replies for tests: a list of response
  dicts returned in order (then repeats the last).
- `make_provider(cfg: dict) -> BaseProvider` + fallback chain: config lists
  `providers: [primary, fallback, ...]`; on error the next provider is tried.
- Never log or print API keys. Keys come from config file (mode 600) or env.

### 5.2 Runtimes (`runtimes.py`)
- `ExecResult(exit_code: int, stdout: str, stderr: str)` dataclass.
- `BaseRuntime`: `start()`, `stop()`, `exec(cmd, timeout=60) -> ExecResult`,
  `read_file(path) -> str`, `write_file(path, content) -> None`,
  `http_get(url, timeout=10) -> (status:int, body:str)`,
  `scan_ports(host, ports) -> list[dict]`, classmethod `is_available() -> bool`.
- `DockerRuntime(image="python:3.12-slim", ...)`: `docker.from_env()`; creates
  its OWN isolated bridge network `redcell-<engagement-id>` (no host network,
  no published ports); container with `mem_limit="2g"`, `nano_cpus=1_000_000_000`,
  `cap_drop=["ALL"]`, `detach=True`, `tty=True`, `stdin_open=True`,
  `working_dir="/work"`; exec via `container.exec_run(cmd, workdir="/work")`;
  `stop()` removes container (force) and network. Optional Kali image via
  config (`kalilinux/kali-rolling`). `is_available()` pings the daemon.
- `LocalRuntime`: only constructed with `allow_unsafe=True`; prints a loud
  warning; runs via `subprocess` inside a workdir.
- `MockRuntime(script)`: dict of substring → ExecResult; unmatched commands
  return a generic echo result. `scan_ports` returns scripted data.
- `make_runtime(kind: str, **kw) -> BaseRuntime`.

### 5.3 Tools (`tools.py`)
- `Tool` dataclass: `name, description, parameters (JSON schema dict), handler, destructive: bool`.
- Built-ins (all execute ONLY through the runtime): `shell_exec`,
  `file_read`, `file_write`, `http_fetch`, `port_scan`, `banner_grab`.
- `port_scan`: uses `nmap` inside the sandbox when present, else a
  pure-Python socket-connect fallback (implemented in the runtime).
- `register_tool(tool)` plugin interface + `get_tools() -> list[Tool]`,
  `tool_schemas() -> list[dict]` (OpenAI function format).
- No tool may run a command on the host. No CVE-specific exploit payloads.

### 5.3b Engagement (`engagement.py`)
- `Engagement` dataclass: `id, name, targets: list[str], scope: str,
  exclusions: list[str], window_start, window_end, operator: str,
  created_at, workdir: Path`.
- `create_engagement(...) -> Engagement`: validates non-empty name/targets/
  operator and a sane window, creates `workdir`, generates ALL paperwork
  first, writes `engagement.json`, initializes empty `audit.jsonl`.
- `load_engagement(workdir) -> Engagement`.

### 5.4 Orchestrator (`orchestrator.py`)
- `Phase` enum: `RECON, EXPLOITATION, PRIVESC, LATERAL, C2, REPORTING`.
- `Orchestrator(engagement, provider, runtime, approver=None, auto=False,
  dry_run=False)`.
- `run_phase(phase)`: fresh provider context per phase; provider proposes
  steps (tool calls); each call is validated against scope; destructive calls
  and phase transitions require `approver(prompt) -> bool` (default: ask on
  stdin; `--auto` approves non-destructive in-scope calls only); executes
  via tools; appends every action to the audit trail; returns a phase summary.
- `run_all()`: runs phases in order; stops on operator refusal or error.
- `plan_only(phase)`: dry-run — returns the proposed plan without executing.
- Audit record: `{"ts","engagement","phase","actor","tool","args",
  "result_hash" (sha256 of stdout), "exit_code","approved"}`.

### 5.5 Paperwork (`paperwork.py`) + MITRE data (`data/mitre.json`)
- `generate_roe(eng)`, `generate_opplan(eng, mitre)`,
  `generate_deconfliction(eng)`, `generate_findings_report(eng, findings)`
  → Markdown strings; `write_paperwork(eng)` writes to
  `<workdir>/paperwork/{roe.md,opplan.md,deconfliction.md,findings.md}`.
- `mitre.json`: `{"phases": {"recon": {"techniques": [{"id","name","tactic"}]}}}`
  covering at least: T1595 Active Scanning, T1595.002 Vulnerability Scanning,
  T1190 Exploit Public-Facing Application, T1059 Command and Scripting
  Interpreter, T1078 Valid Accounts, T1068 Privilege Escalation,
  T1548 Abuse Elevation Control Mechanism, T1021 Remote Services,
  T1021.004 SSH, T1071 Application Layer Protocol, T1071.001 Web Protocols,
  T1105 Ingress Tool Transfer. Editable by the operator.
- `mitre.py`: `load_mitre_mapping()`, `techniques_for_phase(phase)`.

### 5.6 CLI (`cli.py`, rich)
- Entry point `redcell` → `redcell.cli:main`.
- `redcell onboard`: interactive setup — provider choice, base URL, API key
  (hidden input), model choice; saves `~/.config/redcell/config.json`
  mode 600. Never echoes the key.
- `redcell engage`: prompts for engagement fields, creates the engagement
  (paperwork first), then drops into the terminal REPL.
- `redcell dashboard [--port 8080]`: serves the web UI.
- `redcell version`, `redcell --help`.
- REPL slash commands: `/help /status /plan /phase /approve /run /dashboard
  /report /quit`. `/run` executes the current phase (approval gates apply);
  `/approve` approves a pending action; `/plan` shows the dry-run plan;
  `/dashboard` prints the localhost URL and tries `webbrowser.open`;
  `/report` regenerates the findings report.
- `--auto` and `--unsafe-local` flags on `engage` (local runtime only with
  the flag + warning).

### 5.7 Web dashboard (`dashboard.py` + `dashboard_static/`)
- Stdlib `http.server.ThreadingHTTPServer` only — zero extra dependencies.
- Serves a small static SPA (plain HTML/CSS/JS) from the package:
  engagement status, current phase, action log (reads `audit.jsonl`),
  findings, MITRE coverage.
- API: `GET /api/status`, `GET /api/audit`, `GET /api/findings` (JSON).
- `start_dashboard(engagement, port) -> url`; `serve_dashboard(...)` blocks.

### 5.8 Library API (`__init__.py`)
- Public: `Engagement`, `RedCell` (orchestrator facade), `create_engagement`,
  `make_provider`, `make_runtime`, `__version__`.
- Documented example in `docs/library.md` + README library section.

### 5.9 Config (`config.py`)
- `load_config(path=None) -> dict`, `save_config(cfg, path=None)` (mode 600,
  creates `~/.config/redcell/`), `default_config_path()`.
- Config shape: `{"providers": [{"kind","base_url","api_key","model"}], "model": ..., "runtime": {"kind": "docker", "image": "python:3.12-slim"}, "dashboard_port": 8080}`.

## 6. Tests (`tests/`, pytest)

- Unit: paperwork generation, MITRE mapping load + per-phase lookup,
  provider interface (MockProvider + OpenAI-compat against a local stub
  HTTP server), runtime interface (MockRuntime), orchestrator with
  MockRuntime + MockProvider (scripted engagement completing all phases),
  audit trail contents, CLI smoke test (non-interactive: `--help`, `version`,
  `onboard --help`).
- Integration: Docker test present but `@pytest.mark.skipif(not docker
  available)` — skipped on this VM; say so explicitly.
- Tests NEVER touch live internet targets — a local `127.0.0.1` fixture
  HTTP server is the only network target.

## 7. Docs

- `README.md`: quickstart macOS / Linux / Windows (Docker Desktop/Engine),
  onboard, first engagement against a local lab target, library usage,
  dashboard, safety pointer.
- `docs/library.md`, `docs/safety.md`, `docs/architecture.md` (swap points).

## 8. Deliverables

- Repo at `~/workspace/redcell-agent/` with `src/redcell/`, `tests/`,
  `docs/`, `pyproject.toml`, `SPEC.md`, `PLAN.md`, `README.md`, LICENSE
  (MIT — original work).
- All tests passing except Docker integration tests (skipped here, stated
  explicitly). Do NOT publish to GitHub.
- Final report: repo path, what was built, test results, what still needs
  the operator's machine (Docker + a model provider) to run for real.
  Distinguish verified-by-running vs verified-by-inspection.
