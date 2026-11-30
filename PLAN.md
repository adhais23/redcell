# RedCell — Build Plan

## 0. Ground rules for builders

- Original code only. No copying from any existing tool. Stdlib + `rich`,
  `httpx`, `docker` only. Python 3.11+.
- Work ONLY in the files assigned to you below. Do not touch another
  builder's files. Do not edit SPEC.md / PLAN.md.
- Venv: `~/workspace/.venvs/redcell/` — use its `bin/python` and `bin/pytest`.
  Install the package editable: `bin/pip install -e ~/workspace/redcell-agent`
  (once `pyproject.toml` exists; Builder C creates it first, others install
  after it lands — or run tests with `PYTHONPATH=src` if it is not there yet).
- Proxy for any network use: `https_proxy=http://hatch-egress-proxy:3128`.
- Tests must pass in your area before you report done. Never touch live
  internet targets in tests — local `127.0.0.1` fixtures only.
- No API keys, tokens, or secrets anywhere in code, tests, or docs.
- Keep every file reasonably small and readable; docstrings on public
  functions.

## 1. Module breakdown + ownership

| Module | Owner | Files |
|---|---|---|
| A — Providers, runtimes, tools | Builder A | `src/redcell/providers.py`, `src/redcell/runtimes.py`, `src/redcell/tools.py`, `src/redcell/errors.py`, `tests/test_providers.py`, `tests/test_runtimes.py`, `tests/test_tools.py` |
| B — Engagement, orchestrator, paperwork, MITRE | Builder B | `src/redcell/engagement.py`, `src/redcell/orchestrator.py`, `src/redcell/paperwork.py`, `src/redcell/mitre.py`, `src/redcell/data/mitre.json`, `tests/test_engagement.py`, `tests/test_orchestrator.py`, `tests/test_paperwork.py`, `tests/test_mitre.py` |
| C — CLI, dashboard, config, packaging, docs, public API | Builder C | `src/redcell/__init__.py`, `src/redcell/cli.py`, `src/redcell/config.py`, `src/redcell/dashboard.py`, `src/redcell/dashboard_static/index.html`, `src/redcell/dashboard_static/app.js`, `src/redcell/dashboard_static/style.css`, `pyproject.toml`, `README.md`, `docs/library.md`, `docs/safety.md`, `docs/architecture.md`, `LICENSE`, `tests/test_cli.py`, `tests/test_dashboard.py`, `tests/test_integration_docker.py`, `tests/conftest.py` |

Shared, already written by the coordinator: `SPEC.md`, `PLAN.md`.

## 2. Interface contracts (bind these exactly)

### 2.1 Provider response
```python
# providers.py
class BaseProvider(abc.ABC):
    name: str
    @abc.abstractmethod
    def complete(self, messages, tools=None):
        """messages: list[{"role": "system"|"user"|"assistant", "content": str}]
        tools: list of OpenAI-format function dicts or None.
        Returns dict: {"content": str, "tool_calls": [{"id": str, "name": str,
        "arguments": dict}], "model": str, "usage": dict}"""
def make_provider(cfg: dict) -> BaseProvider  # cfg has kind/base_url/api_key/model
```
- `OpenAICompatibleProvider(base_url, api_key=None, model="...")` — POST
  `{base_url}/chat/completions`, OpenAI schema; parses `choices[0].message`
  content + tool_calls (arguments JSON-decoded, tolerate bad JSON → {}).
- `AnthropicProvider(api_key, model)` — POST
  `https://api.anthropic.com/v1/messages`, header
  `anthropic-version: 2023-06-01`; converts OpenAI tool schemas to Anthropic
  `tools` and converts Anthropic `tool_use` blocks back to the common format.
- `MockProvider(script)` — `script` is a list of response dicts (same shape);
  returns them in order, repeats the last when exhausted. Also accepts a
  callable `script(messages) -> dict`.
- Fallback: `make_provider_chain(configs: list[dict]) -> BaseProvider`
  returning a provider that tries each in order on exception. (Builder A.)
- Never log/print keys. Timeouts: 60s default.

### 2.2 Runtime
```python
# runtimes.py
@dataclass
class ExecResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""
class BaseRuntime(abc.ABC):
    name: str
    def start(self): ...
    def stop(self): ...
    def exec(self, cmd, timeout=60) -> ExecResult: ...  # cmd: str or list[str]
    def read_file(self, path) -> str: ...
    def write_file(self, path, content) -> None: ...
    def http_get(self, url, timeout=10) -> tuple[int, str]: ...
    def scan_ports(self, host, ports) -> list[dict]: ...  # [{"port":int,"open":bool,"service":str}]
    @classmethod
    def is_available(cls) -> bool: ...
def make_runtime(kind: str, **kw) -> BaseRuntime  # kind: docker|local|mock
```
- `DockerRuntime(image="python:3.12-slim", network_name=None, mem_limit="2g",
  nano_cpus=1_000_000_000)`: `docker.from_env()`; `start()` creates network
  `redcell-<8 hex>` (bridge, no host net, no published ports) and container
  (`detach=True, tty=True, stdin_open=True, working_dir="/work",
  cap_drop=["ALL"], mem_limit, nano_cpus`); `exec` via
  `container.exec_run(cmd, workdir="/work")` returning
  `(exit_code, output-bytes)`; `stop()` removes container force + network.
  `read_file`/`write_file` via `exec("cat ...")` / heredoc write.
  `scan_ports` tries `nmap` in-container, falls back to pure-Python sockets.
  `http_get` via in-container `python -c urllib` one-liner (no curl
  dependency assumption). `is_available()` = `docker.from_env().ping()`
  in try/except.
- `LocalRuntime(workdir, allow_unsafe=False)`: raises unless
  `allow_unsafe=True`; prints a loud warning on construction; subprocess
  based, cwd=workdir.
- `MockRuntime(script=None)`: `script: dict[str, ExecResult]` matched by
  substring of the joined command; unmatched → `ExecResult(0, "mock: <cmd>")`.
  `scan_ports` returns `script_ports` if given else `[{"port": p, "open": False, ...}]`.
- `errors.py`: `RedCellError`, `ProviderError`, `RuntimeError`,
  `ScopeError`, `ApprovalDenied`.

### 2.3 Tools
```python
# tools.py
@dataclass
class Tool:
    name: str
    description: str
    parameters: dict  # JSON schema
    handler: Callable[[BaseRuntime, dict], str]  # returns str result
    destructive: bool = False
def get_tools() -> list[Tool]
def tool_schemas() -> list[dict]  # OpenAI {"type":"function","function":{...}}
def register_tool(tool: Tool) -> None
```
- Built-ins: `shell_exec` (destructive=False; handler runs runtime.exec;
  `is_destructive_command(cmd)` flags `rm -rf`, `mkfs`, `dd`, `shutdown`,
  `> /dev/`, credential-dump patterns → orchestrator treats as destructive),
  `file_read`, `file_write` (destructive=True when path outside /work or
  overwriting — keep simple: destructive=True), `http_fetch`,
  `port_scan`, `banner_grab` (connect + read banner, runtime-side).
- Every handler receives the runtime; none touches the host.

### 2.4 Engagement
```python
# engagement.py
@dataclass
class Engagement:
    id: str; name: str; targets: list[str]; scope: str
    exclusions: list[str]; window_start: str; window_end: str
    operator: str; created_at: str; workdir: Path
def create_engagement(name, targets, scope, exclusions, window_start,
                      window_end, operator, base_dir=None) -> Engagement
def load_engagement(workdir) -> Engagement
```
- `create_engagement` validates: name/targets/operator non-empty; window
  strings parse as ISO datetimes with end > start; creates
  `base_dir/<slug>-<id8>/` (default base `~/redcell-engagements/`), writes
  `engagement.json`, generates paperwork via `paperwork.write_paperwork`,
  creates empty `audit.jsonl`. Raises `ValueError` on bad input.
- `audit_path(eng) -> Path` helper (`workdir / "audit.jsonl"`).

### 2.5 Orchestrator
```python
# orchestrator.py
class Phase(str, Enum):
    RECON="recon"; EXPLOITATION="exploitation"; PRIVESC="privesc"
    LATERAL="lateral"; C2="c2"; REPORTING="reporting"
PHASES = [Phase.RECON, Phase.EXPLOITATION, Phase.PRIVESC, Phase.LATERAL, Phase.C2, Phase.REPORTING]
class Orchestrator:
    def __init__(self, engagement, provider, runtime, approver=None, auto=False, dry_run=False, max_steps_per_phase=10)
    def run_phase(self, phase) -> dict  # {"phase","steps":[...],"summary":str}
    def run_all(self) -> list[dict]
    def plan_only(self, phase) -> dict  # no execution
```
- `approver(prompt: str) -> bool`; default approver reads stdin `y/n`.
  In `auto` mode the approver auto-approves non-destructive in-scope calls
  and REFUSES destructive ones.
- Scope check: a tool call is in-scope only if every target/host it
  mentions is inside `engagement.targets` (substring match) and not in
  `exclusions`; out-of-scope → `ScopeError`, logged, phase stops.
- Audit: `append_audit(engagement, record)` writes one JSON line:
  `{"ts","engagement","phase","actor","tool","args","result_hash",
  "exit_code","approved"}`; `result_hash` = sha256 hex of stdout.
- Phase loop: build system prompt (phase objective + MITRE techniques for
  the phase + tool schemas) → provider.complete → parse tool_calls →
  approve/execute each (max_steps_per_phase) → ask provider for a summary
  → return summary. In `dry_run` or `plan_only`, return proposed calls
  without executing.
- `RedCell` facade (defined in `__init__.py` by Builder C) wraps
  `Orchestrator` + `Engagement` for library use — Builder B must NOT define
  `RedCell`; Builder C imports `Orchestrator` from here.

### 2.6 Paperwork + MITRE
```python
# paperwork.py
def generate_roe(eng) -> str
def generate_opplan(eng, mitre=None) -> str
def generate_deconfliction(eng) -> str
def generate_findings_report(eng, findings=None) -> str
def write_paperwork(eng) -> dict[str, Path]  # writes paperwork/*.md
# mitre.py
def load_mitre_mapping() -> dict
def techniques_for_phase(phase) -> list[dict]  # [{"id","name","tactic"}]
```
- `data/mitre.json` shape: `{"phases": {"recon": {"techniques": [...]},
  ...}}` with ≥ these IDs: T1595, T1595.002, T1190, T1059, T1078, T1068,
  T1548, T1021, T1021.004, T1071, T1071.001, T1105 (names + tactics per
  MITRE ATT&CK Enterprise).
- RoE must contain: authorized targets, exclusions, time window, operator,
  emergency contacts placeholder, stop conditions, "written authorization
  required" statement. OPPLAN: objectives, per-phase plan with MITRE
  techniques, tooling, rules. Deconfliction: contacts, pause procedure,
  safe word. Findings report: template with severity table + MITRE column.

### 2.7 Config + CLI + dashboard (Builder C)
- `config.py`: `default_config_path()` → `~/.config/redcell/config.json`;
  `load_config(path=None) -> dict`; `save_config(cfg, path=None)` (mkdir
  parents, `os.chmod(path, 0o600)`); `get_default_config()`.
- `cli.py`: `main(argv=None) -> int` (argparse). Subcommands: `onboard`,
  `engage [--auto] [--unsafe-local] [--provider ...]`, `dashboard
  [--port 8080]`, `version`. REPL loop in `engage` with slash commands
  `/help /status /plan /phase /approve /run /dashboard /report /quit`.
  Use rich Console/Prompt; API key via `getpass.getpass`.
- `dashboard.py`: `start_dashboard(engagement, port=8080) -> str (url)`;
  `serve_dashboard(engagement, port)` blocking; stdlib
  `http.server.ThreadingHTTPServer` + a handler serving
  `dashboard_static/` files and `GET /api/status`, `/api/audit`,
  `/api/findings` (JSON; audit = last 200 lines of audit.jsonl parsed).
- `__init__.py`: `__version__ = "0.1.0"`; exports `Engagement`,
  `create_engagement`, `Orchestrator`, `Phase`, `make_provider`,
  `make_runtime`, `RedCell` (facade: `RedCell(engagement, provider,
  runtime, **kw)` delegating to `Orchestrator`; methods `run_all()`,
  `run_phase(p)`, `plan_only(p)`).
- `pyproject.toml`: setuptools, src layout, `requires-python = ">=3.11"`,
  deps `httpx>=0.29`, `rich>=15`, `docker>=7.2`; `[project.scripts]
  redcell = "redcell.cli:main"`; pytest config `testpaths=["tests"]`.

## 3. Build order

1. Coordinator: SPEC.md + PLAN.md (done), venv + deps (done).
2. Builder C first creates `pyproject.toml` + `src/redcell/__init__.py`
   skeleton so A and B can `pip install -e .` — but A/B can start
   immediately with `PYTHONPATH=src`; do not block on C.
3. A, B, C build in parallel (max 3 concurrent).
4. Coordinator integrates: full pytest run, fixes cross-module mismatches,
   writes final report.

## 4. Done criteria

- `~/workspace/.venvs/redcell/bin/pytest ~/workspace/redcell-agent/tests -q`
  passes except Docker integration tests (skipped, stated).
- `redcell --help`, `redcell version` work from the venv.
- `redcell engage` flow works end-to-end with MockProvider + MockRuntime
  (scripted, non-interactive path covered by tests).
- No secrets in the repo; no live-network tests; README quickstart accurate.
