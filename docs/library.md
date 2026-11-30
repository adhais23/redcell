# RedCell library API

The public API lives in `redcell/__init__.py`:

```python
from redcell import Engagement, RedCell, create_engagement, make_provider, make_runtime
```

- `create_engagement(name, targets, scope, exclusions, window_start, window_end, operator, base_dir=None)` — validates the inputs, creates the workdir, generates all paperwork **first**, writes `engagement.json`, and initializes an empty `audit.jsonl`. Raises `ValueError` on bad input.
- `Engagement` — dataclass: `id, name, targets, scope, exclusions, window_start, window_end, operator, created_at, workdir`.
- `make_provider(cfg)` — builds a provider from a config dict (`kind`, `base_url`, `api_key`, `model`). Kinds: `openai-compatible`, `anthropic`, `mock`.
- `make_runtime(kind, **kw)` — builds a runtime. Kinds: `docker`, `local` (requires `allow_unsafe=True`), `mock`.
- `RedCell(engagement, provider, runtime, **kw)` — facade over the orchestrator. `kw` is forwarded to `Orchestrator` (e.g. `auto=`, `dry_run=`, `approver=`).
  - `run_all()` — run every phase in order, returns a list of phase summaries.
  - `run_phase(phase)` — run one phase (`"recon"`, `"exploitation"`, `"privesc"`, `"lateral"`, `"c2"`, `"reporting"`), returns its summary dict.
  - `plan_only(phase)` — dry-run: return the proposed plan without executing anything.

## Scripted example (mock provider + mock runtime)

Use this for tests and for trying the API with no model and no Docker:

```python
from redcell import RedCell, create_engagement, make_provider, make_runtime

eng = create_engagement(
    name="scripted-lab",
    targets=["127.0.0.1:8000"],
    scope="Local lab fixture only",
    exclusions=[],
    window_start="2026-11-30T14:00:00",
    window_end="2026-11-30T16:00:00",
    operator="operator",
)

# Scripted replies: the mock provider returns these in order.
provider = make_provider({"kind": "mock", "script": [
    {"content": "Scan the target.", "tool_calls": [
        {"id": "1", "name": "port_scan", "arguments": {"host": "127.0.0.1", "ports": [8000]}}],
     "model": "mock", "usage": {}},
    {"content": "Recon complete: port 8000 open.", "tool_calls": [], "model": "mock", "usage": {}},
]})

runtime = make_runtime("mock")
cell = RedCell(eng, provider, runtime, approver=lambda prompt: True)

print(cell.plan_only("recon"))  # dry-run, nothing executes
print(cell.run_phase("recon"))  # executes against the mock runtime only
print(cell.run_all())           # remaining phases in order
```

## Ollama example (local model, no key)

```python
from redcell import RedCell, create_engagement, make_provider, make_runtime

eng = create_engagement(
    name="ollama-lab",
    targets=["127.0.0.1:8000"],
    scope="Local lab fixture only",
    exclusions=[],
    window_start="2026-11-30T14:00:00",
    window_end="2026-11-30T16:00:00",
    operator="operator",
)

provider = make_provider({
    "kind": "openai-compatible",
    "base_url": "http://localhost:11434/v1",  # Ollama's OpenAI-compatible endpoint
    "api_key": "",
    "model": "llama3.1",
})
runtime = make_runtime("docker", image="python:3.12-slim")
runtime.start()
try:
    cell = RedCell(eng, provider, runtime)
    cell.run_all()
finally:
    runtime.stop()
```

Notes:

- The provider proposes steps; the orchestrator validates each tool call
  against the engagement scope and exclusions, asks the approver for
  destructive calls and phase transitions, and appends every action to
  `audit.jsonl` in the engagement workdir.
- `approver` is a callable taking a prompt string and returning `bool`.
  In `auto=True` mode the orchestrator auto-approves non-destructive
  in-scope calls and refuses destructive ones; pass an explicit approver
  when you want the operator in the loop.
- Never pass a real API key in code — put it in
  `~/.config/redcell/config.json` (mode 0600) or an environment variable
  and load it with `redcell.config.load_config()`.
