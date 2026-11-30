# Architecture

## Module map

```
src/redcell/
├── __init__.py        public API: Engagement, RedCell, create_engagement,
│                      make_provider, make_runtime, __version__
├── cli.py             `redcell` entry point (rich REPL: /help /status /plan
│                      /phase /approve /run /dashboard /report /quit)
├── config.py          ~/.config/redcell/config.json (mode 0600)
├── dashboard.py       stdlib ThreadingHTTPServer dashboard + JSON API
├── dashboard_static/  plain HTML/CSS/JS SPA (no frameworks, no CDN)
├── providers.py       BaseProvider, OpenAICompatibleProvider,
│                      AnthropicProvider, MockProvider, make_provider
├── runtimes.py        BaseRuntime, DockerRuntime, LocalRuntime,
│                      MockRuntime, make_runtime
├── tools.py           Tool dataclass, built-ins, register_tool plugin API
├── engagement.py      Engagement dataclass, create/load_engagement
├── orchestrator.py    Phase enum, Orchestrator phase machine, audit trail
├── paperwork.py       RoE / OPPLAN / deconfliction / findings generation
├── mitre.py           MITRE mapping loader + per-phase technique lookup
├── errors.py          RedCellError, ProviderError, RuntimeError,
│                      ScopeError, ApprovalDenied
└── data/mitre.json    editable MITRE ATT&CK technique mapping
```

Flow: `redcell engage` → `create_engagement` (paperwork first) →
`Orchestrator` (phase machine) → provider proposes tool calls → scope check
→ approver gate → tools execute through the runtime → every action appended
to `audit.jsonl`. The dashboard reads the same `audit.jsonl` + `findings.md`.

## Swap points

### Adding a new provider

Subclass `BaseProvider`, implement `complete(messages, tools=None)` returning
`{"content": str, "tool_calls": [{"id", "name", "arguments": dict}], "model": str, "usage": dict}`,
then register it in `providers.make_provider`:

```python
from redcell.providers import BaseProvider

class MyProvider(BaseProvider):
    name = "my-provider"

    def __init__(self, api_key, model="my-model"):
        self.api_key = api_key
        self.model = model

    def complete(self, messages, tools=None):
        # Call your backend; convert its reply into the common dict shape.
        return {"content": "...", "tool_calls": [], "model": self.model, "usage": {}}
```

In `make_provider`, add a branch:

```python
def make_provider(cfg):
    kind = cfg.get("kind")
    if kind == "my-provider":
        return MyProvider(api_key=cfg.get("api_key", ""), model=cfg.get("model", "my-model"))
    ...
```

Provider config lives in `~/.config/redcell/config.json` under `providers`
(a list, so a fallback chain can be configured). Never log or print API keys.

### Adding a new runtime

Subclass `BaseRuntime`, implement `start`, `stop`, `exec`, `read_file`,
`write_file`, `http_get`, `scan_ports`, and classmethod `is_available`,
then register it in `runtimes.make_runtime`:

```python
from redcell.runtimes import BaseRuntime, ExecResult

class MyRuntime(BaseRuntime):
    name = "my-runtime"

    def start(self): ...
    def stop(self): ...
    def exec(self, cmd, timeout=60):
        return ExecResult(exit_code=0, stdout="...", stderr="")

    @classmethod
    def is_available(cls):
        return True  # probe whatever your runtime needs
```

In `make_runtime`, add a branch:

```python
def make_runtime(kind, **kw):
    if kind == "my-runtime":
        return MyRuntime(**kw)
    ...
```

Rules for runtimes: never execute on the host unless the runtime is
explicitly the unsafe-local one (constructed only with `allow_unsafe=True`
behind the `--unsafe-local` flag); keep the sandbox network-isolated with no
published ports; `stop()` must clean up everything `start()` created.

## Audit-trail format

One JSON object per line in `<workdir>/audit.jsonl`:

```json
{"ts": "2026-11-30T14:00:00", "engagement": "<id>", "phase": "recon",
 "actor": "agent", "tool": "port_scan",
 "args": {"host": "127.0.0.1", "ports": [8000]},
 "result_hash": "<sha256 hex of stdout>", "exit_code": 0, "approved": true}
```

The dashboard's `GET /api/audit` returns the last 200 lines, parsed.
