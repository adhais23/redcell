# RedCell

Autonomous red-team engagement framework — **authorized use only**.

RedCell runs a phase machine (recon → exploitation → privilege escalation →
lateral movement → command & control → reporting) against assets you own or
hold **written authorization** for. Every engagement generates its paperwork
(Rules of Engagement, OPPLAN, deconfliction, findings) *before* anything
executes, every action is written to a JSONL audit trail, and all target
commands run inside an isolated Docker sandbox by default. Destructive
actions always need explicit operator approval, even in `--auto` mode.

This is original, from-scratch work. It is not a copy of any existing tool,
and it ships no weaponized exploits for named CVEs.

See [docs/safety.md](docs/safety.md) before you run anything.

## Requirements

- Python 3.11+
- Docker (Engine on Linux, Docker Desktop on macOS/Windows) — for the
  default sandbox runtime
- A model provider: local Ollama (free, no key) is the recommended default,
  or any OpenAI-compatible endpoint, or Anthropic

## Quickstart

### Linux

```bash
# 1. Install Docker Engine: https://docs.docker.com/engine/install/
#    (verify with: docker run hello-world)
# 2. Install Ollama (free, local): https://ollama.com/download
#    then pull a model: ollama pull llama3.1

python3 -m venv ~/.venvs/redcell
source ~/.venvs/redcell/bin/activate
pip install -e .
redcell onboard        # provider: openai-compatible, base URL http://localhost:11434/v1, model llama3.1
redcell engage         # answer the prompts, then use the REPL (/help, /plan, /run, /quit)
```

### macOS

```bash
# 1. Install Docker Desktop: https://docs.docker.com/desktop/install/mac-install/
# 2. Install Ollama: https://ollama.com/download (or: brew install ollama)
#    then: ollama pull llama3.1

python3 -m venv ~/.venvs/redcell
source ~/.venvs/redcell/bin/activate
pip install -e .
redcell onboard
redcell engage
```

### Windows

```powershell
# 1. Install Docker Desktop: https://docs.docker.com/desktop/install/windows-install/
# 2. Install Ollama: https://ollama.com/download
#    then in a terminal: ollama pull llama3.1

py -m venv %USERPROFILE%\.venvs\redcell
%USERPROFILE%\.venvs\redcell\Scripts\activate
pip install -e .
redcell onboard
redcell engage
```

## First engagement (local lab target only)

Never point RedCell at a public target. For a first run, stand up a fixture
service on your own machine and target that:

```bash
# Terminal 1: a tiny local fixture service (your own lab target)
python3 -m http.server 8000 --bind 127.0.0.1
```

```text
# Terminal 2:
redcell engage
# Engagement name: lab-first-run
# Targets: 127.0.0.1:8000
# Scope: Local lab fixture service only
# Exclusions: (blank)
# Window start/end: today's ISO times
# Operator: your name
redcell> /plan     # dry-run plan, nothing executes
redcell> /run      # runs the recon phase (approval gates apply)
redcell> /status
redcell> /quit
```

Engagements live under `~/redcell-engagements/<slug>-<id>/` with
`engagement.json`, `audit.jsonl`, and `paperwork/` (roe.md, opplan.md,
deconfliction.md, findings.md).

## CLI

```bash
redcell --help
redcell version
redcell onboard              # interactive provider setup (~/.config/redcell/config.json, mode 0600)
redcell engage [--auto] [--unsafe-local]
redcell dashboard [--port 8080]
```

REPL slash commands: `/help /status /plan /phase /approve /run /dashboard
/report /quit`. `--auto` auto-approves non-destructive in-scope actions
only — destructive actions still need `/approve` (or an inline `y`).
`--unsafe-local` runs commands on the host instead of the sandbox, with a
loud warning; lab use only.

## Library usage

```python
from redcell import Engagement, RedCell, create_engagement, make_provider, make_runtime

eng = create_engagement(
    name="lab-run", targets=["127.0.0.1:8000"], scope="Local lab only",
    exclusions=[], window_start="2026-11-30T14:00:00", window_end="2026-11-30T16:00:00",
    operator="operator",
)
provider = make_provider({"kind": "openai-compatible",
                          "base_url": "http://localhost:11434/v1",
                          "api_key": "", "model": "llama3.1"})
runtime = make_runtime("docker", image="python:3.12-slim")
cell = RedCell(eng, provider, runtime)
cell.plan_only("recon")   # dry-run, no execution
cell.run_all()            # runs every phase, approval gates apply
```

Full API walkthrough: [docs/library.md](docs/library.md).
Swap points (new providers / runtimes): [docs/architecture.md](docs/architecture.md).

## Dashboard

```bash
redcell dashboard --port 8080
# open http://127.0.0.1:8080
```

Plain HTML/CSS/JS (no frameworks, no CDN). Shows engagement status, current
phase, the action log from `audit.jsonl`, findings, and MITRE coverage.
Binds 127.0.0.1 only. API: `GET /api/status`, `GET /api/audit`,
`GET /api/findings`.

## Honest limitations

- Docker containers cannot be tested on hosts without a Docker daemon; the
  Docker integration test is skipped there (and on this build VM, which has
  no Docker daemon). The sandbox path is verified by code review plus a
  `MockRuntime`.
- RedCell needs a model provider to propose steps; with no provider
  configured, only dry-run planning and the mock provider work.
- Prices, scores, and "findings" are only as good as the authorized lab
  target and the operator's review — RedCell proposes, the operator decides.

## Safety

Authorized use only. Written authorization is required before any
engagement, execution is sandbox-only, and destructive actions always need
explicit approval. Full statement: [docs/safety.md](docs/safety.md).
