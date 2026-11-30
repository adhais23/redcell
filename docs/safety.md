# Safety — authorized use only

RedCell is a red-team framework for **authorized engagements only**. If you
do not have written authorization for a target, do not point RedCell at it.

## Rules

1. **Written authorization required.** Before any engagement, hold written
   authorization from the asset owner covering the targets, the time window,
   and the techniques in scope. RedCell generates Rules of Engagement
   paperwork first and refuses to execute without an engagement — but the
   paperwork is a record of *your* authorization, not a substitute for it.
2. **Sandbox-only execution.** All target commands run inside the isolated
   Docker runtime (own bridge network, no host network, no published ports,
   dropped capabilities). Nothing runs on the host. `LocalRuntime` is
   disabled by default and requires an explicit `--unsafe-local` flag plus a
   loud warning; use it only against a local lab target you own.
3. **Destructive actions always need explicit operator approval**, even in
   `--auto` mode. `--auto` may proceed within the approved scope for
   non-destructive actions only.
4. **Stay in scope.** The orchestrator validates every tool call against the
   engagement targets and exclusions; out-of-scope calls are refused and
   logged. Scope is a safety boundary, not a suggestion — keep targets and
   exclusions accurate.
5. **Dry-run first.** Use `/plan` (or `plan_only`) to review the proposed
   plan before anything executes.
6. **Audit everything.** Every action is appended to `audit.jsonl` with
   timestamp, phase, tool, arguments, result hash, exit code, and approval
   flag. Keep engagement workdirs; do not edit the audit trail.
7. **No weaponized exploits.** RedCell ships no exploit payloads for named
   CVEs. It proposes general techniques and operator-defined steps against
   authorized lab targets.
8. **No secrets in engagements.** Never put credentials, API keys, or tokens
   in engagement fields, scope text, or findings. Provider keys live in
   `~/.config/redcell/config.json` (mode 0600) or environment variables.

## Bug bounties — not supported

Pointing RedCell at bug-bounty program assets would violate most programs'
rules: many programs ban AI-assisted/automated discovery, forbid
out-of-scope or automated scanning, and treat autonomous tooling as a scope
violation. **Bounty hunting with RedCell is not supported.** The operator's
own bounty work is human-led and stays human-led — use RedCell only for
engagements you are explicitly authorized to run, on assets you own or are
contracted to test.

## If something goes wrong

Stop the engagement (`/quit` in the REPL, or Ctrl-C on the dashboard),
preserve the workdir and `audit.jsonl`, notify the authorizing contact
listed in the deconfliction paperwork, and do not delete evidence.
