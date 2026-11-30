"""Engagement paperwork generation for RedCell.

Generates the Rules of Engagement, operations plan, deconfliction sheet and
findings report for an engagement, and writes them to
``<workdir>/paperwork/``. All output is original Markdown written from the
engagement record itself — no templates copied from elsewhere.
"""

from __future__ import annotations

from pathlib import Path

# Canonical phase order, kept in sync with orchestrator.PHASES.
_PHASE_LABELS = {
    "recon": "Reconnaissance",
    "exploitation": "Exploitation",
    "privesc": "Privilege Escalation",
    "lateral": "Lateral Movement",
    "c2": "Command and Control",
    "reporting": "Reporting",
}

_SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]


def _targets_block(eng) -> str:
    lines = [f"- `{t}`" for t in eng.targets] or ["- *(none listed)*"]
    return "\n".join(lines)


def _exclusions_block(eng) -> str:
    lines = [f"- `{e}`" for e in eng.exclusions] or ["- *(none listed)*"]
    return "\n".join(lines)


def _mitre_mapping(mitre) -> dict:
    """Resolve the MITRE mapping: use the caller's dict, else load the package data."""
    if mitre is not None:
        return mitre
    try:
        from redcell.mitre import load_mitre_mapping

        return load_mitre_mapping()
    except Exception:
        return {"phases": {}}


def _phase_techniques(mapping: dict, phase: str) -> list[dict]:
    entry = mapping.get("phases", {}).get(phase, {})
    if isinstance(entry, dict):
        return entry.get("techniques", [])
    return []


def generate_roe(eng) -> str:
    """Generate the Rules of Engagement (RoE) document for *eng*."""
    return f"""# Rules of Engagement — {eng.name}

**Engagement ID:** `{eng.id}`
**Operator:** {eng.operator}
**Created:** {eng.created_at}
**Workdir:** `{eng.workdir}`

## Authorization

This engagement may proceed **only under written authorization** from the
asset owner. Written authorization is required before any tool runs against
any target listed below, and a copy of that authorization must be kept with
this engagement record. No verbal authorization is sufficient. If written
authorization cannot be produced, the engagement must not start.

## Authorized targets

{_targets_block(eng)}

## Scope

{eng.scope}

## Exclusions

The following are explicitly OUT OF SCOPE and must never be touched,
probed, or tested, even if they appear reachable from an authorized target:

{_exclusions_block(eng)}

## Time window

- **Start:** {eng.window_start}
- **End:** {eng.window_end}

No testing may occur outside this window. All activity must stop at the
window end, even mid-phase.

## Emergency contacts

| Role | Name | Contact |
| ---- | ---- | ------- |
| Asset owner / authorizer | _TBD — fill in before start_ | _TBD_ |
| Operator | {eng.operator} | _TBD_ |
| Incident response / SOC | _TBD — fill in before start_ | _TBD_ |

## Stop conditions

Stop ALL activity immediately if any of the following occurs:

- The written authorization is withdrawn or expires.
- Activity touches a system outside the authorized targets or an exclusion.
- A target system shows signs of real service degradation or data loss.
- The operator, the asset owner, or the SOC requests a stop (see the
  deconfliction sheet for the pause procedure and safe word).
- The engagement time window ends.

## Rules

- All execution happens inside the isolated sandbox runtime only; nothing
  runs on the operator host.
- Destructive actions always require explicit operator approval, even in
  automatic mode.
- Every action is recorded in the audit trail (`audit.jsonl`).
- No weaponized exploits for named CVEs are used; only general techniques
  against authorized lab targets.
"""


def generate_opplan(eng, mitre=None) -> str:
    """Generate the operations plan for *eng*, with per-phase MITRE techniques."""
    mapping = _mitre_mapping(mitre)
    phase_sections = []
    for key, label in _PHASE_LABELS.items():
        techniques = _phase_techniques(mapping, key)
        if techniques:
            tech_lines = "\n".join(
                f"  - `{t['id']}` {t['name']} ({t['tactic']})" for t in techniques
            )
        else:
            tech_lines = "  - *(no MITRE techniques mapped for this phase)*"
        phase_sections.append(
            f"### {label} (`{key}`)\n\nMITRE ATT&CK techniques:\n\n{tech_lines}\n"
        )
    phases_md = "\n".join(phase_sections)

    return f"""# Operations Plan — {eng.name}

**Engagement ID:** `{eng.id}`
**Operator:** {eng.operator}
**Window:** {eng.window_start} → {eng.window_end}

## Objectives

{eng.scope}

Authorized targets:

{_targets_block(eng)}

## Per-phase plan

{phases_md}
## Tooling

- Shell execution inside the sandbox runtime (`shell_exec`)
- File read / write inside the sandbox (`file_read`, `file_write`)
- HTTP fetch through the sandbox (`http_fetch`)
- Port scanning (`port_scan`) and banner grabbing (`banner_grab`)
- Any additional tools registered through the plugin interface

All tooling executes only through the runtime against in-scope targets.

## Rules

- Paperwork (this plan, the RoE, and the deconfliction sheet) is generated
  before anything runs.
- Approval gates apply between phases by default; automatic mode approves
  only non-destructive, in-scope calls.
- Destructive actions always require explicit operator approval.
- Out-of-scope calls are refused and stop the phase.
- Every action is appended to the audit trail (`audit.jsonl`) with a
  result hash, exit code, and approval flag.
- Stop immediately on any RoE stop condition.
"""


def generate_deconfliction(eng) -> str:
    """Generate the deconfliction sheet for *eng*."""
    return f"""# Deconfliction Sheet — {eng.name}

**Engagement ID:** `{eng.id}`
**Operator:** {eng.operator}
**Window:** {eng.window_start} → {eng.window_end}

## Contacts

| Role | Name | Contact |
| ---- | ---- | ------- |
| Operator | {eng.operator} | _TBD_ |
| Asset owner / authorizer | _TBD — fill in before start_ | _TBD_ |
| SOC / blue team | _TBD — fill in before start_ | _TBD_ |
| NOC / on-call | _TBD — fill in before start_ | _TBD_ |

## Pause procedure

1. The operator (or anyone on the contact list) calls or messages the
   operator with the safe word below.
2. The operator halts the agent immediately — no further tool calls are
   executed, including in-flight phases.
3. The operator confirms the pause in writing to the asset owner and SOC.
4. Work resumes only after the asset owner confirms in writing that the
   pause is lifted.

## Safe word

**Safe word:** `REDCELL-HOLD`

Anyone who says or writes the safe word stops the engagement immediately,
no questions asked, until the pause is formally lifted.

## Authorized targets (quick reference)

{_targets_block(eng)}

## Exclusions (quick reference)

{_exclusions_block(eng)}
"""


def generate_findings_report(eng, findings=None) -> str:
    """Generate the findings report template for *eng*.

    *findings* is an optional list of dicts with keys ``title``,
    ``severity``, ``description``, ``mitre`` (technique id) and
    ``recommendation``.
    """
    findings = list(findings or [])
    severity_rows = "\n".join(
        f"| {sev} | {sum(1 for f in findings if f.get('severity') == sev)} |"
        for sev in _SEVERITIES
    )
    if findings:
        detail_rows = "\n".join(
            "| {title} | {severity} | {mitre} | {recommendation} |".format(
                title=f.get("title", ""),
                severity=f.get("severity", ""),
                mitre=f.get("mitre", ""),
                recommendation=f.get("recommendation", ""),
            )
            for f in findings
        )
        details = f"""## Findings

| Title | Severity | MITRE | Recommendation |
| ----- | -------- | ----- | -------------- |
{detail_rows}

"""
        descriptions = "\n".join(
            f"### {f.get('title', 'Untitled')}\n\n"
            f"**Severity:** {f.get('severity', '')}  \n"
            f"**MITRE:** `{f.get('mitre', '')}`\n\n"
            f"{f.get('description', '')}\n"
            for f in findings
        )
    else:
        details = """## Findings

_No findings recorded yet. Add one row per finding below._

| Title | Severity | MITRE | Recommendation |
| ----- | -------- | ----- | -------------- |
| _example: Open service on lab host_ | Low | `T1595` | _Restrict the service to authorized hosts._ |

"""
        descriptions = ""

    return f"""# Findings Report — {eng.name}

**Engagement ID:** `{eng.id}`
**Operator:** {eng.operator}
**Window:** {eng.window_start} → {eng.window_end}

## Summary by severity

| Severity | Count |
| -------- | ----- |
{severity_rows}

## Severity definitions

- **Critical** — immediate, exploitable impact on an authorized target.
- **High** — exploitable with meaningful impact; fix promptly.
- **Medium** — exploitable under conditions or with limited impact.
- **Low** — minor issue or hardening opportunity.
- **Informational** — observation, no direct security impact.

{details}{descriptions}## MITRE coverage

Techniques exercised during this engagement are listed per finding in the
MITRE column above. The full phase-to-technique mapping lives in
`data/mitre.json` and is summarized in the operations plan.
"""


def write_paperwork(eng) -> dict[str, Path]:
    """Write all four paperwork documents under ``<workdir>/paperwork/``.

    Returns a dict mapping document key (``roe``, ``opplan``,
    ``deconfliction``, ``findings``) to the written :class:`Path`.
    """
    directory = Path(eng.workdir) / "paperwork"
    directory.mkdir(parents=True, exist_ok=True)
    documents = {
        "roe": ("roe.md", generate_roe(eng)),
        "opplan": ("opplan.md", generate_opplan(eng)),
        "deconfliction": ("deconfliction.md", generate_deconfliction(eng)),
        "findings": ("findings.md", generate_findings_report(eng)),
    }
    written: dict[str, Path] = {}
    for key, (filename, content) in documents.items():
        path = directory / filename
        path.write_text(content, encoding="utf-8")
        written[key] = path
    return written
