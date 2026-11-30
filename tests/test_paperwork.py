"""Tests for redcell.paperwork."""

from pathlib import Path

from redcell.engagement import create_engagement
from redcell.paperwork import (
    generate_deconfliction,
    generate_findings_report,
    generate_opplan,
    generate_roe,
    write_paperwork,
)

WINDOW = ("2026-12-01T09:00:00+07:00", "2026-12-01T17:00:00+07:00")


def _eng(tmp_path):
    return create_engagement(
        name="Lab Test",
        targets=["10.0.0.5", "lab.local"],
        scope="Test the lab web service.",
        exclusions=["10.0.0.99"],
        window_start=WINDOW[0],
        window_end=WINDOW[1],
        operator="alesha",
        base_dir=tmp_path,
    )


def test_roe_contains_required_sections(tmp_path):
    eng = _eng(tmp_path)
    roe = generate_roe(eng)
    assert "10.0.0.5" in roe and "lab.local" in roe  # authorized targets
    assert "10.0.0.99" in roe  # exclusions
    assert WINDOW[0] in roe and WINDOW[1] in roe  # time window
    assert "alesha" in roe  # operator
    assert "written authorization" in roe.lower()
    assert "stop conditions" in roe.lower()
    assert "emergency contacts" in roe.lower()


def test_opplan_contains_phases_and_mitre(tmp_path):
    eng = _eng(tmp_path)
    opplan = generate_opplan(eng)
    assert "Objectives" in opplan
    for label in ("Reconnaissance", "Exploitation", "Privilege Escalation",
                  "Lateral Movement", "Command and Control", "Reporting"):
        assert label in opplan
    for tid in ("T1595", "T1190", "T1068", "T1021", "T1071", "T1105"):
        assert tid in opplan
    assert "Tooling" in opplan
    assert "Rules" in opplan


def test_deconfliction_contains_contacts_pause_safeword(tmp_path):
    eng = _eng(tmp_path)
    doc = generate_deconfliction(eng)
    assert "Contacts" in doc
    assert "Pause procedure" in doc
    assert "Safe word" in doc
    assert "REDCELL-HOLD" in doc
    assert "alesha" in doc


def test_findings_report_template(tmp_path):
    eng = _eng(tmp_path)
    report = generate_findings_report(eng)
    for sev in ("Critical", "High", "Medium", "Low", "Informational"):
        assert sev in report
    assert "MITRE" in report
    # Severity table present
    assert "| Severity | Count |" in report


def test_findings_report_with_findings(tmp_path):
    eng = _eng(tmp_path)
    report = generate_findings_report(
        eng,
        findings=[
            {
                "title": "Open telnet on lab host",
                "severity": "High",
                "description": "Telnet accepts connections.",
                "mitre": "T1595",
                "recommendation": "Disable telnet.",
            }
        ],
    )
    assert "Open telnet on lab host" in report
    assert "T1595" in report
    assert "Disable telnet." in report
    assert "| High | 1 |" in report


def test_write_paperwork_creates_all_four_files(tmp_path):
    eng = _eng(tmp_path)
    written = write_paperwork(eng)
    assert set(written) == {"roe", "opplan", "deconfliction", "findings"}
    for key, path in written.items():
        assert isinstance(path, Path)
        assert path.is_file()
        assert path.read_text().strip() != ""
    assert (eng.workdir / "paperwork" / "roe.md").is_file()
