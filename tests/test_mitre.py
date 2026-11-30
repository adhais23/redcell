"""Tests for redcell.mitre."""

from redcell.mitre import load_mitre_mapping, techniques_for_phase
from redcell.orchestrator import Phase

REQUIRED_IDS = {
    "T1595",
    "T1595.002",
    "T1190",
    "T1059",
    "T1078",
    "T1068",
    "T1548",
    "T1021",
    "T1021.004",
    "T1071",
    "T1071.001",
    "T1105",
}

EXPECTED_NAMES = {
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1595.002": ("Vulnerability Scanning", "Reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1078": ("Valid Accounts", "Persistence"),
    "T1068": ("Privilege Escalation", "Privilege Escalation"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1071.001": ("Web Protocols", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
}


def test_mapping_loads_with_phases():
    mapping = load_mitre_mapping()
    assert isinstance(mapping, dict)
    assert "phases" in mapping
    assert set(mapping["phases"]) >= {"recon", "exploitation", "privesc", "lateral", "c2"}


def test_every_mapped_phase_has_techniques():
    mapping = load_mitre_mapping()
    for phase, entry in mapping["phases"].items():
        assert entry["techniques"], f"phase {phase} has no techniques"
        for tech in entry["techniques"]:
            assert set(tech) >= {"id", "name", "tactic"}


def test_all_required_ids_present_with_correct_names():
    mapping = load_mitre_mapping()
    by_id = {}
    for entry in mapping["phases"].values():
        for tech in entry["techniques"]:
            by_id[tech["id"]] = tech
    assert REQUIRED_IDS <= set(by_id)
    for tid, (name, tactic) in EXPECTED_NAMES.items():
        assert by_id[tid]["name"] == name, tid
        assert by_id[tid]["tactic"] == tactic, tid


def test_techniques_for_phase_returns_correct_lists():
    recon = techniques_for_phase(Phase.RECON)
    assert {t["id"] for t in recon} == {"T1595", "T1595.002"}
    assert {t["id"] for t in techniques_for_phase("exploitation")} >= {
        "T1190", "T1059", "T1078",
    }
    assert {t["id"] for t in techniques_for_phase(Phase.PRIVESC)} == {
        "T1068", "T1548",
    }
    assert {t["id"] for t in techniques_for_phase("lateral")} == {
        "T1021", "T1021.004",
    }
    assert {t["id"] for t in techniques_for_phase(Phase.C2)} == {
        "T1071", "T1071.001", "T1105",
    }
    # Reporting has no MITRE techniques mapped.
    assert techniques_for_phase("reporting") == []
