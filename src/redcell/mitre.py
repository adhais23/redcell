"""MITRE ATT&CK mapping for RedCell phases.

Loads the editable ``data/mitre.json`` file shipped with the package and
exposes per-phase technique lookups. Technique names and tactics follow
MITRE ATT&CK Enterprise.
"""

from __future__ import annotations

import json
from pathlib import Path

_MITRE_PATH = Path(__file__).parent / "data" / "mitre.json"


def _load_raw() -> dict:
    """Read the mapping JSON from disk (Path first, importlib.resources fallback)."""
    if _MITRE_PATH.is_file():
        with _MITRE_PATH.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    # Fallback for installs where the data file is packaged elsewhere.
    import importlib.resources as resources

    data = resources.files("redcell").joinpath("data/mitre.json").read_text(
        encoding="utf-8"
    )
    return json.loads(data)


def load_mitre_mapping() -> dict:
    """Return the full MITRE mapping dict: ``{"phases": {phase: {"techniques": [...]}}}``.

    Each technique is a dict ``{"id", "name", "tactic"}``.
    """
    mapping = _load_raw()
    if not isinstance(mapping, dict) or "phases" not in mapping:
        raise ValueError("mitre.json is malformed: expected a 'phases' key")
    return mapping


def _phase_key(phase) -> str:
    """Normalise a Phase enum member or string to the JSON phase key."""
    value = getattr(phase, "value", phase)
    return str(value).lower()


def techniques_for_phase(phase) -> list[dict]:
    """Return the techniques for *phase* (a Phase enum member or its str value).

    Returns a list of ``{"id", "name", "tactic"}`` dicts; an empty list for
    phases with no mapped techniques (e.g. ``reporting``).
    """
    mapping = load_mitre_mapping()
    entry = mapping.get("phases", {}).get(_phase_key(phase), {})
    techniques = entry.get("techniques", []) if isinstance(entry, dict) else []
    return [dict(t) for t in techniques]
