"""Engagement model for RedCell.

An engagement is the authorization boundary for everything the agent does:
named targets, scope, exclusions, a time window, and an operator. Paperwork
is generated before any tool runs, and every action is recorded in the
engagement's ``audit.jsonl``.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from redcell.paperwork import write_paperwork

DEFAULT_BASE_DIR = Path.home() / "redcell-engagements"


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug or "engagement"


def _parse_window(value: str, label: str) -> datetime:
    """Parse an ISO-8601 datetime string; raise ValueError on bad input."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty ISO datetime string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{label} is not a valid ISO datetime: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass
class Engagement:
    """An authorized red-team engagement."""

    id: str
    name: str
    targets: list[str]
    scope: str
    exclusions: list[str]
    window_start: str
    window_end: str
    operator: str
    created_at: str
    workdir: Path

    def to_dict(self) -> dict:
        data = asdict(self)
        data["workdir"] = str(self.workdir)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Engagement":
        return cls(
            id=data["id"],
            name=data["name"],
            targets=list(data["targets"]),
            scope=data["scope"],
            exclusions=list(data.get("exclusions", [])),
            window_start=data["window_start"],
            window_end=data["window_end"],
            operator=data["operator"],
            created_at=data["created_at"],
            workdir=Path(data["workdir"]),
        )


def audit_path(eng: Engagement) -> Path:
    """Return the audit-trail path for *eng* (``workdir / "audit.jsonl"``)."""
    return Path(eng.workdir) / "audit.jsonl"


def create_engagement(
    name,
    targets,
    scope,
    exclusions,
    window_start,
    window_end,
    operator,
    base_dir=None,
) -> Engagement:
    """Create an engagement, generate its paperwork, and persist it.

    Validates that *name*, *targets* and *operator* are non-empty and that
    the window is a pair of ISO datetimes with end > start (raises
    ``ValueError`` otherwise). Creates ``base_dir/<slug>-<id8>/`` (default
    base ``~/redcell-engagements/``), writes ``engagement.json``, generates
    all paperwork, and creates an empty ``audit.jsonl``.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("engagement name must be non-empty")
    if not targets or not all(isinstance(t, str) and t.strip() for t in targets):
        raise ValueError("engagement targets must be a non-empty list of strings")
    if not isinstance(operator, str) or not operator.strip():
        raise ValueError("engagement operator must be non-empty")
    start = _parse_window(window_start, "window_start")
    end = _parse_window(window_end, "window_end")
    if end <= start:
        raise ValueError("window_end must be after window_start")

    engagement_id = uuid.uuid4().hex
    slug = _slugify(name)
    base = Path(base_dir) if base_dir is not None else DEFAULT_BASE_DIR
    workdir = base / f"{slug}-{engagement_id[:8]}"
    workdir.mkdir(parents=True, exist_ok=False)

    eng = Engagement(
        id=engagement_id,
        name=name.strip(),
        targets=[t.strip() for t in targets],
        scope=scope or "",
        exclusions=[e.strip() for e in (exclusions or [])],
        window_start=window_start,
        window_end=window_end,
        operator=operator.strip(),
        created_at=datetime.now(timezone.utc).isoformat(),
        workdir=workdir,
    )
    # Paperwork first — nothing runs before it exists.
    write_paperwork(eng)
    (workdir / "engagement.json").write_text(
        json.dumps(eng.to_dict(), indent=2), encoding="utf-8"
    )
    audit_path(eng).write_text("", encoding="utf-8")
    return eng


def load_engagement(workdir) -> Engagement:
    """Load an engagement from its workdir (reads ``engagement.json``)."""
    path = Path(workdir) / "engagement.json"
    if not path.is_file():
        raise FileNotFoundError(f"no engagement.json in {workdir}")
    data = json.loads(path.read_text(encoding="utf-8"))
    return Engagement.from_dict(data)
