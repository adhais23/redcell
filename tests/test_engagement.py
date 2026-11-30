"""Tests for redcell.engagement."""

import json

import pytest

from redcell.engagement import (
    audit_path,
    create_engagement,
    load_engagement,
)

WINDOW = ("2026-12-01T09:00:00+07:00", "2026-12-01T17:00:00+07:00")


def _make(tmp_path, **kw):
    params = dict(
        name="Lab Test",
        targets=["10.0.0.5", "lab.local"],
        scope="Test the lab web service.",
        exclusions=["10.0.0.99"],
        window_start=WINDOW[0],
        window_end=WINDOW[1],
        operator="alesha",
        base_dir=tmp_path,
    )
    params.update(kw)
    return create_engagement(**params)


def test_create_engagement_happy_path(tmp_path):
    eng = _make(tmp_path)
    assert eng.name == "Lab Test"
    assert eng.targets == ["10.0.0.5", "lab.local"]
    assert eng.operator == "alesha"
    assert eng.workdir.exists()
    assert eng.workdir.name.startswith("lab-test-")
    # engagement.json written and round-trips
    assert (eng.workdir / "engagement.json").is_file()
    data = json.loads((eng.workdir / "engagement.json").read_text())
    assert data["id"] == eng.id
    # empty audit trail exists
    assert audit_path(eng).is_file()
    assert audit_path(eng).read_text() == ""
    # paperwork generated
    paperwork = eng.workdir / "paperwork"
    for fname in ("roe.md", "opplan.md", "deconfliction.md", "findings.md"):
        assert (paperwork / fname).is_file()


def test_create_engagement_empty_targets(tmp_path):
    with pytest.raises(ValueError):
        _make(tmp_path, targets=[])


def test_create_engagement_empty_name(tmp_path):
    with pytest.raises(ValueError):
        _make(tmp_path, name="   ")


def test_create_engagement_empty_operator(tmp_path):
    with pytest.raises(ValueError):
        _make(tmp_path, operator="")


def test_create_engagement_end_not_after_start(tmp_path):
    with pytest.raises(ValueError):
        _make(tmp_path, window_start=WINDOW[1], window_end=WINDOW[0])
    with pytest.raises(ValueError):
        _make(tmp_path, window_start=WINDOW[0], window_end=WINDOW[0])


def test_create_engagement_bad_window(tmp_path):
    with pytest.raises(ValueError):
        _make(tmp_path, window_start="not-a-date")


def test_load_engagement_round_trip(tmp_path):
    eng = _make(tmp_path)
    loaded = load_engagement(eng.workdir)
    assert loaded == eng
    assert loaded.workdir == eng.workdir


def test_load_engagement_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_engagement(tmp_path)
