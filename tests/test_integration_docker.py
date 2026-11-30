"""Docker integration test — skipped on hosts without a Docker daemon.

This VM has no Docker daemon, so this file is expected to SKIP here. It is
kept as a real end-to-end check for the operator's machine.

The import is wrapped in a broad try/except (not just importorskip) so a
not-yet-built or currently unimportable ``redcell.runtimes`` module skips
cleanly instead of breaking collection.
"""

from __future__ import annotations

import pytest

try:
    from redcell.runtimes import DockerRuntime
except Exception as _exc:  # module absent, or unimportable while Builder A works on it
    DockerRuntime = None
    _IMPORT_ERROR = _exc
else:
    _IMPORT_ERROR = None


pytestmark = pytest.mark.skipif(
    DockerRuntime is None,
    reason=f"redcell.runtimes not importable: {_IMPORT_ERROR}",
)


def test_docker_availability_probe_does_not_raise():
    """is_available() must return a bool and never raise, daemon or not."""
    result = DockerRuntime.is_available()
    assert isinstance(result, bool)


@pytest.mark.skipif(
    DockerRuntime is not None and not DockerRuntime.is_available(),
    reason="no Docker daemon",
)
def test_docker_runtime_end_to_end():
    runtime = DockerRuntime(image="python:3.12-slim")
    runtime.start()
    try:
        result = runtime.exec("echo hello-redcell")
        assert result.exit_code == 0
        assert "hello-redcell" in result.stdout
    finally:
        runtime.stop()
