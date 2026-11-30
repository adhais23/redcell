"""RedCell — autonomous red-team engagement framework (authorized use only).

Public API::

    from redcell import Engagement, RedCell, create_engagement, make_provider, make_runtime

Submodules owned by other builders (providers, runtimes, engagement,
orchestrator, ...) may not exist yet at import time. This module therefore
imports them lazily: ``import redcell`` always succeeds, and a clear
``ImportError`` is raised only when a missing symbol is actually used.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = [
    "Engagement",
    "Orchestrator",
    "Phase",
    "RedCell",
    "__version__",
    "create_engagement",
    "make_provider",
    "make_runtime",
]

# name -> (module, attribute) for lazily imported public symbols.
_LAZY = {
    "Engagement": ("redcell.engagement", "Engagement"),
    "create_engagement": ("redcell.engagement", "create_engagement"),
    "Orchestrator": ("redcell.orchestrator", "Orchestrator"),
    "Phase": ("redcell.orchestrator", "Phase"),
    "make_provider": ("redcell.providers", "make_provider"),
    "make_runtime": ("redcell.runtimes", "make_runtime"),
}


def __getattr__(name):
    """Lazily import a public symbol on first use (PEP 562)."""
    if name in _LAZY:
        module_name, attr = _LAZY[name]
        try:
            import importlib

            module = importlib.import_module(module_name)
            value = getattr(module, attr)
        except Exception as exc:  # ImportError, SyntaxError, AttributeError, ...
            raise ImportError(
                f"redcell.{name} is not available: the {module_name} module "
                f"could not be imported ({type(exc).__name__}: {exc}). "
                "It may not be built yet."
            ) from exc
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class RedCell:
    """Library facade over :class:`Orchestrator` for scripted engagements.

    ``RedCell(engagement, provider, runtime, **kw)`` delegates to the
    orchestrator; ``kw`` is forwarded verbatim (e.g. ``auto=``,
    ``dry_run=``, ``approver=``). The orchestrator is imported lazily so
    constructing this class definition never fails when the orchestrator
    module is absent — the import error surfaces only when an instance is
    created.
    """

    def __init__(self, engagement, provider, runtime, **kw):
        try:
            import importlib

            orchestrator_mod = importlib.import_module("redcell.orchestrator")
            orchestrator_cls = orchestrator_mod.Orchestrator
        except Exception as exc:
            raise ImportError(
                "RedCell requires redcell.orchestrator, which could not be "
                f"imported ({type(exc).__name__}: {exc}). It may not be built yet."
            ) from exc
        self.engagement = engagement
        self.provider = provider
        self.runtime = runtime
        self.orchestrator = orchestrator_cls(engagement, provider, runtime, **kw)

    def run_all(self):
        """Run every phase in order; returns the list of phase summaries."""
        return self.orchestrator.run_all()

    def run_phase(self, phase):
        """Run a single phase; returns its summary dict."""
        return self.orchestrator.run_phase(phase)

    def plan_only(self, phase):
        """Dry-run: return the proposed plan for *phase* without executing."""
        return self.orchestrator.plan_only(phase)
