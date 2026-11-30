"""Error types for the RedCell framework.

All RedCell-specific errors subclass :class:`RedCellError` so callers can
catch the whole family with one handler.

Note: :class:`RuntimeError` here is deliberately named to match the project
spec (PLAN.md §2.2). It is *not* the builtin ``RuntimeError`` -- always
import it explicitly (``from redcell.errors import RuntimeError``) where it
is used, and never rely on the builtin inside modules that import it.
"""

from __future__ import annotations


class RedCellError(Exception):
    """Base class for all RedCell errors."""


class ProviderError(RedCellError):
    """Raised when an LLM provider call fails (network, HTTP, bad payload)."""


class RuntimeError(RedCellError):
    """Raised when a sandbox runtime cannot start or a runtime op fails.

    Named per the project spec; this shadows the builtin only inside
    modules that import it explicitly.
    """


class ScopeError(RedCellError):
    """Raised when an action targets something outside the engagement scope."""


class ApprovalDenied(RedCellError):
    """Raised when the operator refuses approval for an action."""
