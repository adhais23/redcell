"""LLM provider layer for RedCell.

Providers speak one common response shape::

    {"content": str,
     "tool_calls": [{"id": str, "name": str, "arguments": dict}],
     "model": str,
     "usage": dict}

``BaseProvider`` is the swap point: a new provider subclasses it and
registers in :func:`make_provider`. API keys are never logged or printed.
"""

from __future__ import annotations

import abc
import contextlib
import json
import logging
import os
from typing import Any, Callable

import httpx

from redcell.errors import ProviderError

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 60.0


@contextlib.contextmanager
def _sanitised_no_proxy():
    """Temporarily strip bracketed IPv6 entries (``[::1]``) from
    ``no_proxy``/``NO_PROXY`` while an httpx client is constructed.

    httpx 0.29.0 cannot parse bracketed IPv6 entries in ``no_proxy`` -- it
    raises ``InvalidURL`` at ``Client`` construction. The unbracketed form
    (``::1``) still bypasses the proxy, so dropping the brackets loses
    nothing. Env vars are restored afterwards.
    """
    changed: dict[str, str] = {}
    for var in ("no_proxy", "NO_PROXY"):
        val = os.environ.get(var)
        if val and "[" in val:
            cleaned = ",".join(part for part in val.split(",") if "[" not in part)
            changed[var] = val
            os.environ[var] = cleaned
    try:
        yield
    finally:
        for var, val in changed.items():
            os.environ[var] = val


def _make_client(timeout: float) -> httpx.Client:
    """Build an httpx client that honours the environment proxy settings."""
    with _sanitised_no_proxy():
        return httpx.Client(timeout=timeout)


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------


class BaseProvider(abc.ABC):
    """Abstract LLM provider. ``complete`` returns the common response dict."""

    name: str = "base"

    @abc.abstractmethod
    def complete(
        self, messages: list[dict], tools: list[dict] | None = None
    ) -> dict:
        """Send ``messages`` (OpenAI chat shape) and return the common dict.

        ``tools`` is a list of OpenAI-format function dicts, or None.
        """


def _normalise_response(
    content: str | None,
    tool_calls: list[dict] | None,
    model: str,
    usage: dict | None,
) -> dict:
    """Build the common response dict, filling in sane defaults."""
    return {
        "content": content or "",
        "tool_calls": tool_calls or [],
        "model": model,
        "usage": usage or {},
    }


# ---------------------------------------------------------------------------
# OpenAI-compatible (OpenAI, OpenRouter, Ollama, LM Studio, vLLM, ...)
# ---------------------------------------------------------------------------


class OpenAICompatibleProvider(BaseProvider):
    """Provider for any OpenAI chat-completions-compatible endpoint."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        model: str = "gpt-4o-mini",
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.name = f"openai-compatible:{model}"

    def complete(
        self, messages: list[dict], tools: list[dict] | None = None
    ) -> dict:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        url = f"{self.base_url}/chat/completions"
        try:
            with _make_client(self.timeout) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise ProviderError(
                f"OpenAI-compatible provider HTTP {exc.response.status_code} "
                f"from {url}: {exc.response.text[:500]}"
            ) from exc
        except (httpx.RequestError, ValueError) as exc:
            raise ProviderError(
                f"OpenAI-compatible provider request to {url} failed: {exc}"
            ) from exc

        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(
                f"OpenAI-compatible provider returned an unexpected payload: "
                f"{str(data)[:500]}"
            ) from exc

        tool_calls: list[dict] = []
        for raw in message.get("tool_calls") or []:
            fn = raw.get("function") or {}
            args_raw = fn.get("arguments") or ""
            try:
                arguments = (
                    json.loads(args_raw) if isinstance(args_raw, str) else args_raw
                )
                if not isinstance(arguments, dict):
                    arguments = {}
            except (json.JSONDecodeError, TypeError):
                # Tolerate malformed tool arguments: empty dict, not a crash.
                arguments = {}
            tool_calls.append(
                {
                    "id": raw.get("id") or "",
                    "name": fn.get("name") or "",
                    "arguments": arguments,
                }
            )

        return _normalise_response(
            content=message.get("content"),
            tool_calls=tool_calls,
            model=data.get("model") or self.model,
            usage=data.get("usage"),
        )


# ---------------------------------------------------------------------------
# Anthropic
# ---------------------------------------------------------------------------


class AnthropicProvider(BaseProvider):
    """Provider for the Anthropic Messages API.

    Accepts OpenAI-format tool schemas and converts them to Anthropic's
    ``tools`` format; converts Anthropic ``tool_use`` content blocks back
    to the common tool-call format.
    """

    API_URL = "https://api.anthropic.com/v1/messages"
    ANTHROPIC_VERSION = "2023-06-01"

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "claude-sonnet-4-20250514",
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.name = f"anthropic:{model}"

    # -- conversion helpers -------------------------------------------------

    @staticmethod
    def _to_anthropic_tools(tools: list[dict] | None) -> list[dict]:
        """OpenAI function dicts -> Anthropic tool dicts."""
        out: list[dict] = []
        for tool in tools or []:
            fn = tool.get("function") or tool
            out.append(
                {
                    "name": fn.get("name"),
                    "description": fn.get("description", ""),
                    "input_schema": fn.get("parameters") or {"type": "object"},
                }
            )
        return out

    @staticmethod
    def _to_anthropic_messages(
        messages: list[dict],
    ) -> tuple[str | None, list[dict]]:
        """Split out the system prompt; pass the rest through."""
        system_parts: list[str] = []
        rest: list[dict] = []
        for msg in messages:
            if msg.get("role") == "system":
                system_parts.append(str(msg.get("content") or ""))
            else:
                rest.append(
                    {"role": msg.get("role"), "content": msg.get("content") or ""}
                )
        system = "\n".join(system_parts) if system_parts else None
        return system, rest

    # -- main call ----------------------------------------------------------

    def complete(
        self, messages: list[dict], tools: list[dict] | None = None
    ) -> dict:
        system, anthropic_messages = self._to_anthropic_messages(messages)

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 4096,
            "messages": anthropic_messages,
        }
        if system:
            payload["system"] = system
        anthropic_tools = self._to_anthropic_tools(tools)
        if anthropic_tools:
            payload["tools"] = anthropic_tools

        headers = {
            "Content-Type": "application/json",
            "anthropic-version": self.ANTHROPIC_VERSION,
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key

        try:
            with _make_client(self.timeout) as client:
                resp = client.post(self.API_URL, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise ProviderError(
                f"Anthropic provider HTTP {exc.response.status_code}: "
                f"{exc.response.text[:500]}"
            ) from exc
        except (httpx.RequestError, ValueError) as exc:
            raise ProviderError(f"Anthropic provider request failed: {exc}") from exc

        content_parts: list[str] = []
        tool_calls: list[dict] = []
        for block in data.get("content") or []:
            btype = block.get("type")
            if btype == "text":
                content_parts.append(block.get("text") or "")
            elif btype == "tool_use":
                arguments = block.get("input") or {}
                if not isinstance(arguments, dict):
                    arguments = {}
                tool_calls.append(
                    {
                        "id": block.get("id") or "",
                        "name": block.get("name") or "",
                        "arguments": arguments,
                    }
                )

        return _normalise_response(
            content="".join(content_parts),
            tool_calls=tool_calls,
            model=data.get("model") or self.model,
            usage=data.get("usage"),
        )


# ---------------------------------------------------------------------------
# Mock (tests / offline use)
# ---------------------------------------------------------------------------


class MockProvider(BaseProvider):
    """Scripted provider for tests.

    ``script`` is either a list of common-shape response dicts, returned in
    order (the last one repeats once the list is exhausted), or a callable
    ``script(messages) -> dict``.
    """

    def __init__(
        self,
        script: list[dict] | Callable[[list[dict]], dict] | None = None,
        model: str = "mock",
    ):
        self._script = script if script is not None else []
        self._callable = callable(script)
        self._index = 0
        self.model = model
        self.name = "mock"

    def complete(
        self, messages: list[dict], tools: list[dict] | None = None
    ) -> dict:
        if self._callable:
            result = self._script(messages)  # type: ignore[operator]
        else:
            script = self._script  # type: ignore[assignment]
            if not script:
                result = {}
            else:
                result = script[min(self._index, len(script) - 1)]
                self._index += 1
        return _normalise_response(
            content=result.get("content"),
            tool_calls=result.get("tool_calls"),
            model=result.get("model") or self.model,
            usage=result.get("usage"),
        )


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


class _ProviderChain(BaseProvider):
    """Tries each provider in order; falls through on exception."""

    def __init__(self, providers: list[BaseProvider]):
        if not providers:
            raise ValueError("provider chain needs at least one provider")
        self._providers = providers
        self.name = "chain:" + ",".join(p.name for p in providers)

    def complete(
        self, messages: list[dict], tools: list[dict] | None = None
    ) -> dict:
        last_error: Exception | None = None
        for provider in self._providers:
            try:
                return provider.complete(messages, tools=tools)
            except Exception as exc:  # noqa: BLE001 - fall through by design
                last_error = exc
                log.warning(
                    "provider %s failed (%s); trying next", provider.name, exc
                )
        raise ProviderError(
            f"all {len(self._providers)} providers in the chain failed; "
            f"last error: {last_error}"
        ) from last_error


def make_provider(cfg: dict) -> BaseProvider:
    """Build a provider from a config dict.

    Keys: ``kind`` (``"openai-compatible"`` | ``"anthropic"`` | ``"mock"``),
    ``base_url``, ``api_key``, ``model``. For ``"mock"`` the optional
    ``"script"`` key carries the scripted replies.
    """
    kind = (cfg or {}).get("kind")
    if kind == "openai-compatible":
        return OpenAICompatibleProvider(
            base_url=cfg.get("base_url", ""),
            api_key=cfg.get("api_key"),
            model=cfg.get("model") or "gpt-4o-mini",
        )
    if kind == "anthropic":
        return AnthropicProvider(
            api_key=cfg.get("api_key"),
            model=cfg.get("model") or "claude-sonnet-4-20250514",
        )
    if kind == "mock":
        return MockProvider(
            script=cfg.get("script"), model=cfg.get("model") or "mock"
        )
    raise ValueError(f"unknown provider kind: {kind!r}")


def make_provider_chain(configs: list[dict]) -> BaseProvider:
    """Build a fallback chain: each provider is tried in order on error."""
    return _ProviderChain([make_provider(cfg) for cfg in configs])
