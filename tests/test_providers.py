"""Tests for redcell.providers — Mock, OpenAI-compatible and Anthropic
providers, plus the make_provider factory and the fallback chain.

Network tests use only a local 127.0.0.1 stub HTTP server in a thread.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redcell import providers
from redcell.errors import ProviderError
from redcell.providers import (
    AnthropicProvider,
    MockProvider,
    OpenAICompatibleProvider,
    make_provider,
    make_provider_chain,
)


# ---------------------------------------------------------------------------
# Local stub HTTP server
# ---------------------------------------------------------------------------


class StubServer:
    """In-process HTTP server on 127.0.0.1 that returns a canned JSON body
    and records the last request (path, headers, parsed JSON body)."""

    def __init__(self, response_body: dict, status: int = 200):
        self.response_body = response_body
        self.status = status
        self.last_request: dict | None = None
        handler_cls = self._make_handler()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - http.server naming
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    body = {"_unparsable": raw.decode("utf-8", errors="replace")}
                outer.last_request = {
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": body,
                }
                payload = json.dumps(outer.response_body).encode("utf-8")
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):  # silence the server
                pass

        return Handler

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


# ---------------------------------------------------------------------------
# MockProvider
# ---------------------------------------------------------------------------


def test_mock_provider_returns_scripted_replies_in_order():
    script = [
        {"content": "first", "tool_calls": [], "model": "mock", "usage": {}},
        {"content": "second", "tool_calls": [], "model": "mock", "usage": {}},
    ]
    provider = MockProvider(script)
    assert provider.complete([])["content"] == "first"
    assert provider.complete([])["content"] == "second"


def test_mock_provider_repeats_last_reply_when_exhausted():
    provider = MockProvider([{"content": "only"}])
    assert provider.complete([])["content"] == "only"
    assert provider.complete([])["content"] == "only"
    assert provider.complete([])["content"] == "only"


def test_mock_provider_accepts_callable_script():
    def script(messages):
        return {"content": f"echo:{messages[-1]['content']}"}

    provider = MockProvider(script)
    result = provider.complete([{"role": "user", "content": "hello"}])
    assert result["content"] == "echo:hello"


def test_mock_provider_normalises_missing_keys():
    provider = MockProvider([{}])
    result = provider.complete([])
    assert result == {"content": "", "tool_calls": [], "model": "mock", "usage": {}}


# ---------------------------------------------------------------------------
# OpenAICompatibleProvider (against the local stub)
# ---------------------------------------------------------------------------

OPENAI_RESPONSE = {
    "id": "chatcmpl-stub",
    "object": "chat.completion",
    "model": "stub-model",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "running a scan",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "port_scan",
                            "arguments": '{"host": "10.0.0.1", "ports": [22, 80]}',
                        },
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ],
    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
}


def test_openai_compatible_provider_parses_content_and_tool_calls():
    with StubServer(OPENAI_RESPONSE) as stub:
        provider = OpenAICompatibleProvider(
            base_url=stub.url, api_key="test-key", model="stub-model"
        )
        result = provider.complete(
            [{"role": "user", "content": "scan it"}],
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": "port_scan",
                        "description": "scan",
                        "parameters": {"type": "object"},
                    },
                }
            ],
        )

    assert result["content"] == "running a scan"
    assert result["model"] == "stub-model"
    assert result["usage"]["total_tokens"] == 15
    assert result["tool_calls"] == [
        {
            "id": "call_1",
            "name": "port_scan",
            "arguments": {"host": "10.0.0.1", "ports": [22, 80]},
        }
    ]
    # The request itself used the OpenAI schema.
    assert stub.last_request["path"] == "/chat/completions"
    assert stub.last_request["body"]["model"] == "stub-model"
    assert stub.last_request["body"]["messages"] == [
        {"role": "user", "content": "scan it"}
    ]
    assert stub.last_request["body"]["tools"][0]["function"]["name"] == "port_scan"
    assert (
        stub.last_request["headers"]["Authorization"] == "Bearer test-key"
    )


def test_openai_compatible_provider_tolerates_bad_tool_arguments_json():
    bad_args = dict(OPENAI_RESPONSE)
    bad_args["choices"] = [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_9",
                        "type": "function",
                        "function": {"name": "shell_exec", "arguments": "{not json"},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ]
    with StubServer(bad_args) as stub:
        provider = OpenAICompatibleProvider(base_url=stub.url, model="stub-model")
        result = provider.complete([{"role": "user", "content": "go"}])
    assert result["tool_calls"] == [
        {"id": "call_9", "name": "shell_exec", "arguments": {}}
    ]


def test_openai_compatible_provider_raises_on_http_error():
    with StubServer({"error": "boom"}, status=500) as stub:
        provider = OpenAICompatibleProvider(base_url=stub.url, model="stub-model")
        with pytest.raises(ProviderError):
            provider.complete([{"role": "user", "content": "go"}])


def test_openai_compatible_provider_raises_when_unreachable():
    provider = OpenAICompatibleProvider(
        base_url="http://127.0.0.1:1", model="stub-model", timeout=2
    )
    with pytest.raises(ProviderError):
        provider.complete([{"role": "user", "content": "go"}])


# ---------------------------------------------------------------------------
# AnthropicProvider (against the local stub, URL patched)
# ---------------------------------------------------------------------------

ANTHROPIC_RESPONSE = {
    "id": "msg-stub",
    "type": "message",
    "role": "assistant",
    "model": "claude-stub",
    "content": [
        {"type": "text", "text": "checking the host"},
        {
            "type": "tool_use",
            "id": "toolu_1",
            "name": "http_fetch",
            "input": {"url": "http://10.0.0.1/"},
        },
    ],
    "stop_reason": "tool_use",
    "usage": {"input_tokens": 12, "output_tokens": 8},
}


def test_anthropic_provider_converts_tools_and_tool_use(monkeypatch):
    with StubServer(ANTHROPIC_RESPONSE) as stub:
        monkeypatch.setattr(AnthropicProvider, "API_URL", f"{stub.url}/v1/messages")
        provider = AnthropicProvider(api_key="anth-key", model="claude-stub")
        result = provider.complete(
            [
                {"role": "system", "content": "you are a red teamer"},
                {"role": "user", "content": "fetch it"},
            ],
            tools=[
                {
                    "type": "function",
                    "function": {
                        "name": "http_fetch",
                        "description": "fetch a url",
                        "parameters": {
                            "type": "object",
                            "properties": {"url": {"type": "string"}},
                        },
                    },
                }
            ],
        )

    assert result["content"] == "checking the host"
    assert result["model"] == "claude-stub"
    assert result["tool_calls"] == [
        {
            "id": "toolu_1",
            "name": "http_fetch",
            "arguments": {"url": "http://10.0.0.1/"},
        }
    ]
    # Request conversion: system split out, tools in Anthropic format.
    assert stub.last_request["path"] == "/v1/messages"
    assert stub.last_request["body"]["system"] == "you are a red teamer"
    assert stub.last_request["body"]["messages"] == [
        {"role": "user", "content": "fetch it"}
    ]
    anthropic_tools = stub.last_request["body"]["tools"]
    assert anthropic_tools == [
        {
            "name": "http_fetch",
            "description": "fetch a url",
            "input_schema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
            },
        }
    ]
    headers = {k.lower(): v for k, v in stub.last_request["headers"].items()}
    assert headers["anthropic-version"] == "2023-06-01"
    assert headers["x-api-key"] == "anth-key"


# ---------------------------------------------------------------------------
# Factories + fallback chain
# ---------------------------------------------------------------------------


def test_make_provider_openai_compatible():
    provider = make_provider(
        {
            "kind": "openai-compatible",
            "base_url": "http://127.0.0.1:1234/v1",
            "api_key": "k",
            "model": "m",
        }
    )
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.model == "m"


def test_make_provider_anthropic():
    provider = make_provider(
        {"kind": "anthropic", "api_key": "k", "model": "claude-x"}
    )
    assert isinstance(provider, AnthropicProvider)


def test_make_provider_mock():
    provider = make_provider(
        {"kind": "mock", "script": [{"content": "hi"}], "model": "mock"}
    )
    assert isinstance(provider, MockProvider)
    assert provider.complete([])["content"] == "hi"


def test_make_provider_unknown_kind_raises():
    with pytest.raises(ValueError, match="unknown provider kind"):
        make_provider({"kind": "nope"})


class _FailingProvider(MockProvider):
    """A MockProvider whose complete() always raises."""

    def complete(self, messages, tools=None):
        raise ProviderError("boom")


def test_make_provider_chain_falls_back_on_exception():
    chain = make_provider_chain(
        [
            {"kind": "mock", "script": [{"content": "never"}]},
            {"kind": "mock", "script": [{"content": "fallback wins"}]},
        ]
    )
    # Replace the first provider with one that raises.
    chain._providers[0] = _FailingProvider([])
    result = chain.complete([{"role": "user", "content": "go"}])
    assert result["content"] == "fallback wins"


def test_make_provider_chain_raises_when_all_fail():
    chain = make_provider_chain([{"kind": "mock", "script": []}])
    chain._providers[0] = _FailingProvider([])
    with pytest.raises(ProviderError, match="all 1 providers"):
        chain.complete([])


def test_make_provider_chain_empty_configs_raises():
    with pytest.raises(ValueError):
        make_provider_chain([])
