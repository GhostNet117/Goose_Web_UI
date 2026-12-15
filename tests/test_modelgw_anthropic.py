"""Spec 046 (2026-12-14): an Anthropic-engine route - Claude through a local Anthropic-compatible proxy.

The member's Goose always speaks OpenAI to the gateway. For a route with `engine: anthropic` the request is
translated to /v1/messages, the answer back to an OpenAI completion, and a streamed answer event by event.
"""
from __future__ import annotations

import json

import httpx
import pytest
from starlette.testclient import TestClient

from goose_web.modelgw import (ModelGateway, _AnthropicStream, from_anthropic_response, to_anthropic_body,
                               token_for)

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env

ROUTES = [
    {"id": "claude", "engine": "anthropic", "base_url": "http://127.0.0.1:8000", "credential": "localproxy",
     "models": ["claude-sonnet-5-5", "claude-haiku-5-5"]},
    {"id": "vendor", "engine": "openai", "base_url": "https://vendorai-api.example.edu/v1",
     "credential": "vendorai_api", "models": ["api-deepseek-4.1-flash"]},
]


class FakeSettings:
    def __init__(self, data=None):
        self.data = data or {}

    def get(self, section, key, default=None):
        return (self.data.get(section) or {}).get(key, default)


def _gw(db, client=None):
    gw = ModelGateway(FakeSettings({"modelgw": {"enabled": True, "routes": ROUTES}}), db, ephemeral=True,
                      client=client)
    gw.state, gw.bound_port = "listening", 43210
    db.set_setting("modelgw_credentials", {"localproxy": "sk-claude", "vendorai_api": "sk-vendor"})
    return gw


def _grant(db, u, route_id):
    tid = db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,0)", (f"t-{u['username']}", "{}"))
    tid = tid if isinstance(tid, int) else db.one("SELECT id FROM teams WHERE name=?", (f"t-{u['username']}",))["id"]
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, u["id"]))
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
               (tid, "modelroute", route_id, json.dumps({"route": route_id})))


# ------------------------------------------------------------------------------ the translation, in isolation
def test_body_translation_moves_system_out_and_keeps_roles():
    body = {"model": "claude-x", "max_tokens": 64, "temperature": 0.2,
            "messages": [{"role": "system", "content": "be brief"},
                         {"role": "user", "content": "hi"},
                         {"role": "assistant", "content": "hello"},
                         {"role": "user", "content": [{"type": "text", "text": "again"}]}]}
    out = to_anthropic_body(body, "claude-sonnet-5-5")
    assert out["model"] == "claude-sonnet-5-5"
    assert out["system"] == "be brief"
    assert [m["role"] for m in out["messages"]] == ["user", "assistant", "user"]
    assert out["messages"][0]["content"] == [{"type": "text", "text": "hi"}]
    assert out["temperature"] == 0.2 and out["max_tokens"] == 64


def test_body_translation_has_a_default_max_tokens():
    assert to_anthropic_body({"messages": [{"role": "user", "content": "x"}]}, "m")["max_tokens"] > 0


def test_response_translation_is_an_openai_completion():
    j = from_anthropic_response({"id": "msg_1", "content": [{"type": "text", "text": "Hello"}],
                                 "stop_reason": "end_turn",
                                 "usage": {"input_tokens": 3, "output_tokens": 2}}, "claude-sonnet-5-5")
    assert j["object"] == "chat.completion" and j["model"] == "claude-sonnet-5-5"
    assert j["choices"][0]["message"]["content"] == "Hello"
    assert j["choices"][0]["finish_reason"] == "stop"
    assert j["usage"] == {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}


def test_stream_translation_emits_openai_chunks():
    s = _AnthropicStream("claude-x")
    assert s.feed(b'data: {"type":"message_start","message":{"usage":{"input_tokens":4}}}').startswith(b"data: ")
    out = s.feed(b'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hi"}}')
    obj = json.loads(out[5:].strip())
    assert obj["choices"][0]["delta"]["content"] == "Hi"
    out = s.feed(b'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}')
    obj = json.loads(out[5:].strip())
    assert obj["choices"][0]["finish_reason"] == "stop"
    assert s.feed(b'data: {"type":"message_stop"}') == b"data: [DONE]\n\n"
    assert s.tokens == 6


# ------------------------------------------------------------------------------ through the gateway
def test_an_anthropic_route_sends_x_api_key_and_the_messages_url(env):
    s, db, pr, c = env
    u = user(db, "cl")
    _grant(db, u, "claude")
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["key"] = request.headers.get("x-api-key")
        seen["ver"] = request.headers.get("anthropic-version")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"id": "msg_1", "content": [{"type": "text", "text": "Bonjour"}],
                                         "stop_reason": "end_turn",
                                         "usage": {"input_tokens": 5, "output_tokens": 3}})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions",
                    json={"model": "claude-sonnet-5-5", "messages": [{"role": "user", "content": "hi"}],
                          "max_tokens": 32},
                    headers={"Authorization": "Bearer " + token_for(db, u["id"])})
    assert r.status_code == 200
    assert seen["url"] == "http://127.0.0.1:8000/messages"
    assert seen["key"] == "sk-claude" and seen["ver"] == "2023-06-01"
    assert seen["body"]["model"] == "claude-sonnet-5-5" and "messages" in seen["body"]
    body = r.json()
    assert body["object"] == "chat.completion"
    assert body["choices"][0]["message"]["content"] == "Bonjour"
    assert body["usage"]["total_tokens"] == 8


def test_an_openai_route_is_untouched_by_the_translation(env):
    s, db, pr, c = env
    u = user(db, "tr")
    _grant(db, u, "vendor")
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"object": "chat.completion", "choices": [], "usage": {"total_tokens": 1}})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions", json={"model": "api-deepseek-4.1-flash", "messages": []},
                    headers={"Authorization": "Bearer " + token_for(db, u["id"])})
    assert r.status_code == 200
    assert seen["url"] == "https://vendorai-api.example.edu/v1/chat/completions"
    assert seen["auth"] == "Bearer sk-vendor"


def test_an_anthropic_route_streams_openai_chunks(env):
    s, db, pr, c = env
    u = user(db, "cls")
    _grant(db, u, "claude")
    events = [
        b'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":4}}}\n\n',
        b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"He"}}\n\n',
        b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"llo"}}\n\n',
        b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}\n\n',
        b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ]

    class _Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):
            for e in events:
                yield e

    def handler(request):
        return httpx.Response(200, stream=_Chunks(), headers={"content-type": "text/event-stream"})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        with tc.stream("POST", "/v1/chat/completions",
                       json={"model": "claude-haiku-5-5", "stream": True, "messages": []},
                       headers={"Authorization": "Bearer " + token_for(db, u["id"])}) as r:
            raw = b"".join(r.iter_bytes())
    assert r.status_code == 200
    text = raw.decode()
    assert '"object": "chat.completion.chunk"' in text
    assert '"content": "He"' in text and '"content": "llo"' in text
    assert '"finish_reason": "stop"' in text
    assert text.rstrip().endswith("data: [DONE]")
    assert gw.counters.routes["claude"]["ok"] == 1
    assert gw.counters.routes["claude"]["tokens"] == 6


@pytest.mark.parametrize("status,code", [(429, "upstream_rate_limited"), (500, "upstream_error"),
                                         (401, "upstream_auth")])
def test_an_anthropic_upstream_error_keeps_its_class(env, status, code):
    """A provider cooldown (the local proxy answers 429 while a Claude model cools down) is its own, temporary class -
    not an administrator problem and not a plain failure."""
    s, db, pr, c = env
    u = user(db, f"cle{status}")
    _grant(db, u, "claude")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(status))))
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions", json={"model": "claude-sonnet-5-5", "messages": []},
                    headers={"Authorization": "Bearer " + token_for(db, u["id"])})
    assert r.json()["error"]["code"] == code


def test_bad_engine_is_named_not_fatal():
    from goose_web.modelgw import load_routes
    settings = FakeSettings({"modelgw": {"routes": [
        {"id": "ok", "base_url": "https://h/v1", "credential": "c", "models": ["m"]},
        {"id": "bad", "engine": "gemini", "base_url": "https://h/v1", "credential": "c", "models": ["m"]},
    ]}})
    routes, problems = load_routes(settings)
    assert [r.id for r in routes] == ["ok"]
    assert any("engine must be openai or anthropic" in p for p in problems)


def test_probe_speaks_the_routes_engine(env):
    s, db, pr, c = env
    admin = user(db, "root", role="admin")
    seen = []

    def handler(request: httpx.Request):
        seen.append(str(request.url))
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"content": [], "usage": {"input_tokens": 1, "output_tokens": 1}})
        return httpx.Response(200, json={"choices": []})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/gw/probe", json={}, headers={"Authorization": "Bearer " + token_for(db, admin["id"])})
    assert r.status_code == 200
    assert any(u.endswith("/messages") for u in seen) and any(u.endswith("/chat/completions") for u in seen)
    assert all(x["ok"] for x in r.json()["routes"])
