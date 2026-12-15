"""Spec 046 A: the model gateway - route allow-list, identity, key custody, streaming, error classes, counters.

The tests talk to the service object the way the app does (Starlette's TestClient over the same ASGI app), with a
fake upstream, so nothing leaves the machine and no key is real.
"""
from __future__ import annotations

import json

import httpx
import pytest
from starlette.testclient import TestClient

from goose_web.modelgw import ModelGateway, token_for, verify_token, _clean_base, load_routes, _usage_from_sse

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env

ROUTES = [
    {"id": "vendorai", "base_url": "https://vendorai-api.example.edu/v1", "credential": "vendorai_api",
     "models": ["gpt-oss-120b", "qwen3-235b"], "timeout_s": 30},
    {"id": "local", "base_url": "http://127.0.0.1:4000/v1", "credential": "local_api",
     "models": ["llama-local"], "map_model": {"llama-local": "llama-3-8b"}},
]


class FakeSettings:
    """A Settings whose modelgw section is what a test needs (the env fixture's own object is reused elsewhere)."""
    def __init__(self, data=None):
        self.data = data or {}

    def get(self, section, key, default=None):
        return (self.data.get(section) or {}).get(key, default)


@pytest.fixture()
def db(env):
    """The env fixture builds a real Settings, Database and Profiles in a temp folder; the gateway only needs the
    database (and, for provisioning tests, the profiles)."""
    return env[1]


def _user(db, username, role="user"):
    return user(db, username, role=role)


_GATEWAYS: list = []


def _gw(db, settings=None, client=None, base=None):
    settings = settings or FakeSettings({"modelgw": {"enabled": True, "routes": ROUTES}})
    gw = ModelGateway(settings, db, ephemeral=True, client=client)
    _GATEWAYS.append(gw)
    gw.state = "listening"
    gw.bound_port = 43210
    db.set_setting("modelgw_credentials", {"vendorai_api": "sk-vendor-secret", "local_api": "sk-local"})
    return gw


def _auth(db, user):
    return {"Authorization": f"Bearer {token_for(db, user['id'])}"}


def _allow(db, user, route_id):
    """Put a modelroute team item in front of the member, the way the admin page does."""
    db.execute("INSERT INTO teams(name, created_at) VALUES('t', 0)")
    team = db.one("SELECT * FROM teams WHERE name='t'")
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (team["id"], user["id"]))
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
               (team["id"], "modelroute", route_id, json.dumps({"route": route_id})))
    for gw in _GATEWAYS:
        gw.invalidate()          # the granted-routes cache (15 s) must see the new row


# --------------------------------------------------------------------------------- configuration
def test_clean_base_rules():
    assert _clean_base("https://api.example.com/v1") == "https://api.example.com/v1"
    assert _clean_base("http://127.0.0.1:8080/v1") == "http://127.0.0.1:8080/v1"
    assert _clean_base("http://localhost:11434/v1") == "http://localhost:11434/v1"
    for bad in ("http://api.example.com/v1", "ftp://x/", "", "https://u:p@h/v1", "https://h/v1?a=1",
                "https://h/v1#f"):
        with pytest.raises(ValueError):
            _clean_base(bad)


def test_bad_route_is_named_not_fatal():
    settings = FakeSettings({"modelgw": {"enabled": True, "routes": [
        {"id": "ok", "base_url": "https://h/v1", "credential": "c", "models": ["m"]},
        {"id": "bad id!", "base_url": "https://h/v1", "credential": "c", "models": ["m"]},
        {"id": "nocred", "base_url": "https://h/v1", "models": ["m"]},
        {"id": "http", "base_url": "http://example.com/v1", "credential": "c", "models": ["m"]},
    ]}})
    routes, problems = load_routes(settings)
    assert [r.id for r in routes] == ["ok"]
    assert len(problems) == 3


def test_off_by_default_leaves_relay_alone(db):
    gw = ModelGateway(FakeSettings({}), db, ephemeral=True)
    assert gw.enabled is False
    assert gw.relay_target() is None       # nothing is relayed when the gateway is off (A10)


# --------------------------------------------------------------------------------- identity
def test_token_roundtrip_and_separation(db):
    _user(db, "m1")
    uid = db.one("SELECT id FROM users WHERE username='m1'")["id"]
    tok = token_for(db, uid)
    assert verify_token(db, tok) == uid
    assert verify_token(db, tok + "0") is None
    assert verify_token(db, "gwm1.999." + "a" * 64) is None
    # a classifier token (gwc1) is not a gateway token
    from goose_web import goosesec
    assert verify_token(db, goosesec.token_for(db, uid)) is None


def test_request_without_token_is_refused(db):
    gw = _gw(db)
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "gateway_unauthorized"


# --------------------------------------------------------------------------------- the allow-list
def test_unknown_model_is_refused_and_never_forwarded(db):
    user = _user(db, "m2")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "not-configured"}, headers=_auth(db, user))
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "route_not_allowed"
    assert seen == []          # nothing left the gateway


def test_known_model_but_not_this_members_route_is_the_same_answer(db):
    user = _user(db, "m3")          # no team -> no route
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b"}, headers=_auth(db, user))
    assert r.status_code == 403
    assert seen == []


def test_allowed_route_forwarded_with_host_side_key(db):
    user = _user(db, "m4")
    _allow(db, user, "vendorai")
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}],
                                         "usage": {"total_tokens": 7}})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b", "messages": [{"role": "user",
                                                                                        "content": "hi"}]},
                   headers=_auth(db, user))
    assert r.status_code == 200
    assert seen["url"] == "https://vendorai-api.example.edu/v1/chat/completions"
    assert seen["auth"] == "Bearer sk-vendor-secret"           # injected host-side (A2)
    assert seen["body"]["model"] == "gpt-oss-120b"
    assert gw.counters.routes["vendorai"]["ok"] == 1
    assert gw.counters.routes["vendorai"]["tokens"] == 7
    assert gw.counters.members[user["id"]]["ok"] == 1


def test_model_mapping_rewrites_only_the_upstream_name(db):
    user = _user(db, "m5")
    _allow(db, user, "local")
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "llama-local", "messages": []}, headers=_auth(db, user))
    assert r.status_code == 200
    assert seen["body"]["model"] == "llama-3-8b"


def test_models_list_is_the_members_allow_list(db):
    user = _user(db, "m6")
    _allow(db, user, "vendorai")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        r = c.get("/v1/models", headers=_auth(db, user))
    assert r.status_code == 200
    ids = {m["id"] for m in r.json()["data"]}
    assert ids == {"gpt-oss-120b", "qwen3-235b"}


def test_admin_sees_every_route(db):
    admin = _user(db, "boss", role="admin")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        r = c.get("/v1/models", headers=_auth(db, admin))
    assert {m["id"] for m in r.json()["data"]} == {"gpt-oss-120b", "qwen3-235b", "llama-local"}


# --------------------------------------------------------------------------------- errors (A8)
@pytest.mark.parametrize("status,code", [(401, "upstream_auth"), (403, "upstream_auth"), (500, "upstream_error"),
                                         (502, "upstream_error"), (404, "upstream_error")])
def test_upstream_errors_have_their_own_class(db, status, code):
    user = _user(db, f"e{status}")
    _allow(db, user, "vendorai")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(status))))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b"}, headers=_auth(db, user))
    assert r.json()["error"]["code"] == code
    assert gw.counters.routes["vendorai"]["errors"] == 1


def test_missing_credential_is_upstream_auth_not_a_crash(db):
    user = _user(db, "nocred")
    _allow(db, user, "vendorai")
    gw = _gw(db)
    db.set_setting("modelgw_credentials", {})
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b"}, headers=_auth(db, user))
    assert r.status_code == 502
    assert r.json()["error"]["code"] == "upstream_auth"
    assert "sk-" not in r.text


def test_timeout_is_its_own_class(db):
    user = _user(db, "slow")
    _allow(db, user, "vendorai")

    def handler(request):
        raise httpx.ReadTimeout("too slow", request=request)

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b"}, headers=_auth(db, user))
    assert r.json()["error"]["code"] == "upstream_timeout"


# --------------------------------------------------------------------------------- streaming
def test_streaming_passes_chunks_through(db):
    user = _user(db, "stream")
    _allow(db, user, "vendorai")
    chunks = [b'data: {"choices":[{"delta":{"content":"He"}}]}\n\n',
              b'data: {"choices":[{"delta":{"content":"llo"}}],"usage":{"total_tokens":11}}\n\n',
              b"data: [DONE]\n\n"]

    class _Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):
            for ch in chunks:
                yield ch

    def handler(request):
        return httpx.Response(200, stream=_Chunks(), headers={"content-type": "text/event-stream"})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        with c.stream("POST", "/v1/chat/completions", json={"model": "gpt-oss-120b", "stream": True},
                      headers=_auth(db, user)) as r:
            body = b"".join(r.iter_bytes())
    assert r.status_code == 200
    assert body == b"".join(chunks)
    assert gw.counters.routes["vendorai"]["tokens"] == 11


def test_usage_from_sse_reads_the_last_value():
    assert _usage_from_sse(b'data: {"usage":{"total_tokens":5}}\n\n', 0) == 5
    assert _usage_from_sse(b'data: {"usage":{"total_tokens":9}}\n\n', 5) == 9
    assert _usage_from_sse(b"data: [DONE]\n\n", 9) == 9
    assert _usage_from_sse(b'data: {"choices":[]}\n\n', 3) == 3


# --------------------------------------------------------------------------------- no content anywhere
def test_no_prompt_text_in_any_response_or_log(db, caplog):
    user = _user(db, "leak")
    _allow(db, user, "vendorai")
    secret_prompt = "MY-SECRET-PROMPT-TEXT"

    def handler(request):
        return httpx.Response(200, json={"ok": True})

    caplog.set_level("DEBUG")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", json={"model": "gpt-oss-120b",
                                                 "messages": [{"role": "user", "content": secret_prompt}]},
                   headers=_auth(db, user))
        h = c.get("/gw/health", headers=_auth(db, user))
    assert secret_prompt not in r.text
    assert secret_prompt not in h.text
    assert secret_prompt not in caplog.text
    assert "sk-vendor-secret" not in r.text
    assert "sk-vendor-secret" not in caplog.text


def test_health_is_administrators_only(db):
    member = _user(db, "h1")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        assert c.get("/gw/health", headers=_auth(db, member)).status_code == 401


def test_health_of_an_admin_has_no_secret(db):
    admin = _user(db, "h2", role="admin")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        r = c.get("/gw/health", headers=_auth(db, admin))
    assert r.status_code == 200
    assert "sk-vendor-secret" not in r.text
    assert r.json()["state"] == "listening"


# --------------------------------------------------------------------------------- readiness (A6)
def test_probe_records_a_verdict_per_route(db):
    admin = _user(db, "p1", role="admin")
    calls = []

    def handler(request: httpx.Request):
        calls.append(str(request.url))
        if "vendorai" in str(request.url):
            return httpx.Response(200, json={"choices": []})
        return httpx.Response(401, json={"error": {"type": "invalid_api_key"}})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as c:
        r = c.post("/gw/probe", json={}, headers=_auth(db, admin))
    body = r.json()
    assert r.status_code == 200
    verdicts = {x["route"]: x["ok"] for x in body["routes"]}
    assert verdicts == {"vendorai": True, "local": False}
    assert len(calls) == 2
    cache = gw.probe_cache()
    assert cache["vendorai"][2] is True and cache["local"][2] is False


def test_probe_is_administrators_only(db):
    member = _user(db, "p2")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        assert c.post("/gw/probe", json={}, headers=_auth(db, member)).status_code == 401


# --------------------------------------------------------------------------------- body limits
def test_oversized_body_is_refused_before_it_is_parsed(db):
    user = _user(db, "big")
    _allow(db, user, "vendorai")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))))
    with TestClient(gw.app) as c:
        r = c.post("/v1/chat/completions", content=b"x" * (33 * 1024 * 1024),
                   headers={**_auth(db, user), "content-type": "application/json"})
    assert r.status_code == 413


def test_bad_json_and_missing_model(db):
    user = _user(db, "badjson")
    gw = _gw(db)
    with TestClient(gw.app) as c:
        assert c.post("/v1/chat/completions", content=b"not json", headers=_auth(db, user)).status_code == 400
        assert c.post("/v1/chat/completions", json={"messages": []}, headers=_auth(db, user)).status_code == 400
