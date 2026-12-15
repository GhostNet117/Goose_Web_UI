"""Spec 046 addendum (2026-12-15): a provider added to a team is added to the model gateway automatically.

"Can we make it so that all models/providers added to a team are automatically added to the proxy? Since that means
they will have access to the model and therefore will need the proxy?"

A team's Provider library item (kind='provider' - the definition Goose already knows: base_url, engine, api_key_env,
models, request_params) - or a provider given to one person (user_items, spec 038) - becomes a gateway route on its
own. No hand-written modelgw.routes entry and no `modelroute` grant to keep in step. The member gets a provider file
with the SAME provider id that points at the gateway's route-scoped URL (/r/<route>/v1), its key the member's own
gateway token; the vendor credential is read from the source profile's secrets.yaml at request time and never enters a
member's profile. The team policy (allowed_providers, default_provider, provider_groups aliases) keeps working.
"""
from __future__ import annotations

import json

import httpx
import pytest
from starlette.testclient import TestClient

from goose_web.modelgw import ModelGateway, ORIGIN_TEAM, ORIGIN_USER, derive_routes, token_for

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env


class FakeSettings:
    def __init__(self, data=None):
        self.data = data or {}

    def get(self, section, key, default=None):
        return (self.data.get(section) or {}).get(key, default)


def _provider(pid, *, base="https://api.vendor.example/v1", engine="openai", key="CUSTOM_VENDOR_API_KEY",
              models=None, extra=None):
    pj = {"name": pid, "engine": engine, "base_url": base, "display_name": pid.title(),
          "supports_streaming": True, "requires_auth": True,
          "models": models if models is not None else [{"name": "api-deepseek-4.1-flash", "context_limit": 524288,
                                                         "reasoning": True}]}
    if key:
        pj["api_key_env"] = key
    pj.update(extra or {})
    return {"providerId": pid, "json": pj, "secretsFrom": "source", "secretKeys": [key] if key else []}


ANY_POLICY = {"allowed_providers": ["*"], "allowed_models": ["*"], "allowed_modes": ["*"]}


def _add_team(db, name="Fam", policy=None):
    tid = db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,0)",
                     (name, json.dumps(ANY_POLICY if policy is None else policy)))
    return tid if isinstance(tid, int) else db.one("SELECT id FROM teams WHERE name=?", (name,))["id"]


def _add_item(db, tid, pid, payload=None, name=None):
    payload = payload or _provider(pid)
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "provider", name or pid, json.dumps(payload), "manual"))


def _member(db, tid, name):
    u = user(db, name)
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, u["id"]))
    return u


def _gw(db, routes=None, client=None):
    gw = ModelGateway(FakeSettings({"modelgw": {"enabled": True, "routes": routes or []}}), db, ephemeral=True,
                      client=client)
    gw.state, gw.bound_port = "listening", 43210
    secrets = {"CUSTOM_VENDOR_API_KEY": "sk-vendor", "CUSTOM_CLAUDE_KEY": "sk-claude"}
    gw.secret_lookup = lambda who, name: secrets.get(name) if who == "source" else None
    gw.reload_routes()
    return gw


def _auth(db, u):
    return {"Authorization": "Bearer " + token_for(db, u["id"])}


# ------------------------------------------------------------------------------------- derivation
def test_a_team_provider_item_becomes_a_route_automatically(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    routes, problems = derive_routes([db.one("SELECT team_id, name, payload FROM team_items WHERE kind='provider'")],
                                     [], set())
    assert problems == [] and len(routes) == 1
    r = routes[0]
    assert r.id == "custom_vendor" and r.origin == ORIGIN_TEAM and r.team_id == tid
    assert r.base_url == "https://api.vendor.example/v1" and r.credential == "CUSTOM_VENDOR_API_KEY"
    assert r.models == ["api-deepseek-4.1-flash"] and r.engine == "openai" and r.secrets_from == "source"
    assert r.provider_id == "custom_vendor"


def test_a_member_of_the_team_reaches_it_without_any_modelroute_grant(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "fam1")
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}],
                                         "usage": {"total_tokens": 3}})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert [r.id for r in gw.routes_for(u)] == ["custom_vendor"]
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_vendor/v1/chat/completions",
                    json={"model": "api-deepseek-4.1-flash", "messages": [{"role": "user", "content": "hi"}]},
                    headers=_auth(db, u))
    assert r.status_code == 200, r.text
    assert seen["url"] == "https://api.vendor.example/v1/chat/completions"
    assert seen["auth"] == "Bearer sk-vendor"        # host-side credential from the source profile's secrets.yaml
    assert gw.counters.routes["custom_vendor"]["ok"] == 1


def test_a_non_member_is_refused_on_the_route_scoped_url(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    outsider = user(db, "outsider")
    seen = []
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: (seen.append(r), httpx.Response(200, json={}))[1])))
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_vendor/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                    headers=_auth(db, outsider))
    assert r.status_code == 403 and r.json()["error"]["code"] == "route_not_allowed"
    assert seen == []


def test_the_generic_v1_url_does_not_serve_a_derived_route(env):
    """A derived route is served only at its own URL (/r/<provider>/v1): two providers can offer the same model
    name (effort variants), and a provider's file must not be able to pick another provider's upstream."""
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "fam2")
    gw = _gw(db)
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"}, headers=_auth(db, u))
        m = tc.get("/v1/models", headers=_auth(db, u))
    assert r.status_code == 403 and r.json()["error"]["code"] == "route_not_allowed"
    assert m.status_code == 200 and m.json()["data"] == []


def test_two_effort_variants_offering_the_same_model_stay_separate(env):
    """custom_vendor / _xhigh / _high / _low list the SAME model names with different request_params. Each is its
    own route with its own URL and its own request_params - no config-order choice between them."""
    s, db, pr, c = env
    tid = _add_team(db)
    for pid, effort in (("custom_vendor", "max"), ("custom_vendor_high", "high")):
        _add_item(db, tid, pid, _provider(pid, models=[{"name": "api-deepseek-4.1-flash", "request_params": {
            "chat_template_kwargs": {"thinking": True, "reasoning_effort": effort}, "max_tokens": 200000}}]))
    u = _member(db, tid, "fam3")
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert sorted(r.id for r in gw.routes_for(u)) == ["custom_vendor", "custom_vendor_high"]
    with TestClient(gw.app) as tc:
        assert tc.post("/r/custom_vendor_high/v1/chat/completions",
                       json={"model": "api-deepseek-4.1-flash", "messages": []},
                       headers=_auth(db, u)).status_code == 200
        assert tc.post("/r/custom_vendor/v1/chat/completions",
                       json={"model": "api-deepseek-4.1-flash", "messages": []},
                       headers=_auth(db, u)).status_code == 200
    by_effort = [v["chat_template_kwargs"]["reasoning_effort"] for v in seen]
    assert by_effort == ["high", "max"]                 # each URL kept its own request_params
    assert all(v["max_tokens"] == 200000 for v in seen)


def test_request_params_follow_goose_rules_declared_replaces_and_four_keys_never(env):
    """The same rule Goose applies to a custom provider's request_params (CONFIGURATION.md): a declared value
    replaces Goose's, except `messages`, `model`, `stream` and `stream_options` which it never overrides. A field
    the provider does not declare stays what the member's Goose sent."""
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor", _provider("custom_vendor", models=[{
        "name": "m", "request_params": {"model": "evil", "messages": [], "stream": True, "temperature": 0.1}}]))
    u = _member(db, tid, "fam4")
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_vendor/v1/chat/completions",
                    json={"model": "m", "messages": [{"role": "user", "content": "x"}], "temperature": 0.7,
                          "top_p": 0.9},
                    headers=_auth(db, u))
    assert r.status_code == 200
    assert seen["body"]["model"] == "m"                                  # never overridable
    assert seen["body"]["messages"] == [{"role": "user", "content": "x"}] and not seen["body"].get("stream")
    assert seen["body"]["temperature"] == 0.1                            # declared: replaces Goose's
    assert seen["body"]["top_p"] == 0.9                                  # not declared: as sent


def test_an_anthropic_provider_item_derives_an_anthropic_route(env):
    """The claude provider on this box: engine anthropic, bare-host base_url (the local proxy) -> /v1/messages."""
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_localproxy_claude", _provider(
        "custom_localproxy_claude", base="http://127.0.0.1:8000", engine="anthropic", key="CUSTOM_CLAUDE_KEY",
        models=[{"name": "claude-opus-5-5"}]))
    u = _member(db, tid, "fam5")
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["key"] = request.headers.get("x-api-key")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"id": "msg_1", "content": [{"type": "text", "text": "hello"}],
                                         "usage": {"input_tokens": 2, "output_tokens": 1},
                                         "stop_reason": "end_turn"})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    route = gw.routes[0]
    assert route.engine == "anthropic" and route.messages_path == "/v1/messages"
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_localproxy_claude/v1/chat/completions",
                    json={"model": "claude-opus-5-5", "messages": [{"role": "user", "content": "hi"}]},
                    headers=_auth(db, u))
    assert r.status_code == 200, r.text
    assert r.json()["choices"][0]["message"]["content"] == "hello"
    assert seen["url"] == "http://127.0.0.1:8000/v1/messages" and seen["key"] == "sk-claude"


def test_a_provider_whose_engine_the_gateway_does_not_speak_is_left_alone(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "ollama_local", _provider("ollama_local", base="http://127.0.0.1:11434/v1", engine="ollama"))
    routes, problems = derive_routes([db.one("SELECT team_id, name, payload FROM team_items WHERE kind='provider'")],
                                     [], set())
    assert routes == [] and problems == []              # not a problem: delivered the old way


def test_a_provider_with_no_models_is_named_not_routed(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_empty", _provider("custom_empty", models=[]))
    routes, problems = derive_routes([db.one("SELECT team_id, name, payload FROM team_items WHERE kind='provider'")],
                                     [], set())
    assert routes == [] and len(problems) == 1 and "custom_empty" in problems[0]


def test_a_provider_given_to_one_person_is_that_persons_route_only(env):
    s, db, pr, c = env
    tid = _add_team(db)
    alice = _member(db, tid, "alice_own")
    bob = _member(db, tid, "bob_own")
    db.execute("INSERT INTO user_items(user_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (alice["id"], "provider", "custom_secret",
                json.dumps({**_provider("custom_secret"), "models": ["api-deepseek-4.1-flash"]}), "manual"))
    gw = _gw(db)
    assert [r.id for r in gw.routes_for(alice)] == ["custom_secret"]
    assert gw.routes_for(bob) == []
    assert gw.routes_for(alice)[0].origin == ORIGIN_USER and gw.routes_for(alice)[0].models == ["api-deepseek-4.1-flash"]


def test_a_route_id_collision_between_two_teams_gets_a_suffix(env):
    s, db, pr, c = env
    t1, t2 = _add_team(db, "A"), _add_team(db, "B")
    _add_item(db, t1, "shared")
    _add_item(db, t2, "shared")
    routes, _ = derive_routes([dict(x) for x in db.query(
        "SELECT team_id, name, payload FROM team_items WHERE kind='provider' ORDER BY team_id")], [], set())
    assert len({r.id for r in routes}) == 2 and routes[0].id == "shared"
    assert routes[1].id.startswith("shared_t") and routes[1].team_id == t2
    # a config route with the same id is never shadowed: the derived one gets the suffix
    taken = {"shared"}
    r, _ = derive_routes([dict(x) for x in db.query(
        "SELECT team_id, name, payload FROM team_items WHERE kind='provider' ORDER BY team_id")], [], taken)
    assert all(x.id != "shared" for x in r)


# ------------------------------------------------------------------------------------- provisioning
class _FakeGateway:
    """The parts of ModelGateway provisioning uses, with one derived route."""
    listening, bound_port, enabled = True, 43210, True

    def __init__(self):
        self.routes = [object()]

    def member_token(self, uid):
        return "gwm1." + str(uid) + "." + "a" * 64

    def gateway_providers(self, u):
        return [("custom_vendor", {
            "name": "custom_vendor", "engine": "openai", "display_name": "VendorAI",
            "base_url": "http://127.0.0.1:43210/r/custom_vendor/v1",
            "models": [{"name": "api-deepseek-4.1-flash", "context_limit": 524288, "reasoning": True}],
            "supports_streaming": True, "requires_auth": True, "api_key_env": "GOOSE_WEB_MODEL_TOKEN"})]

    def manual_allowed_models(self, u):
        return set()

    def routes_for(self, u):
        return self.routes


def _providers_dir(pr, u):
    d = pr.config_dir(u) / "custom_providers"
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in d.glob("*.json")} if d.is_dir() else {}


def test_provisioning_writes_the_gateway_provider_with_the_same_id_and_no_vendor_key(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "prov_auto")
    pr.model_gateway = _FakeGateway()
    pr.provision(u)
    files = _providers_dir(pr, u)
    assert "custom_vendor" in files
    pj = files["custom_vendor"]
    assert pj["base_url"] == "http://127.0.0.1:43210/r/custom_vendor/v1"
    assert pj["api_key_env"] == "GOOSE_WEB_MODEL_TOKEN" and pj["requires_auth"] is True
    assert "sk-vendor" not in json.dumps(pj) and "gwm1." not in json.dumps(pj)
    sec = (pr.config_dir(u) / "secrets.yaml").read_text(encoding="utf-8")
    assert "GOOSE_WEB_MODEL_TOKEN" in sec and "CUSTOM_VENDOR_API_KEY" not in sec


def test_the_team_default_provider_keeps_working_with_the_same_id(env):
    """The member's config.yaml GOOSE_PROVIDER is custom_vendor (the team default): the gateway provider has that
    id, so the default model, allowed_providers and provider_groups aliases all still name a provider Goose has."""
    s, db, pr, c = env
    tid = _add_team(db, "Family", {"allowed_providers": ["custom_vendor"],
                                   "allowed_models": ["*"], "allowed_modes": ["*"],
                                   "default_provider": "custom_vendor", "default_model": "api-deepseek-4.1-flash"})
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "prov_auto2")
    pr.model_gateway = _FakeGateway()
    pr.provision(u)
    import yaml
    cfg = yaml.safe_load((pr.config_dir(u) / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["GOOSE_PROVIDER"] == "custom_vendor" and cfg["GOOSE_MODEL"] == "api-deepseek-4.1-flash"
    assert "custom_vendor" in _providers_dir(pr, u)


def test_gateway_provider_json_has_the_route_url_and_same_id(env):
    """Through the real ModelGateway.gateway_providers: same id, /r/<route>/v1 URL, models and request_params,
    the token env, never an upstream URL or a vendor key."""
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor", _provider("custom_vendor", models=[{
        "name": "api-deepseek-4.1-flash", "context_limit": 524288, "reasoning": True,
        "request_params": {"chat_template_kwargs": {"thinking": True, "reasoning_effort": "max"},
                           "max_tokens": 200000}}]))
    u = _member(db, tid, "prov_auto3")
    gw = _gw(db)
    got = gw.gateway_providers(u)
    assert len(got) == 1
    pid, pj = got[0]
    assert pid == "custom_vendor" and pj["name"] == "custom_vendor"
    assert pj["base_url"] == "http://127.0.0.1:43210/r/custom_vendor/v1"
    assert pj["api_key_env"] == "GOOSE_WEB_MODEL_TOKEN" and pj["requires_auth"] is True
    assert pj["models"][0]["request_params"]["max_tokens"] == 200000
    text = json.dumps(pj)
    assert "api.vendor.example" not in text and "CUSTOM_VENDOR_API_KEY" not in text and "sk-" not in text
    # and the member's own profile gets it: the real Profiles path
    pr.model_gateway = gw
    pr.provision(u)
    files = _providers_dir(pr, u)
    assert "custom_vendor" in files and files["custom_vendor"]["base_url"].endswith("/r/custom_vendor/v1")


# ------------------------------------------------------------------------------------- routes / models / describe
def test_models_list_on_the_scoped_url_is_that_routes_models(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "models_auto")
    gw = _gw(db)
    with TestClient(gw.app) as tc:
        r = tc.get("/r/custom_vendor/v1/models", headers=_auth(db, u))
        other = tc.get("/r/nope/v1/models", headers=_auth(db, u))
    assert r.status_code == 200 and [m["id"] for m in r.json()["data"]] == ["api-deepseek-4.1-flash"]
    assert other.status_code == 403


def test_describe_shows_derived_routes_with_origin_and_credential_state(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "desc_auto")
    gw = _gw(db)
    d = gw.describe()
    r = next(x for x in d["routes"] if x["id"] == "custom_vendor")
    assert r["origin"] == ORIGIN_TEAM and r["team"] == tid and r["provider"] == "custom_vendor"
    assert r["credentialSet"] is True


def test_a_provider_without_a_key_derives_a_route_with_no_credential(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_local", _provider("custom_local", base="http://127.0.0.1:11434/v1", key=None))
    u = _member(db, tid, "nokey_auto")
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    route = gw.routes[0]
    assert route.credential == ""
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_local/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                    headers=_auth(db, u))
    assert r.status_code == 200 and seen["auth"] is None


def test_extra_headers_of_a_provider_definition_are_sent(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_hdr", _provider("custom_hdr", extra={"headers": {"X-Tenant": "family"}}))
    u = _member(db, tid, "hdr_auto")
    seen = {}

    def handler(request):
        seen["tenant"] = request.headers.get("x-tenant")
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_hdr/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                    headers=_auth(db, u))
    assert r.status_code == 200 and seen["tenant"] == "family"


def test_a_missing_source_secret_is_upstream_auth_not_a_crash(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "nosec_auto")
    gw = _gw(db)
    gw.secret_lookup = lambda who, name: None
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_vendor/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                    headers=_auth(db, u))
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_auth"


# ------------------------------------------------------------------------------------- team policy (review 2026-12-15)
def test_a_derived_route_does_not_open_models_the_team_policy_excludes(env):
    """Review 2026-12-15 (CWE-863): adding a provider to a team's library is not permission to use every model of
    it. The member's team policy still decides: the provider must be in allowed_providers and each model must pass
    allowed_models / granted_models."""
    s, db, pr, c = env
    tid = _add_team(db, "Policy", {"allowed_providers": ["custom_vendor"], "allowed_models": ["api-glm-5.3-flash"],
                                   "allowed_modes": ["*"]})
    _add_item(db, tid, "custom_vendor", _provider("custom_vendor", models=[
        {"name": "api-deepseek-4.1-flash"}, {"name": "api-glm-5.3-flash"}]))
    u = _member(db, tid, "pol_member")
    seen = []

    def handler(request):
        seen.append(json.loads(request.content)["model"])
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert gw.allowed_models(u) == {"api-glm-5.3-flash"}
    with TestClient(gw.app) as tc:
        ok_r = tc.post("/r/custom_vendor/v1/chat/completions", json={"model": "api-glm-5.3-flash"},
                       headers=_auth(db, u))
        bad_r = tc.post("/r/custom_vendor/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                        headers=_auth(db, u))
        listed = tc.get("/r/custom_vendor/v1/models", headers=_auth(db, u))
    assert ok_r.status_code == 200 and bad_r.status_code == 403 and bad_r.json()["error"]["code"] == "route_not_allowed"
    assert seen == ["api-glm-5.3-flash"]
    assert [m["id"] for m in listed.json()["data"]] == ["api-glm-5.3-flash"]
    # the provider file lists only the allowed model too
    assert [m["name"] for m in gw.gateway_providers(u)[0][1]["models"]] == ["api-glm-5.3-flash"]


def test_a_provider_the_team_policy_does_not_allow_is_not_a_route(env):
    s, db, pr, c = env
    tid = _add_team(db, "Policy2", {"allowed_providers": ["some_other"], "allowed_models": ["*"],
                                    "allowed_modes": ["*"]})
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "pol_member2")
    gw = _gw(db)
    assert gw.allowed_models(u) == set() and gw.gateway_providers(u) == []
    with TestClient(gw.app) as tc:
        r = tc.post("/r/custom_vendor/v1/chat/completions", json={"model": "api-deepseek-4.1-flash"},
                    headers=_auth(db, u))
    assert r.status_code == 403 and r.json()["error"]["code"] == "route_not_allowed"


def test_a_model_given_to_one_person_counts_with_its_provider_only(env):
    """A provider given to one person (user_items) with models: the team allows one model, the person is given
    another with that provider. Both pass; a model given with that provider is refused for a teammate."""
    s, db, pr, c = env
    tid = _add_team(db, "Policy3", {"allowed_providers": [], "allowed_models": ["team-model"],
                                    "allowed_modes": ["*"]})
    alice = _member(db, tid, "pol_alice")
    bob = _member(db, tid, "pol_bob")
    db.execute("INSERT INTO user_items(user_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (alice["id"], "provider", "custom_own",
                json.dumps({**_provider("custom_own", models=[{"name": "own-model"}]), "models": ["own-model"]}),
                "manual"))
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    assert gw.allowed_models(alice) == {"own-model"}
    assert gw.allowed_models(bob) == set() and gw.gateway_providers(bob) == []
    with TestClient(gw.app) as tc:
        assert tc.post("/r/custom_own/v1/chat/completions", json={"model": "own-model"},
                       headers=_auth(db, alice)).status_code == 200             # allowed: the person's own provider
        assert tc.post("/r/custom_own/v1/chat/completions", json={"model": "own-model"},
                       headers=_auth(db, bob)).status_code == 403               # not bob's


def test_a_config_route_granted_by_modelroute_stays_grant_only(env):
    """A config.yaml route granted by a modelroute item is the administrator's explicit act for that route (spec 046
    A5): it is not filtered by allowed_models (its models may not even be listed there)."""
    s, db, pr, c = env
    routes = [{"id": "cfgroute", "base_url": "https://cfg.example/v1", "credential": "cfg_key", "models": ["m1"]}]
    tid = _add_team(db, "Policy4", {"allowed_providers": ["openai"], "allowed_models": ["other"],
                                    "allowed_modes": ["*"]})
    u = _member(db, tid, "pol_cfg")
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "modelroute", "cfgroute", json.dumps({"route": "cfgroute"}), "manual"))
    gw = _gw(db, routes=routes)
    db.set_setting("modelgw_credentials", {"cfg_key": "sk-cfg"})
    assert gw.manual_allowed_models(u) == {"m1"}
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions", json={"model": "m1"}, headers=_auth(db, u))
    assert r.status_code != 403


def test_a_persons_own_policy_override_restricts_their_gateway_models(env):
    """Review 2026-12-15 M1: the gateway evaluates the member's effective policy with their policy_overrides,
    as Ctx.policy_for does. A model the administrator removed for this one person is refused on the gateway."""
    s, db, pr, c = env
    tid = _add_team(db, "FamOver", {"allowed_providers": ["custom_vendor"], "allowed_models": ["*"],
                                    "allowed_modes": ["*"]})
    _add_item(db, tid, "custom_vendor", _provider("custom_vendor", models=[
        {"name": "api-deepseek-4.1-flash"}, {"name": "api-glm-5.3-flash"}]))
    u = _member(db, tid, "over_member")
    db.update_user(u["id"], policy_overrides={"allowed_models": ["api-glm-5.3-flash"]})
    seen = []

    def handler(request):
        seen.append(json.loads(request.content)["model"])
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert gw.allowed_models(u) == {"api-glm-5.3-flash"}
    with TestClient(gw.app) as tc:
        bad_r = tc.post("/r/custom_vendor/v1/chat/completions",
                        json={"model": "api-deepseek-4.1-flash"}, headers=_auth(db, u))
        ok_r = tc.post("/r/custom_vendor/v1/chat/completions",
                       json={"model": "api-glm-5.3-flash"}, headers=_auth(db, u))
        listed = tc.get("/r/custom_vendor/v1/models", headers=_auth(db, u))
    assert bad_r.status_code == 403 and bad_r.json()["error"]["code"] == "route_not_allowed"
    assert ok_r.status_code == 200 and seen == ["api-glm-5.3-flash"]
    assert [m["id"] for m in listed.json()["data"]] == ["api-glm-5.3-flash"]
    assert [m["name"] for m in gw.gateway_providers(u)[0][1]["models"]] == ["api-glm-5.3-flash"]


def test_disabling_a_member_or_demoting_an_admin_takes_effect_at_once(env):
    """Review 2026-12-15 L1: the gateway reads the identity fresh on every request - a disabled account's token
    is refused at once and a demoted administrator loses /gw/health and the admin route list at once."""
    s, db, pr, c = env
    tid = _add_team(db, "FamOff", ANY_POLICY)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "off_member")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    with TestClient(gw.app) as tc:
        assert tc.post("/r/custom_vendor/v1/chat/completions",
                       json={"model": "api-deepseek-4.1-flash"}, headers=_auth(db, u)).status_code == 200
        db.update_user(u["id"], disabled=1)
        r = tc.post("/r/custom_vendor/v1/chat/completions",
                    json={"model": "api-deepseek-4.1-flash"}, headers=_auth(db, u))
        assert r.status_code == 401 and r.json()["error"]["code"] == "gateway_unauthorized"
    a = user(db, "off_admin", role="admin")
    with TestClient(gw.app) as tc:
        assert tc.get("/gw/health", headers=_auth(db, a)).status_code == 200
        db.update_user(a["id"], role="user")
        r = tc.get("/gw/health", headers=_auth(db, a))
        assert r.status_code == 401
        assert tc.get("/v1/models", headers=_auth(db, a)).json()["data"] == []     # no grant, no route


# ------------------------------------------------------------------------------------- wiring
def test_adding_a_team_provider_item_makes_the_route_at_once(env):
    """The admin API path: POST a Provider library item to a team -> _reprovision re-derives the gateway's routes,
    the member's profile gets the gateway provider (same id), and the team's modelroute item is not needed."""
    from goose_web import api as A
    import test_team_profiles as tp
    s, db, pr, c = env
    tid = _add_team(db, "FamAPI", {"allowed_providers": ["custom_vendor"], "allowed_models": ["*"],
                                   "allowed_modes": ["*"], "default_provider": "custom_vendor",
                                   "default_model": "api-deepseek-4.1-flash"})
    u = _member(db, tid, "apifam")
    gw = _gw(db)
    c.modelgw = gw
    pr.model_gateway = gw
    with tp.client_for(c) as tc:
        h = tp.sign_in(tc, c, user(db, "admin_auto", role="admin"))
        r = tc.post(f"/api/admin/teams/{tid}/items",
                    json={"kind": "provider", "name": "custom_vendor",
                          "payload": {"providerId": "custom_vendor", "json": _provider("custom_vendor")["json"],
                                      "secretsFrom": "source", "secretKeys": ["CUSTOM_VENDOR_API_KEY"]}},
                    headers=h)
    assert r.status_code == 200, r.text
    assert any(x.id == "custom_vendor" for x in gw.routes_for(u))
    files = _providers_dir(pr, db.user_by_id(u["id"]))
    assert "custom_vendor" in files and "/r/custom_vendor/v1" in files["custom_vendor"]["base_url"]
    assert files["custom_vendor"]["api_key_env"] == "GOOSE_WEB_MODEL_TOKEN"


def test_the_relay_is_only_given_when_the_member_has_a_route(env, monkeypatch):
    s, db, pr, c = env
    tid = _add_team(db)
    member_with = _member(db, tid, "relay_with")
    member_without = user(db, "relay_without")          # no team -> no Provider library items -> no route
    _add_item(db, tid, "custom_vendor")
    gw = _gw(db)
    c.modelgw = gw
    monkeypatch.setattr(c, "classify", None, raising=False)
    monkeypatch.setattr(type(c), "classify", None, raising=False)
    spec = c.sandbox_spec(db.user_by_id(member_with["id"]))
    if spec is None:
        pytest.skip("sandbox is off on this platform")
    assert any(r["target"] == "127.0.0.1:43210" for r in spec["relays"])     # the member with a route
    other = c.sandbox_spec(db.user_by_id(member_without["id"]))
    assert not any(r["target"] == "127.0.0.1:43210" for r in other["relays"])  # a member with nothing to reach


def test_check_names_the_derived_routes(tmp_path, monkeypatch):
    """goose-web check reads the Provider library items from the database (read-only) and lists them as routes."""
    from goose_web.__main__ import _derived_routes_for_check
    from goose_web.config import load_settings
    monkeypatch.setenv("GOOSE_WEB__PATHS__PROFILES_ROOT", str(tmp_path / "profiles"))
    (tmp_path / "none.yaml").write_text("", encoding="utf-8")
    monkeypatch.setenv("GOOSE_WEB_CONFIG", str(tmp_path / "none.yaml"))
    s = load_settings()
    from goose_web.db import Database
    db = Database(s.system_dir / "goose-web.db")
    try:
        tid = _add_team(db)
        _add_item(db, tid, "custom_vendor")
        routes, problems = _derived_routes_for_check(s, set())
    finally:
        db.close()
    assert [r.id for r in routes] == ["custom_vendor"] and problems == []


def test_the_gateway_provider_file_carries_no_token(env):
    s, db, pr, c = env
    tid = _add_team(db)
    _add_item(db, tid, "custom_vendor")
    u = _member(db, tid, "notok_auto")
    gw = _gw(db)
    pid, pj = gw.gateway_providers(u)[0]
    text = json.dumps(pj)
    assert "gwm1." not in text and "_gw_token" not in text
