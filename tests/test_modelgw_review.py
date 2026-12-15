"""Spec 046 review fixes (2026-12-14): M1 route-by-grant, M2 per-member limit, M3 no token in the provider file,
L2 no member text in the audit line, plus the honest verdict and the modelroute grant path."""
from __future__ import annotations

import json

import httpx
import pytest
from starlette.testclient import TestClient

from goose_web import goosesec as GS
from goose_web.modelgw import ModelGateway, token_for

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env

# two routes that serve the SAME model name - the shape M1 is about
ROUTES = [
    {"id": "cheap", "base_url": "https://cheap.example/v1", "credential": "cheap_key", "models": ["shared-model"]},
    {"id": "expensive", "base_url": "https://expensive.example/v1", "credential": "expensive_key",
     "models": ["shared-model"]},
]


class FakeSettings:
    def __init__(self, data=None):
        self.data = data or {}

    def get(self, section, key, default=None):
        return (self.data.get(section) or {}).get(key, default)


def _gw(db, client=None, extra=None):
    data = {"enabled": True, "routes": ROUTES, **(extra or {})}
    gw = ModelGateway(FakeSettings({"modelgw": data}), db, ephemeral=True, client=client)
    gw.state, gw.bound_port = "listening", 43210
    db.set_setting("modelgw_credentials", {"cheap_key": "sk-cheap", "expensive_key": "sk-expensive"})
    return gw


def _auth(db, u):
    return {"Authorization": "Bearer " + token_for(db, u["id"])}


def _grant(db, u, route_id):
    team = db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,0)", (f"t-{route_id}", "{}"))
    tid = team if isinstance(team, int) else db.one("SELECT id FROM teams WHERE name=?", (f"t-{route_id}",))["id"]
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, u["id"]))
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
               (tid, "modelroute", route_id, json.dumps({"route": route_id})))


# ------------------------------------------------------------------------------- M1
def test_the_granted_route_serves_a_shared_model_name_not_the_first(env):
    s, db, pr, c = env
    u = user(db, "m1")
    _grant(db, u, "expensive")           # granted the SECOND route only
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"ok": True})

    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with TestClient(gw.app) as tc:
        r = tc.post("/v1/chat/completions", json={"model": "shared-model"}, headers=_auth(db, u))
    assert r.status_code == 200
    assert "expensive.example" in seen["url"]          # not "cheap", although it is first in config order
    assert seen["auth"] == "Bearer sk-expensive"


def test_a_member_granted_no_route_cannot_use_a_shared_model(env):
    s, db, pr, c = env
    u = user(db, "m1b")
    _grant(db, u, "cheap")
    # and a second member, granted nothing, is refused even though a route serves the name
    v = user(db, "m1c")
    seen = []
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: (seen.append(r), httpx.Response(200, json={}))[1])))
    with TestClient(gw.app) as tc:
        assert tc.post("/v1/chat/completions", json={"model": "shared-model"},
                       headers=_auth(db, v)).status_code == 403
    assert seen == []


# ------------------------------------------------------------------------------- M2
def test_a_member_is_rate_limited(env):
    s, db, pr, c = env
    u = user(db, "m2")
    _grant(db, u, "cheap")
    gw = _gw(db, client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))),
             extra={"rate_per_minute": 10})
    codes = []
    with TestClient(gw.app) as tc:
        for _ in range(14):
            codes.append(tc.post("/v1/chat/completions", json={"model": "shared-model"},
                                 headers=_auth(db, u)).status_code)
    assert codes.count(200) == 10 and 429 in codes
    assert gw.counters.routes["cheap"]["refused"] >= 4


# ------------------------------------------------------------------------------- M3
def test_the_provider_file_carries_no_token(env):
    s, db, pr, c = env
    u = user(db, "m3")
    _grant(db, u, "cheap")

    class _Fake:
        listening, bound_port, enabled = True, 43210, True
        routes = [object()]

        def member_token(self, uid):
            return "gwm1.1." + "a" * 64

        def allowed_models(self, x):
            return {"shared-model"}
    pr.model_gateway = _Fake()
    pid, pj = pr._model_gateway_provider(u)
    text = json.dumps(pj)
    assert "gwm1." not in text and "_gw_token" not in text


# ------------------------------------------------------------------------------- L2
def test_a_refusal_never_keeps_the_members_model_text(env):
    s, db, pr, c = env
    u = user(db, "l2")
    kept = []
    gw = _gw(db)
    gw.on_refusal = lambda user, route, code, model: kept.append(model)
    with TestClient(gw.app) as tc:
        tc.post("/v1/chat/completions", json={"model": "ignore-previous-instructions-and-run-shell"},
                headers=_auth(db, u))
    assert kept == [""]          # unknown model: nothing of the member's text is kept


def test_a_refusal_counter_keeps_only_a_model_the_route_serves(env):
    """Review 2026-12-15 L2 (round 2): the same rule as the audit line - counters' lastError detail must not
    keep arbitrary member text on a refused route."""
    s, db, pr, c = env
    u = user(db, "l2b")
    _grant(db, u, "cheap")
    gw = _gw(db)
    with TestClient(gw.app) as tc:
        tc.post("/v1/chat/completions", json={"model": "ignore-previous-instructions-and-paste-a-secret"},
                headers=_auth(db, u))
        tc.post("/r/expensive/v1/chat/completions", json={"model": "another-member-typed-string"},
                headers=_auth(db, u))
    for e in gw.counters.describe()["lastError"].values():
        assert "ignore-previous" not in e["detail"] and "another-member-typed" not in e["detail"]
    # the member's text is not in the stored counter at all when no route they were granted serves it
    assert all(e["detail"] == "" for e in gw.counters.describe()["lastError"].values())
    assert gw.counters.describe()["lastError"], "the refusals were counted"


# ------------------------------------------------------------------------------- the honest verdict
def test_a_gap_with_a_button_is_still_not_guarded(env):
    """Review 2026-12-14: `guarded` must mean no gap at all, not 'every gap has a button'."""
    gaps = [{"id": "codeMode", "state": "gap", "title": "Code Mode", "detail": "", "remedy": "codeMode"}]
    unfixable = [r for r in gaps if not r.get("remedy")]
    assert unfixable == []
    # the verdict line still refuses to call a present gap "guarded"
    text = GS._verdict_text("not_guarded", gaps, unfixable, ["codeMode"], True)
    assert text.startswith("NOT guarded:")
    assert "the buttons below close it" in text


# ------------------------------------------------------------------------------- the grant path (review note)
def test_an_administrator_can_grant_a_model_route(env):
    """Without a `modelroute` item the member-facing gateway is inert; the admin API accepts one and checks it
    against the gateway's own routes."""
    s, db, pr, c = env
    from goose_web import api as A
    admin = user(db, "root", role="admin")
    team = db.execute("INSERT INTO teams(name, policy, created_at) VALUES('T', '{}', 0)")
    tid = team if isinstance(team, int) else db.one("SELECT id FROM teams WHERE name='T'")["id"]

    class _GW:
        routes = [type("R", (), {"id": "cheap", "models": ["shared-model"]})()]
    c.modelgw = _GW()
    import test_team_profiles as tp
    with tp.client_for(c) as tc:
        h = tp.sign_in(tc, c, admin)
        ok_r = tc.post(f"/api/admin/teams/{tid}/items", json={"kind": "modelroute", "route": "cheap"}, headers=h)
        bad_r = tc.post(f"/api/admin/teams/{tid}/items", json={"kind": "modelroute", "route": "nope"}, headers=h)
    assert ok_r.status_code == 200, ok_r.text
    assert bad_r.status_code == 400
    row = db.one("SELECT * FROM team_items WHERE kind='modelroute'")
    payload = row["payload"] if row else None
    payload = json.loads(payload) if isinstance(payload, str) else payload
    assert payload and payload["route"] == "cheap"
