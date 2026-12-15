"""Spec 046 A2 as actually used on this deployment: a gateway route replaces the key-bearing provider copies.

Family held `custom_vendorai*` and `custom_localproxy_*` as library items, so each member's profile and its
secrets.yaml carried the vendor keys. Once the member has a gateway route, those items are not delivered - the
gateway holds the key, and the profile holds only the member's own token.
"""
from __future__ import annotations

import json

from goose_web.profiles import _provider_needs_a_key

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env


def test_a_provider_with_a_key_env_needs_a_key():
    assert _provider_needs_a_key({"api_key_env": "CUSTOM_VENDOR_API_KEY"}) is True
    assert _provider_needs_a_key({"api_key_env": "  "}) is False
    assert _provider_needs_a_key({"base_url": "http://127.0.0.1:11434"}) is False


def _family_with_provider(db, pr, team_name=None):
    """A team whose library holds a provider that carries a vendor key, and one member."""
    import uuid
    team_name = team_name or "T" + uuid.uuid4().hex[:8]
    tid = db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,0)", (team_name, "{}"))
    tid = tid if isinstance(tid, int) else db.one("SELECT id FROM teams WHERE name=?", (team_name,))["id"]
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "provider", "custom_vendorai",
                json.dumps({"providerId": "custom_vendorai",
                            "json": {"name": "custom_vendorai", "engine": "openai",
                                     "base_url": "https://api.vendor.example/v1",
                                     "api_key_env": "CUSTOM_VENDOR_API_KEY"}}), "manual"))
    u = user(db, "member" + team_name[1:])
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, u["id"]))
    return tid, u


class _Gateway:
    listening = True
    bound_port = 43210
    enabled = True
    routes = [object()]

    def member_token(self, uid):
        return "gwm1." + str(uid) + "." + "a" * 64

    def allowed_models(self, u):
        return {"api-deepseek-4.1-flash"}

    def relay_target(self):
        return "127.0.0.1:43210"


def _delivered_providers(pr, u) -> set[str]:
    d = pr.config_dir(u) / "custom_providers"
    return {p.stem for p in d.glob("*.json")} if d.is_dir() else set()


def test_without_a_gateway_route_the_provider_item_is_still_delivered(env):
    """No gateway: the library item is the only way this member reaches a model, so it must still be written."""
    s, db, pr, c = env
    tid, u = _family_with_provider(db, pr)
    pr.provision(u)
    assert "custom_vendorai" in _delivered_providers(pr, u)


def test_with_a_gateway_route_the_key_bearing_provider_is_not_delivered(env):
    """With a gateway route, the same library item is NOT written - the gateway holds the key instead."""
    s, db, pr, c = env
    tid, u = _family_with_provider(db, pr)
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "modelroute", "vendorai", json.dumps({"route": "vendorai"}), "manual"))
    pr.model_gateway = _Gateway()
    pr.provision(u)
    delivered = _delivered_providers(pr, u)
    assert "custom_vendorai" not in delivered, "the key-bearing copy must not reach the profile"
    assert "goose-web-models" in delivered, "the gateway provider must"


def test_a_provider_without_a_key_is_still_delivered(env):
    """A local model server carries no secret: a gateway route must not take it away."""
    s, db, pr, c = env
    tid, u = _family_with_provider(db, pr)
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "provider", "local_ollama",
                json.dumps({"providerId": "local_ollama",
                            "json": {"name": "local_ollama", "engine": "openai",
                                     "base_url": "http://127.0.0.1:11434/v1"}}), "manual"))
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "modelroute", "vendorai", json.dumps({"route": "vendorai"}), "manual"))
    pr.model_gateway = _Gateway()
    pr.provision(u)
    delivered = _delivered_providers(pr, u)
    assert "local_ollama" in delivered


def test_the_members_secrets_do_not_get_the_vendor_key(env):
    """The decisive one: with a gateway route, the profile's secrets.yaml must not receive the vendor key."""
    s, db, pr, c = env
    tid, u = _family_with_provider(db, pr)
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "modelroute", "vendorai", json.dumps({"route": "vendorai"}), "manual"))
    pr.model_gateway = _Gateway()
    pr.provision(u)
    secrets_path = pr.config_dir(u) / "secrets.yaml"
    body = secrets_path.read_text(encoding="utf-8") if secrets_path.is_file() else ""
    assert "CUSTOM_VENDOR_API_KEY" not in body
    assert "GOOSE_WEB_MODEL_TOKEN" in body
