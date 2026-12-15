"""Spec 046 A1/A2/A5: the model gateway is relayed, and a sandboxed member's provider points at it.

The relay itself is spec 014's (test_compat_relay.py); what is new here is that the gateway's port reaches
`relay_specs` without a second config list, and that the provider a member is given carries the gateway's URL, the
member's own token and never a vendor credential.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from goose_web import relay as rl

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env

ROUTES = [{"id": "vendorai", "base_url": "https://vendorai-api.example.edu/v1", "credential": "vendorai_api",
           "models": ["gpt-oss-120b", "qwen3-235b"]}]


class _FakeGateway:
    """The parts of ModelGateway the context and provisioning use."""
    def __init__(self, port=43210, listening=True, routes=None):
        self.listening = listening
        self.bound_port = port
        self.routes = routes if routes is not None else [object()]
        self.enabled = True

    def relay_target(self):
        return f"127.0.0.1:{self.bound_port}" if (self.enabled and self.listening and self.bound_port) else None

    def member_token(self, uid):
        return f"gwm1.{uid}." + "a" * 64

    def allowed_models(self, u):
        return {"gpt-oss-120b", "qwen3-235b"}


# ------------------------------------------------------------------ the relay target is derived
def test_gateway_port_reaches_relay_specs_without_a_config_edit(env, monkeypatch):
    s, db, pr, c = env
    c.modelgw = _FakeGateway()
    monkeypatch.setattr(c, "classify", None, raising=False)
    monkeypatch.setattr(type(c), "classify", None, raising=False)
    sandbox = c.sandbox_spec(user(db, "ray"))
    targets = sandbox["relay_targets"]
    assert "127.0.0.1:43210" in targets
    assert sandbox["relays"], "the gateway target must produce a forwarder"
    assert any(r["target"] == "127.0.0.1:43210" for r in sandbox["relays"])


def test_no_relay_when_the_gateway_is_off(env, monkeypatch):
    s, db, pr, c = env
    c.modelgw = _FakeGateway(listening=False)
    monkeypatch.setattr(type(c), "classify", None, raising=False)
    sandbox = c.sandbox_spec(user(db, "ray2"))
    assert not any(t == "127.0.0.1:43210" for t in sandbox["relay_targets"])


def test_no_relay_when_no_route_is_configured(env, monkeypatch):
    s, db, pr, c = env
    c.modelgw = _FakeGateway(routes=[])
    monkeypatch.setattr(type(c), "classify", None, raising=False)
    sandbox = c.sandbox_spec(user(db, "ray3"))
    assert not any(t == "127.0.0.1:43210" for t in sandbox["relay_targets"])


# ------------------------------------------------------------------ the provider a member is given
def test_provider_carries_the_gateway_url_token_and_no_vendor_key(env):
    s, db, pr, c = env
    pr.model_gateway = _FakeGateway()
    u = user(db, "prov")
    pid, pj = pr._model_gateway_provider(u)
    assert pid == "goose-web-models"
    assert pj["base_url"] == "http://127.0.0.1:43210/v1"
    assert pj["requires_auth"] is True
    assert pj["api_key_env"] == "GOOSE_WEB_MODEL_TOKEN"
    assert sorted(m["name"] for m in pj["models"]) == ["gpt-oss-120b", "qwen3-235b"]
    text = json.dumps(pj)
    assert "vendorai" not in text            # no upstream base URL or host in the profile (A2)
    assert "sk-" not in text
    # M3 (review 2026-12-14): the member's token is not in this file - it lives in secrets.yaml, which is never
    # exported, so sharing or exporting this library item cannot leak a replayable credential.
    assert "_gw_token" not in pj and "gwm1." not in text
    assert pj["api_key_env"] == "GOOSE_WEB_MODEL_TOKEN"


def test_no_provider_for_an_administrator(env):
    s, db, pr, c = env
    pr.model_gateway = _FakeGateway()
    admin = user(db, "theboss", role="admin")
    assert pr._model_gateway_provider(admin) is None


def test_no_provider_when_the_gateway_is_off(env):
    s, db, pr, c = env
    pr.model_gateway = _FakeGateway(listening=False)
    assert pr._model_gateway_provider(user(db, "prov2")) is None


def test_no_provider_when_no_model_is_allowed(env):
    s, db, pr, c = env

    class _None(_FakeGateway):
        def allowed_models(self, u):
            return set()
    pr.model_gateway = _None()
    assert pr._model_gateway_provider(user(db, "prov3")) is None


# ------------------------------------------------------------------ the forwarder rewrite
def test_profile_url_is_rewritten_to_the_members_forwarder():
    """What provisioning does with the provider text: 127.0.0.1:<port> becomes 127.64.x.y:<port> in that member's
    profile, so the same provider file works for every member (A1)."""
    specs = rl.relay_specs("GooseWeb.t", 7, ["127.0.0.1:43210"])
    mapping = {r["target"]: r["listen"] for r in specs}
    text = json.dumps({"base_url": "http://127.0.0.1:43210/v1"})
    out = rl.rewrite_text(text, mapping)
    assert "127.0.0.1:43210" not in out
    assert mapping["127.0.0.1:43210"] in out
    # and back again when the member stops being sandboxed
    assert "127.0.0.1:43210" in rl.rewrite_text(out, {v: k for k, v in mapping.items()})
