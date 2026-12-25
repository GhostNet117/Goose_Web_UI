"""Spec 043: Prompt Guard for all of Goose - the master switch pinned in the environment (with the ownership rules of
spec 026), Code Mode switched off through Goose's extensions API and pinned off for members, the periodic check, and
the coverage report of Admin > Prompt guard. Never touches the real Windows user environment: a fake store is passed
explicitly (and tests/conftest.py makes the real one refuse)."""
import json
from types import SimpleNamespace

import pytest
import yaml

from goose_web import goosesec as GS
from goose_web import policy as pol
from goose_web import workers as wk
from goose_web.app import native_check_seconds

import test_goosesec as T
from test_goosesec import ENDPOINT, FakeUp, fake_ctx, member, native_admin
from test_team_profiles import client_for, sign_in, team, user

env = T.env
OVR = GS.OVERRIDE


class FakeEnv:
    """The Windows user environment, in memory."""

    def __init__(self, values=None):
        self.values, self.sets, self.deletes = dict(values or {}), [], []

    def get(self, name):
        return self.values.get(name)

    def set(self, name, value):
        self.values[name] = value
        self.sets.append((name, value))

    def delete(self, name):
        self.values.pop(name, None)
        self.deletes.append(name)

    def names(self, prefix):
        return {k: v for k, v in self.values.items() if k.upper().startswith(prefix.upper())}


class ExtUp(FakeUp):
    """FakeUp plus Goose's extensions API (config/extensions/list, set-enabled) over config.yaml's extensions map."""

    async def request(self, method, params=None, timeout=None):
        params = dict(params or {})
        if method.endswith("config/extensions/list"):
            self.calls.append(("ext-list", None, False))
            exts = self.cfg().get("extensions") or {}
            return {"extensions": [{"configKey": k, "enabled": bool(e.get("enabled")),
                                    "extension": {"name": e.get("name", k), "type": "platform"}}
                                   for k, e in exts.items()]}
        if method.endswith("config/extensions/set-enabled"):
            self.calls.append(("ext-set", params["configKey"], params["enabled"]))
            cfg = self.cfg()
            cfg["extensions"][params["configKey"]]["enabled"] = params["enabled"]
            (self.dir / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
            return {}
        return await super().request(method, params, timeout)


def with_code_mode(cdir, enabled=True):
    p = cdir / "config.yaml"
    cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    cfg.setdefault("extensions", {})["code_execution"] = {"enabled": enabled, "type": "platform",
                                                          "name": "code_execution", "bundled": True}
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")


async def apply(s, db, up, admin, cdir, **kw):
    return await GS.apply_native(db=db, settings=s, upstream=up, config_dir=cdir, user=admin, endpoint=ENDPOINT,
                                 goose_version="1.61.1", **kw)


def plan_for(db, admin):
    return GS.profile_plan(GS.load(db), native=True, token=GS.token_for(db, admin["id"]), endpoint=ENDPOINT)


# ------------------------------------------------------------------ settings and plan
def test_new_settings_defaults_validation_and_summary(env):
    s, db, pr, c = env
    cfg = GS.load(db)
    assert cfg["pinEnvironment"] is True and cfg["blockCodeMode"] is False     # upgrade: Code Mode left as it is
    with pytest.raises(GS.SettingsError):
        GS.clean({"pinEnvironment": "yes"})
    with pytest.raises(GS.SettingsError):
        GS.clean({"blockCodeMode": 1})
    sm = GS.summary(GS.clean({"blockCodeMode": True}))
    assert sm["blockCodeMode"] is True and sm["pinEnvironment"] is True
    db.set_setting(GS.SETTING, {"enabled": True, "blockCodeMode": "garbage"})   # unreadable: key by key
    assert GS.load(db)["blockCodeMode"] is False and GS.load(db)["enabled"] is True


def test_plan_pins_the_master_switch_and_says_when_code_mode_is_off():
    p = GS.profile_plan(GS.clean({}), native=True, token="t", endpoint=ENDPOINT)
    assert p["pin"] == {OVR: "true"} and OVR not in p["env"] and p["codeModeOff"] is False   # env: spec 026 values
    p = GS.profile_plan(GS.clean({"pinEnvironment": False}), native=True, token="t", endpoint=ENDPOINT)
    assert p["pin"] == {} and OVR not in p["env"]
    p = GS.profile_plan(GS.clean({"blockCodeMode": True}), native=False, token=None, endpoint=None)
    assert p["codeModeOff"] is True
    p = GS.profile_plan(GS.clean({"enabled": False, "blockCodeMode": True}), native=True, token="t", endpoint=ENDPOINT)
    assert p["pin"] == {} and p["env"] == {} and p["codeModeOff"] is False   # off means off: nothing is pinned


def test_weakening_values_are_named():
    assert "off" in GS.weakening(OVR, "false")
    assert GS.weakening(OVR, "true") == "" and GS.weakening(OVR, "TRUE ") == ""
    assert "ignores" in GS.weakening(OVR, "maybe")
    assert "off" in GS.weakening("SECURITY_PROMPT_ENABLED", "0")
    assert "classifier" in GS.weakening("SECURITY_PROMPT_CLASSIFIER_ENABLED", "false")
    assert "threshold" in GS.weakening("SECURITY_PROMPT_THRESHOLD", "0.95", 0.8)
    assert GS.weakening("SECURITY_PROMPT_THRESHOLD", "0.5", 0.8) == ""          # stricter is fine
    assert GS.weakening("SECURITY_PROMPT_CLASSIFIER_ENDPOINT", "http://evil/classify")
    assert GS.weakening("SECURITY_UNRELATED", "x") == ""


def test_the_test_session_never_gets_the_real_user_environment(env):
    s, db, pr, c = env
    s.data["guard"]["native_env"] = True      # even a settings object that says yes
    assert GS.user_env_store(s) is None       # tests/conftest.py's GOOSE_WEB__GUARD__NATIVE_ENV=false wins
    with pytest.raises(AssertionError):
        GS.UserEnv().set(OVR, "true")         # and the real store refuses to write in a test


def test_native_check_interval():
    mk = lambda v: SimpleNamespace(get=lambda sec, key, default=None: v)   # noqa: E731
    assert native_check_seconds(mk(5)) == 300 and native_check_seconds(mk(0)) == 0
    assert native_check_seconds(mk(0.2)) == 60 and native_check_seconds(mk("x")) == 300


# ------------------------------------------------------------------ the environment pin (native profile)
async def test_native_pin_is_written_put_back_and_removed(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    up, store = ExtUp(cdir), FakeEnv()
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert st["ok"] and store.values == {OVR: "true"} and st["envPin"] == {OVR: "true"}
    assert f"{OVR} pinned in the user environment" in st["changed"]
    assert GS.native_drift(cdir, plan_for(db, admin), GS.native_state(db), env_store=store) == []
    store.values.pop(OVR)                                          # an agent removed it
    drift = GS.native_drift(cdir, plan_for(db, admin), GS.native_state(db), env_store=store)
    assert drift == [f"{OVR} removed outside Goose Web (user environment)"]
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert store.values[OVR] == "true" and OVR in st["reasserted"]
    store.values[OVR] = "false"                                    # or switched it off
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert store.values[OVR] == "true" and any("changed outside" in x for x in st["changed"])
    GS.save(db, GS.clean({"enabled": False}))                      # the administrator switches it all off
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert st["ok"] and OVR not in store.values and st["envPin"] == {} and OVR in store.deletes


async def test_native_pin_of_someone_else_is_kept_unless_taken_over(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    up, store = ExtUp(cdir), FakeEnv({OVR: "false"})
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert st["ok"] and store.values[OVR] == "false" and st["envForeign"] == [OVR] and store.sets == []
    assert GS.native_drift(cdir, plan_for(db, admin), GS.native_state(db), env_store=store) == []   # kept: no drift
    st = await apply(s, db, up, admin, cdir, env_store=store, adopt=True)
    assert store.values[OVR] == "true" and st["envForeign"] == [] and st["envReplaced"] == {OVR: "false"}
    GS.save(db, GS.clean({"enabled": False}))
    await apply(s, db, up, admin, cdir, env_store=store)
    assert OVR not in store.values                                  # taken over = Goose Web's: removed when off


async def test_native_pin_removal_leaves_a_value_someone_changed(env, tmp_path):
    """Review A9: switching off removes the pin only while it still holds exactly what Goose Web wrote."""
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    up, store = ExtUp(cdir), FakeEnv()
    await apply(s, db, up, admin, cdir, env_store=store)
    store.values[OVR] = "TRUE"                                     # someone else's value now
    GS.save(db, GS.clean({"enabled": False}))
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert store.values[OVR] == "TRUE" and store.deletes == [] and st["envPin"] == {}
    assert any("left in the user environment" in x for x in st["changed"])


async def test_native_pin_equal_value_never_written_stays_the_administrators(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    up, store = ExtUp(cdir), FakeEnv({OVR: "true"})
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert st["envPin"] == {} and store.sets == []
    GS.save(db, GS.clean({"enabled": False}))
    await apply(s, db, up, admin, cdir, env_store=store)
    assert store.values == {OVR: "true"} and store.deletes == []    # R-4: his own value stays


async def test_native_pin_is_applied_even_when_goose_cannot_be_asked(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    store = FakeEnv()
    st = await apply(s, db, ExtUp(cdir, fail=ConnectionError("worker down")), admin, cdir, env_store=store)
    assert st["ok"] is False and store.values == {OVR: "true"}     # the next Goose that starts is still covered


async def test_native_sync_uses_the_store_and_the_pin_counts_as_drift(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    up = ExtUp(cdir)
    fc, notices, worker = fake_ctx(s, db, pr, up)
    fc.env_store = FakeEnv()
    st = await GS.sync_native(fc)
    assert st["ok"] and fc.env_store.values == {OVR: "true"}
    up.calls.clear()
    assert (await GS.sync_native(fc))["ok"] and up.calls == []      # nothing differs: Goose not asked
    fc.env_store.values.clear()
    st = await GS.sync_native(fc)
    assert fc.env_store.values == {OVR: "true"} and OVR in st["reasserted"]
    assert any("put back" in n["params"]["message"] and OVR in n["params"]["message"] for n in notices)


# ------------------------------------------------------------------ Code Mode
async def test_native_code_mode_switched_off_put_back_and_restored(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, True)
    up = ExtUp(cdir)
    GS.save(db, GS.clean({"blockCodeMode": True}))
    st = await apply(s, db, up, admin, cdir)
    assert st["ok"] and ("ext-set", "code_execution", False) in up.calls
    assert up.cfg()["extensions"]["code_execution"]["enabled"] is False
    assert st["codeMode"] == {"off": True, "was": True, "key": "code_execution"}
    assert "code_execution switched off (Code Mode)" in st["changed"]
    assert GS.native_drift(cdir, plan_for(db, admin), GS.native_state(db)) == []
    with_code_mode(cdir, True)                                   # switched on again outside Goose Web
    assert GS.native_drift(cdir, plan_for(db, admin), GS.native_state(db)) == \
        ["code_execution on (switched on outside Goose Web)"]
    st = await apply(s, db, up, admin, cdir)
    assert up.cfg()["extensions"]["code_execution"]["enabled"] is False and "code_execution" in st["reasserted"]
    GS.save(db, GS.clean({"blockCodeMode": False}))
    up.calls.clear()
    st = await apply(s, db, up, admin, cdir)
    assert ("ext-set", "code_execution", True) in up.calls and st["codeMode"] == {}
    assert up.cfg()["extensions"]["code_execution"]["enabled"] is True   # back as it was


async def test_native_code_mode_that_was_off_is_never_switched_on(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, False)
    up = ExtUp(cdir)
    GS.save(db, GS.clean({"blockCodeMode": True}))
    st = await apply(s, db, up, admin, cdir)
    assert st["codeMode"] == {"off": True, "was": False, "key": "code_execution"}
    assert not [x for x in up.calls if x[0] == "ext-set"]
    GS.save(db, GS.clean({"blockCodeMode": False}))
    st = await apply(s, db, up, admin, cdir)
    assert not [x for x in up.calls if x[0] == "ext-set"] and st["codeMode"] == {}
    assert up.cfg()["extensions"]["code_execution"]["enabled"] is False


async def test_native_code_mode_that_does_not_switch_off_is_a_failure(env, tmp_path):
    s, db, pr, c = env
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, True)

    class Stubborn(ExtUp):
        async def request(self, method, params=None, timeout=None):
            if method.endswith("config/extensions/set-enabled"):
                self.calls.append(("ext-set", params["configKey"], params["enabled"]))
                return {}                                      # Goose answers, but nothing changes
            return await super().request(method, params, timeout)
    GS.save(db, GS.clean({"blockCodeMode": True}))
    st = await apply(s, db, Stubborn(cdir), admin, cdir)
    assert st["ok"] is False and "still enabled" in st["error"]


def test_members_get_code_mode_pinned_off_and_cannot_switch_it_on(env):
    s, db, pr, c = env
    u = user(db, "bob")
    tid = team(db, "Shell", {**T.ANYCHAT, "allow_shell": True, "extensions_edit": True})
    db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, u["id"]))
    pr.provision(u)
    assert c.policy_for(u)["code_mode"] is True
    GS.save(db, GS.clean({"blockCodeMode": True}))
    changes = pr.provision(u)
    cfg, _sec = T.read(pr, u)
    assert cfg["extensions"]["code_execution"]["enabled"] is False
    assert any("code_execution" in x for x in changes)
    policy = c.policy_for(u)
    assert policy["code_mode"] is False
    for method, params in ((pol.P + "config/extensions/set-enabled", {"configKey": "code_execution", "enabled": True}),
                           (pol.P + "config/extensions/remove", {"configKey": "code_execution"}),
                           (pol.P + "config/extensions/add", {"extension": {"name": "code_execution",
                                                                             "type": "platform"}})):
        with pytest.raises(pol.Denied, match="Code Mode is switched off"):
            pol.check(method, params, is_admin=False, policy=policy, roots=[])
    with pytest.raises(pol.Denied, match="Code Mode is switched off"):
        pol.check_enabled_extensions([{"name": "code_execution", "type": "platform"}], policy)
    # independent review A1: the Extension Manager switches a disabled extension on for a running session, so it goes
    # with Code Mode while the switch is on
    assert cfg["extensions"]["extensionmanager"]["enabled"] is False
    with pytest.raises(pol.Denied, match="Code Mode is switched off"):
        pol.check(pol.P + "config/extensions/set-enabled", {"configKey": "extensionmanager", "enabled": True},
                  is_admin=False, policy=policy, roots=[])
    # other shell extensions are unchanged by the switch
    pol.check(pol.P + "config/extensions/set-enabled", {"configKey": "developer", "enabled": True}, is_admin=False,
              policy=policy, roots=[])
    GS.save(db, GS.clean({"blockCodeMode": False}))
    pr.provision(u)
    cfg, _sec = T.read(pr, u)
    assert cfg["extensions"].get("code_execution", {}).get("enabled") is not False   # restored
    assert cfg["extensions"]["extensionmanager"]["enabled"] is True                 # and the Extension Manager
    assert c.policy_for(u)["code_mode"] is True


def test_an_isolated_administrator_profile_is_pinned_too(env):
    """Re-review R2: an administrator with an isolated profile is provisioned from ADMIN_POLICY; the switch reaches it."""
    s, db, pr, c = env
    adm = user(db, "iso-admin", role="admin")
    assert pol.effective_policy(adm, [], code_mode=False)["code_mode"] is False
    GS.save(db, GS.clean({"blockCodeMode": True}))
    pr.provision(adm)
    cfg, _sec = T.read(pr, adm)
    assert cfg["extensions"]["code_execution"]["enabled"] is False


def test_a_policy_built_before_1_29_still_allows_code_mode():
    old = {"allow_shell": True, "extensions_edit": True}               # no code_mode key at all
    assert pol.missing(old, pol.extension_requires("code_execution")) == []
    assert pol.missing({"allow_shell": True, "code_mode": False}, pol.extension_requires("code_execution")) == ["code_mode"]
    assert pol.extension_needs("code_execution") == ["allow_shell"]   # the team permissions are unchanged
    assert pol.effective_policy({"role": "admin"}, [])["code_mode"] is True


def test_native_worker_gets_only_the_master_switch(env, tmp_path):
    s, db, pr, c = env
    wm = wk.WorkerManager(s)
    sec = {OVR: "true", "SECURITY_PROMPT_CLASSIFIER_TOKEN": "member-token", "SECURITY_PROMPT_ENABLED": "true"}
    e = wm._env(wk.Worker(key="root", username="root", path_root=None, native=True, security_env=sec))
    assert e[OVR] == "true" and e.get("SECURITY_PROMPT_CLASSIFIER_TOKEN") != "member-token"


# ------------------------------------------------------------------ coverage
def cov_ctx(s, db, pr, listening=True, store=None):
    s.data["guard"]["native_profile"] = True
    describe = {"state": "listening" if listening else "unavailable", "reason": "" if listening else "port in use",
                "endpoint": ENDPOINT if listening else None, "lastRequest": None}
    return SimpleNamespace(db=db, settings=s, profiles=pr, env_store=store,
                           classify=SimpleNamespace(endpoint=ENDPOINT if listening else None,
                                                    describe=lambda: describe))


def rows(cov):
    return {r["id"]: r for r in cov["rows"]}


async def test_coverage_names_every_gap_and_closes_them(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GS, "machine_env", lambda prefix="SECURITY_": {})
    monkeypatch.delenv(OVR, raising=False)
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, True)
    store = FakeEnv()
    fc = cov_ctx(s, db, pr, store=store)
    cov = GS.coverage(fc)
    r = rows(cov)
    assert cov["overall"] == "gaps"
    assert r["codeMode"]["state"] == "gap" and "NOT seen" in r["codeMode"]["detail"]
    assert r["unattended"]["state"] == "gap" and "only LOGS" in r["unattended"]["detail"]
    assert r["native"]["state"] == "gap" and r["pin"]["state"] == "gap" and r["classifier"]["state"] == "ok"
    # close every gap: apply with Code Mode off and the reviewer on for the administrator's profile, and the
    # administrator's Extension Manager switched off (re-review R1: no entry means Goose's default, which is ON)
    GS.save(db, GS.clean({"blockCodeMode": True, "adversary": {"native": True}}))
    p = cdir / "config.yaml"
    cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
    cfg["extensions"]["extensionmanager"] = {"enabled": False, "type": "platform", "name": "extensionmanager"}
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    up = ExtUp(cdir)
    st = await apply(s, db, up, admin, cdir, env_store=store)
    assert st["ok"]
    r = rows(GS.coverage(fc))
    assert {k: v["state"] for k, v in r.items() if v["state"] == "gap"} == {}
    assert r["pin"]["state"] == "ok" and r["codeMode"]["state"] == "ok" and r["unattended"]["state"] == "ok"
    store.values[OVR] = "false"                                  # someone else's value now
    r = rows(GS.coverage(fc))
    assert r["pin"]["state"] == "gap" and r["conflicts"]["state"] == "gap" and OVR in r["conflicts"]["detail"]
    GS.save(db, GS.clean({"enabled": False}))
    assert GS.coverage(fc)["overall"] == "off"


async def test_coverage_is_a_gap_while_the_extension_manager_can_undo_the_switch(env, tmp_path, monkeypatch):
    """Review A1/A10: Code Mode off but the administrator's Extension Manager on; adversary review that does not see
    Code Mode; an administrator's Goose that is not pinned."""
    s, db, pr, c = env
    monkeypatch.setattr(GS, "machine_env", lambda prefix="SECURITY_": {})
    monkeypatch.delenv(OVR, raising=False)
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, True)
    p = cdir / "config.yaml"
    cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
    cfg["extensions"]["extensionmanager"] = {"enabled": True, "type": "platform", "name": "extensionmanager"}
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    store = FakeEnv()
    GS.save(db, GS.clean({"blockCodeMode": True}))
    await apply(s, db, ExtUp(cdir), admin, cdir, env_store=store)
    r = rows(GS.coverage(cov_ctx(s, db, pr, store=store)))
    assert r["codeMode"]["state"] == "gap" and "Extension Manager" in r["codeMode"]["detail"]
    GS.save(db, GS.clean({"blockCodeMode": False, "adversary": {"native": True}}))       # reviewer without Code Mode
    r = rows(GS.coverage(cov_ctx(s, db, pr, store=store)))
    assert r["unattended"]["state"] == "gap" and "execute_javascript" in r["unattended"]["detail"]
    GS.save(db, GS.clean({"adversary": {"native": True, "tools": "shell, execute_javascript"}}))
    assert rows(GS.coverage(cov_ctx(s, db, pr, store=store)))["unattended"]["state"] == "ok"
    s.data["guard"]["native_env"] = False                                                # not pinned: a gap
    # FIX 2026-12-25: A10 is the Windows rule (guard.native_env is the Windows user environment); off Windows the
    # pin row is a note when no store exists (tests/test_prompt_guard_model_coverage.py). Same check on every system.
    monkeypatch.setattr(GS, "_is_windows", lambda: True)
    r = rows(GS.coverage(cov_ctx(s, db, pr, store=None)))
    assert r["pin"]["state"] == "gap"


async def test_coverage_counts_a_missing_extension_manager_entry_as_on(env, tmp_path, monkeypatch):
    """Third review (F1, re-review R1): Goose turns its bundled Extension Manager on when config.yaml has no entry for
    it (or one without a literal `enabled: false`), so Code Mode switched off is still a gap there."""
    s, db, pr, c = env
    monkeypatch.setattr(GS, "machine_env", lambda prefix="SECURITY_": {})
    monkeypatch.delenv(OVR, raising=False)
    admin, cdir = native_admin(db, tmp_path)
    with_code_mode(cdir, True)
    p = cdir / "config.yaml"
    assert "extensionmanager" not in (yaml.safe_load(p.read_text(encoding="utf-8")).get("extensions") or {})
    store = FakeEnv()
    GS.save(db, GS.clean({"blockCodeMode": True}))
    await apply(s, db, ExtUp(cdir), admin, cdir, env_store=store)
    r = rows(GS.coverage(cov_ctx(s, db, pr, store=store)))
    assert r["codeMode"]["state"] == "gap" and "Extension Manager" in r["codeMode"]["detail"]
    for entry, state in (({"type": "platform", "name": "extensionmanager"}, "gap"),          # no `enabled` key
                         ({"enabled": "false", "type": "platform"}, "gap"),                     # not a literal false
                         ({"enabled": False, "type": "platform", "name": "extensionmanager"}, "ok")):
        cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
        cfg["extensions"]["extensionmanager"] = entry
        p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        assert rows(GS.coverage(cov_ctx(s, db, pr, store=store)))["codeMode"]["state"] == state, entry


def test_coverage_without_listener_says_goose_falls_back_to_patterns(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GS, "machine_env", lambda prefix="SECURITY_": {"SECURITY_PROMPT_ENABLED": "false"})
    native_admin(db, tmp_path)
    r = rows(GS.coverage(cov_ctx(s, db, pr, listening=False)))
    assert r["classifier"]["state"] == "gap" and "patterns only" in r["classifier"]["detail"]
    assert r["conflicts"]["state"] == "gap" and "machine environment" in r["conflicts"]["detail"]


def test_api_view_carries_the_coverage(env):
    s, db, pr, c = env
    admin = user(db, "root", role="admin")
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        v = tc.get("/api/admin/goose-security", headers=h).json()
        assert v["coverage"]["overall"] in ("on", "gaps", "off") and isinstance(v["coverage"]["rows"], list)
        assert v["settings"]["pinEnvironment"] is True and v["settings"]["blockCodeMode"] is False
        r = tc.put("/api/admin/goose-security", json={"settings": {"blockCodeMode": True}}, headers=h)
        assert r.status_code == 200 and r.json()["settings"]["blockCodeMode"] is True
        row = db.query("SELECT detail FROM audit WHERE action='goosesec.update' ORDER BY id DESC LIMIT 1")[0]
        assert row["detail"]["blockCodeMode"] is True
        r = tc.put("/api/admin/goose-security", json={"settings": {"pinEnvironment": "no"}}, headers=h)
        assert r.status_code == 400
    m = member(db, "carol")
    with client_for(c) as tc:
        h = sign_in(tc, c, m)
        assert tc.get("/api/admin/goose-security", headers=h).status_code == 403
    assert json.dumps(GS.summary(GS.load(db)))   # still serialisable
