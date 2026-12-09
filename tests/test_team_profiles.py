"""Spec 009: team profiles with least privilege (one team per user, deny by default, team hints are final,
the hints-file lock, team folders, team default model, migration)."""
import json
import os
import sqlite3

import pytest
import yaml
from starlette.applications import Starlette
from starlette.testclient import TestClient

from goose_web import api, security
from goose_web import policy as pol
from goose_web.auth import AuthService
from goose_web.config import load_settings
from goose_web.context import Ctx, HTTPError
from goose_web.db import Database
from goose_web.profiles import GW_HINTS_FILENAME, HINTS_HEADER, Profiles
from goose_web.workers import Worker, WorkerManager

PW = "Blue-Kettle-42"
P = "_goose/unstable/"
ANYCHAT = {"allowed_providers": ["*"], "allowed_models": ["*"], "allowed_modes": ["*"]}


class _Workers:
    def get(self, key):
        return None


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("GOOSE_WEB__PATHS__PROFILES_ROOT", str(tmp_path / "profiles"))
    (tmp_path / "none.yaml").write_text("", encoding="utf-8")   # GOOSE_WEB_CONFIG must exist (A-10)
    monkeypatch.setenv("GOOSE_WEB_CONFIG", str(tmp_path / "none.yaml"))
    s = load_settings()
    db = Database(tmp_path / "gw.db")
    pr = Profiles(s, db)
    c = Ctx(settings=s, db=db, auth=AuthService(db, s), profiles=pr, workers=_Workers(), hub=None, version="t")
    yield s, db, pr, c
    db.close()


def team(db, name, policy=None):
    return db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,0)", (name, json.dumps(policy or {})))


def user(db, name, role="user", **kw):
    return db.user_by_id(db.create_user(username=name, role=role, password_hash=security.hash_password(PW), **kw))


def client_for(c):
    async def on_http_error(request, exc):
        return exc.response()
    app = Starlette(routes=api.routes, exception_handlers={HTTPError: on_http_error})
    app.state.ctx = c
    return TestClient(app, base_url="http://localhost")


def sign_in(tc, c, u) -> dict:
    token, csrf = c.auth.create_session(u, "127.0.0.1", "pytest", "password")
    tc.cookies.set(c.cookie_name, token)
    return {"x-csrf-token": csrf}


# ------------------------------------------------------------------ policy: deny by default, Any, chat gate
def test_new_team_allows_nothing_and_cannot_chat():
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {}}])
    assert not any(e[k] for k in pol.BOOL_KEYS)
    assert e["allowed_models"] == [] and e["chat_blocked"]
    with pytest.raises(pol.Denied, match="no providers"):
        pol.check("session/new", {}, is_admin=False, policy=e, roots=["/x"])


def test_no_team_can_read_but_not_chat():
    e = pol.effective_policy({"role": "user"}, [])
    assert e["no_team"] and e["chat_blocked"] == pol.NO_TEAM_REASON
    for m in ("session/new", "session/prompt", "session/fork"):
        with pytest.raises(pol.Denied, match="not in a team"):
            pol.check(m, {"sessionId": "s"}, is_admin=False, policy=e, roots=["/x"])
    pol.check("session/list", {}, is_admin=False, policy=e, roots=["/x"])     # old chats stay readable


def test_any_and_explicit_lists():
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {
        "allowed_providers": ["*"], "allowed_models": ["m1"], "allowed_modes": ["approve"]}}])
    assert e["chat_blocked"] == ""
    chk = lambda m, p: pol.check(m, p, is_admin=False, policy=e, roots=["/x"])  # noqa: E731
    chk("session/set_config_option", {"configId": "provider", "value": "anything"})
    chk("session/set_config_option", {"configId": "model", "value": "m1"})
    for m, p in (("session/set_config_option", {"configId": "model", "value": "m2"}),
                 ("session/set_mode", {"modeId": "auto"}),
                 ("session/set_config_option", {"configId": "mode", "value": "auto"})):
        with pytest.raises(pol.Denied):
            chk(m, p)


def test_config_writes_checked_and_hints_key_locked():
    e = {**pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {
        **ANYCHAT, "allowed_models": ["m1"], "config_edit": True, "providers_edit": True}}])}
    chk = lambda m, p: pol.check(m, p, is_admin=False, policy=e, roots=["/x"])  # noqa: E731
    with pytest.raises(pol.Denied, match="managed by Goose Web"):
        chk(P + "config/upsert", {"key": "CONTEXT_FILE_NAMES", "value": ["AGENTS.md"]})
    with pytest.raises(pol.Denied, match="managed by Goose Web"):
        chk(P + "config/remove", {"key": "context_file_names"})
    with pytest.raises(pol.Denied):
        chk(P + "config/upsert", {"key": "GOOSE_MODEL", "value": "m2"})
    chk(P + "config/upsert", {"key": "GOOSE_MODEL", "value": "m1"})
    with pytest.raises(pol.Denied):
        chk(P + "defaults/save", {"providerId": "p", "modelId": "m2"})
    chk(P + "defaults/save", {"providerId": "p", "modelId": "m1"})
    pol.check(P + "config/upsert", {"key": "CONTEXT_FILE_NAMES", "value": []}, is_admin=True, policy=e, roots=[])


def test_prompt_refused_when_current_model_not_allowed():
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {**ANYCHAT, "allowed_models": ["m1"]}}])
    ok = {"configOptions": [{"id": "provider", "currentValue": "p"}, {"id": "model", "currentValue": "m1"}],
          "modes": {"currentModeId": "approve"}}
    pol.check_session_choice(e, ok)
    pol.check_session_choice(e, None)
    with pytest.raises(pol.Denied, match="model 'm9'"):
        pol.check_session_choice(e, {"configOptions": [{"id": "model", "currentValue": "m9"}]})


def test_a_team_is_told_when_its_members_do_not_have_its_provider():
    """Found in use: a team was given a default provider that is defined in the administrator's profile only. Its
    members had neither the provider nor its key, could not reach a model, and nothing said why."""
    def said(policy, items):
        return [(w["level"], w["text"]) for w in pol.team_warnings(policy, hints=1, members=1, provider_items=items)
                if "do not have the provider" in w["text"]]
    team_policy = {**ANYCHAT, "allowed_providers": ["custom_proxy"], "default_provider": "custom_proxy"}
    got = said(team_policy, set())
    assert len(got) == 1 and got[0][0] == "err"
    assert "'custom_proxy' (the team's default)" in got[0][1] and "Library items" in got[0][1]
    assert said(team_policy, {"custom_proxy"}) == []                      # offered to the team: nothing to say
    # allowed but not the default: a warning; a built-in provider (members bring their own key) is not judged
    assert [lvl for lvl, _ in said({**ANYCHAT, "allowed_providers": ["custom_a", "openai"]}, set())] == ["warn"]
    assert said(ANYCHAT, set()) == []                                     # any provider, no default
    assert not any("do not have the provider" in w["text"]               # the items were not looked at
                   for w in pol.team_warnings(team_policy, hints=1, members=1))
    # the second trap of the same set-up: a default provider and no default model - a new member cannot start a chat
    no_model = [w for w in pol.team_warnings(team_policy, hints=1, members=1) if "without a default model" in w["text"]]
    assert [w["level"] for w in no_model] == ["err"]
    with_model = pol.team_warnings({**team_policy, "default_model": "m1"}, hints=1, members=1)
    assert not any("without a default model" in w["text"] for w in with_model)


def test_team_warnings():
    texts = [w["text"] for w in pol.team_warnings({}, hints=0, members=0)]
    assert "No models allowed: members can't chat." in texts
    assert any("No team hints" in t for t in texts)
    w = pol.team_warnings({**ANYCHAT, "allowed_models": ["a"], "default_provider": "p", "default_model": "b",
                           "allow_shell": True}, hints=1, members=2)
    levels = {x["text"].split(":")[0]: x["level"] for x in w}
    assert any("default model 'b' is not in the allowed models" in x["text"] for x in w)
    assert levels.get("Shell is on") == "warn"
    assert not any(x["level"] == "err" for x in w)


def test_roots_are_workspace_team_folder_and_extras():
    roots = pol.user_roots({"team_folder": "T", "allowed_roots": ["X", "*"]}, "W")
    assert roots == ["W", "T", "X"]


# ------------------------------------------------------------------ migration
def test_migration_keeps_old_behaviour_and_one_team(tmp_path):
    path = tmp_path / "old.db"
    db = Database(path)                       # create the schema, then make it look like a 1.4 database
    db.close()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM meta WHERE key='policy_model'")
    con.execute("UPDATE meta SET value='3' WHERE key='schema_version'")
    con.execute("DROP INDEX ux_team_members_user")
    con.execute("INSERT INTO teams(id, name, policy, created_at) VALUES(1, 'Everyone', '{}', 0)")
    con.execute("INSERT INTO teams(id, name, policy, created_at) VALUES(2, 'Ops', ?, 0)",
                (json.dumps({"allow_shell": True, "allowed_models": ["m1"]}),))
    con.execute("INSERT INTO users(id, username, created_at, policy_overrides) VALUES(5, 'ann', 0, ?)",
                (json.dumps({"allowed_providers": []}),))
    con.execute("INSERT INTO team_members VALUES(1, 5)")
    con.execute("INSERT INTO team_members VALUES(2, 5)")
    con.commit()
    con.close()
    for _ in range(2):                         # idempotent
        db = Database(path)
        everyone = db.one("SELECT policy FROM teams WHERE id=1")["policy"]
        ops = db.one("SELECT policy FROM teams WHERE id=2")["policy"]
        assert everyone["allowed_models"] == ["*"] and everyone["recipes_edit"] is True
        assert everyone["hints_edit"] is True and everyone["allow_shell"] is False
        assert ops["allowed_models"] == ["m1"] and ops["allowed_providers"] == ["*"] and ops["allow_shell"] is True
        assert db.user_by_id(5)["policy_overrides"]["allowed_providers"] == ["*"]
        assert [t["id"] for t in db.user_teams(5)] == [1]
        assert db.one("SELECT value FROM meta WHERE key='schema_version'")["value"] in (6, "6")
        assert db.one("SELECT COUNT(*) AS n FROM audit WHERE action='team.migrate.membership'")["n"] == 1
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO team_members VALUES(2, 5)")
        e = pol.effective_policy(db.user_by_id(5), db.user_teams(5))
        assert e["chat_blocked"] == "" and e["recipes_edit"] is True
        db.close()


# ------------------------------------------------------------------ hints
def test_hints_order_team_last_and_personal_drop(env):
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT, "hints_edit": True})
    u = user(db, "ann", personal_hints="Personal: be chatty.")
    db.set_user_team(u["id"], tid)
    h1 = db.execute("INSERT INTO hints_docs(name, content, updated_at) VALUES('zz-team', 'TEAM RULE', 0)")
    h2 = db.execute("INSERT INTO hints_docs(name, content, updated_at) VALUES('aa-mine', 'ASSIGNED', 0)")
    db.execute("INSERT INTO team_hints VALUES(?,?)", (tid, h1))
    db.execute("INSERT INTO user_hints VALUES(?,?)", (u["id"], h2))
    text = pr.compose_hints(u)
    assert text.startswith(HINTS_HEADER) and "take precedence" in text
    assert text.index("Personal: be chatty.") < text.index("ASSIGNED") < text.index("TEAM RULE")
    assert "Team: InfoSec (final" in text
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps(ANYCHAT), tid))   # hints_edit off
    text = pr.compose_hints(u)
    assert "be chatty" not in text and "TEAM RULE" in text
    assert pr.hint_sections(u)["personalDropped"] is True


def test_hints_file_and_context_file_names_env(env, tmp_path):
    s, db, pr, c = env
    u = user(db, "bob")
    root = tmp_path / "profiles" / "bob" / "config"
    root.mkdir(parents=True)
    (root / ".goosehints").write_text(HINTS_HEADER + "old", encoding="utf-8")
    pr.provision(u)
    assert (root / GW_HINTS_FILENAME).is_file() and not (root / ".goosehints").exists()
    wm = WorkerManager(s)
    iso = wm._env(Worker(key="bob", username="bob", path_root=str(tmp_path / "profiles" / "bob"), native=False))
    assert json.loads(iso["CONTEXT_FILE_NAMES"]) == [GW_HINTS_FILENAME]
    nat = wm._env(Worker(key="adm", username="adm", path_root=None, native=True))
    assert nat.get("CONTEXT_FILE_NAMES") == os.environ.get("CONTEXT_FILE_NAMES")   # native: untouched


# ------------------------------------------------------------------ team folder, default model
def test_team_folder_and_default_model(env, tmp_path):
    s, db, pr, c = env
    tid = team(db, "Risk", {**ANYCHAT, "allowed_providers": ["p1"], "default_provider": "p1",
                            "default_model": "m1"})
    u = user(db, "cat")
    db.set_user_team(u["id"], tid)
    pr.provision(u)
    cfgp = tmp_path / "profiles" / "cat" / "config" / "config.yaml"
    cfg = yaml.safe_load(cfgp.read_text())
    assert (cfg["GOOSE_PROVIDER"], cfg["GOOSE_MODEL"]) == ("p1", "m1")
    assert (tmp_path / "profiles" / "_teams" / str(tid)).is_dir()
    p = c.policy_for(u)
    assert c.roots_for(u, p)[1] == str(tmp_path / "profiles" / "_teams" / str(tid))
    assert pol.path_allowed(str(tmp_path / "profiles" / "_teams" / str(tid) / "doc.txt"), c.roots_for(u, p))
    # the team default changes and the member still had the old default: follow it
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**ANYCHAT, "allowed_providers": ["p1"],
                                                                      "default_provider": "p1",
                                                                      "default_model": "m2"}), tid))
    pr.provision(u)
    assert yaml.safe_load(cfgp.read_text())["GOOSE_MODEL"] == "m2"
    # a profile default outside the lists is reset
    cfg = yaml.safe_load(cfgp.read_text())
    cfg["GOOSE_PROVIDER"], cfg["GOOSE_MODEL"] = "other", "x"
    cfgp.write_text(yaml.safe_dump(cfg))
    changes = pr.provision(u)
    cfg = yaml.safe_load(cfgp.read_text())
    assert (cfg["GOOSE_PROVIDER"], cfg["GOOSE_MODEL"]) == ("p1", "m2")
    assert "provider reset to an allowed one" in changes


# ------------------------------------------------------------------ API
def test_api_one_team_move_hints_view_and_upload_refusal(env, tmp_path):
    s, db, pr, c = env
    admin = user(db, "root", role="admin")
    t1, t2 = team(db, "A", ANYCHAT), team(db, "B", ANYCHAT)
    dee = user(db, "dee")
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        r = tc.patch(f"/api/admin/users/{dee['id']}", json={"teams": [t1, t2]}, headers=h)
        assert r.status_code == 400 and r.json()["error"] == "one_team"
        assert tc.patch(f"/api/admin/users/{dee['id']}", json={"team": t1}, headers=h).status_code == 200
        r = tc.patch(f"/api/admin/teams/{t2}", json={"members": [dee["id"]]}, headers=h)
        assert r.status_code == 200 and r.json()["moved"] == ["dee (from A)"]
        assert [t["id"] for t in db.user_teams(dee["id"])] == [t2]
        r = tc.get(f"/api/admin/teams/{t2}")
        assert r.json()["warnings"] and r.json()["teamFolder"].endswith(os.path.join("_teams", str(t2)))
        r = tc.post("/api/admin/teams", json={"name": "C"}, headers=h)
        new = r.json()["team"]["policy"]
        # personal hints and the two Files switches (spec 041) are on for a new team (policy.NEW_TEAM_POLICY,
        # tests/test_new_team_hints.py); nothing else
        assert not any(new[k] for k in pol.BOOL_KEYS if k not in pol.NEW_TEAM_POLICY) and new["allowed_models"] == []
        assert new["hints_edit"] and new["files"] and new["files_manage"]
        assert new["hints_edit"] is True
        r = tc.get(f"/api/admin/users/{dee['id']}/hints")
        assert r.status_code == 200 and r.json()["effective"].startswith(HINTS_HEADER)
        assert tc.patch(f"/api/admin/teams/{t2}", json={"policy": {"share_folder": "relative"}},
                        headers=h).status_code == 400
    dee = db.user_by_id(dee["id"])
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        ws = str(pr.workspace(dee))
        pr.ensure_layout(dee)
        for name in ("AGENTS.md", "agents.MD", ".goosehints", GW_HINTS_FILENAME):
            r = tc.post("/api/fs/upload", params={"dir": ws}, headers=h, files=[("f", (name, b"x"))])
            assert r.status_code == 403 and r.json()["error"] == "hint_file_refused", name
        r = tc.post("/api/fs/upload", params={"dir": ws}, headers=h, files=[("f", ("notes.md", b"x"))])
        assert r.status_code == 200
        r = tc.post("/api/fs/mkdir", json={"path": os.path.join(ws, "AGENTS.md")}, headers=h)
        assert r.status_code == 403
        roots = tc.get("/api/fs/roots").json()["roots"]
        assert [x["label"] for x in roots] == ["Workspace", "Team: B"]
        c.upstream_for = lambda u: None          # no Goose worker in this test
        me = tc.get("/api/me").json()
        assert me["team"] == {"id": t2, "name": "B"} and me["policy"]["chat_blocked"] == ""


def test_api_managed_native_hints(env, tmp_path):
    """Spec 011: /api/me/hints and the admin hints view for a native admin with managed native hints."""
    from goose_web.profiles import NATIVE_HINTS_SETTING, NATIVE_HINTS_START
    s, db, pr, c = env
    native = tmp_path / "appdata"
    (native / "config").mkdir(parents=True)
    (native / "config" / ".goosehints").write_text("raw file\n", encoding="utf-8")
    admin = user(db, "root", role="admin", profile_mode="native", profile_path=str(native))
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        r = tc.get("/api/me/hints").json()
        assert r["native"] is True and r["managed"] is False and r["personal"] == "raw file\n"
        # unmanaged: a save writes the raw file (unchanged 1.5 behaviour)
        assert tc.put("/api/me/hints", json={"personal": "raw v2\n"}, headers=h).status_code == 200
        assert (native / "config" / ".goosehints").read_text(encoding="utf-8") == "raw v2\n"
        # managed: an Admins team with a document; personal hints are stored in the DB and composed
        tid = team(db, "Admins")
        db.set_user_team(admin["id"], tid)
        hid = db.execute("INSERT INTO hints_docs(name, content, updated_at) VALUES('Admin rules', '- rule A', 0)")
        db.execute("INSERT INTO team_hints(team_id, hints_id) VALUES(?,?)", (tid, hid))
        db.set_setting(NATIVE_HINTS_SETTING, admin["id"])
        assert tc.put("/api/me/hints", json={"personal": "- mine"}, headers=h).status_code == 200
        text = (native / "config" / ".goosehints").read_text(encoding="utf-8")
        assert text.startswith(NATIVE_HINTS_START) and text.index("- mine") < text.index("- rule A")
        assert "Managed by Goose Web" not in text   # spec 042
        r = tc.get("/api/me/hints").json()
        assert r["managed"] is True and r["personal"] == "- mine" and r["team"]["name"] == "Admins"
        r = tc.get(f"/api/admin/users/{admin['id']}/hints").json()
        assert r["managed"] is True and r["effective"] == text and r["team"] == "Admins"
        # a library edit rewrites the native file for its users
        assert tc.put(f"/api/admin/hints/{hid}", json={"content": "- rule B"}, headers=h).json()["updatedUsers"] == ["root"]
        assert "- rule B" in (native / "config" / ".goosehints").read_text(encoding="utf-8")


def test_check_names_teams_whose_members_cannot_chat(env, tmp_path):
    from goose_web.__main__ import _team_lines
    s, db, pr, c = env
    good = team(db, "Good", {**ANYCHAT, "allowed_providers": ["custom_p"], "default_provider": "custom_p", "default_model": "m"})
    bad = team(db, "Bad", {**ANYCHAT, "allowed_providers": ["custom_p"], "default_provider": "custom_p"})
    team(db, "Empty", {})                                     # nobody in it: not reported
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)", (good, "provider", "custom_p", "{}"))
    db.set_user_team(user(db, "u1")["id"], good)
    db.set_user_team(user(db, "u2")["id"], bad)
    import shutil
    from pathlib import Path
    target = Path(s.system_dir) / "goose-web.db"
    target.parent.mkdir(parents=True, exist_ok=True)
    db.close()
    shutil.copyfile(tmp_path / "gw.db", target)
    lines = _team_lines(s)
    assert [ln[:4] for ln in lines] == ["[OK]", "[!!]", "[!!]"] and not any("Empty" in ln for ln in lines)
    assert "team Good (1 member(s))" in lines[0]
    assert any("do not have the provider 'custom_p'" in ln for ln in lines[1:]) and any("without a default model" in ln for ln in lines[1:])


# ------------------------------------------------------------------ a team's item for a guarded extension (1.24.0)
def test_a_guarded_extension_given_to_a_team_reaches_members_who_have_the_permission_and_goes_again(env, tmp_path):
    """Found in use, 2026-11-16: the administrator gave a team Code Mode (code_execution) as a library item; the
    item was accepted and never delivered, because shell-capable extensions were skipped whatever the team allowed.
    Without Code Mode that installation's model refused every request. A guarded extension is delivered when the
    team gives the permission it needs - and switched off again when the item or the permission goes."""
    s, db, pr, c = env
    entry = {"enabled": True, "type": "platform", "name": "code_execution", "display_name": "Code Mode",
             "bundled": True}
    tid = team(db, "Ops", {**ANYCHAT, "allow_shell": True})
    u = user(db, "dana")
    db.set_user_team(u["id"], tid)
    iid = db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
                     (tid, "extension", "code_execution", json.dumps({"key": "code_execution", "entry": entry})))
    cfgp = tmp_path / "profiles" / "dana" / "config" / "config.yaml"

    def ext():
        return (yaml.safe_load(cfgp.read_text()).get("extensions") or {}).get("code_execution")
    pr.provision(u)
    assert ext()["enabled"] is True and not ext().get("description", "").endswith("(disabled by policy)")
    assert not [w for w in pol.team_warnings({**ANYCHAT, "allow_shell": True}, hints=1, members=1,
                                             extension_items={"code_execution"}) if "do not get" in w["text"]]
    # the team takes the permission away: off, and the team page says the item is not delivered
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps(ANYCHAT), tid))
    pr.provision(u)
    assert ext()["enabled"] is False
    w = [x["text"] for x in pol.team_warnings(ANYCHAT, hints=1, members=1, extension_items={"code_execution", "memory"})]
    assert any("'code_execution'" in x and "Shell permission" in x for x in w) and not any("'memory'" in x for x in w)
    # the permission comes back: delivered again
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**ANYCHAT, "allow_shell": True}), tid))
    pr.provision(u)
    assert ext()["enabled"] is True
    # the item is taken away from the team while the permission stays: the member loses it (switched off, not
    # taken out - Goose turns a bundled extension on when its key is missing)
    db.execute("DELETE FROM team_items WHERE id=?", (iid,))
    changes = pr.provision(u)
    assert ext()["enabled"] is False and any("no longer given by the team" in ch for ch in changes)
    # extensionmanager needs two permissions; one is not enough
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
               (tid, "extension", "extensionmanager", json.dumps({"key": "extensionmanager", "entry": {
                   "enabled": True, "type": "platform", "name": "extensionmanager", "bundled": True}})))
    pr.provision(u)
    assert (yaml.safe_load(cfgp.read_text())["extensions"]["extensionmanager"]["enabled"]) is False


def test_a_shell_capable_extension_under_another_name_is_not_delivered_without_the_permission(env, tmp_path):
    """Review 20261119_6, S-6: the rules looked at the KEY an extension is stored under. A bundled extension is
    started by the name in its entry, so an item "helper" whose entry is {type: builtin, name: developer} was
    delivered, switched on, to a team without the Shell permission (only an administrator can make such an item)."""
    s, db, pr, c = env
    tid = team(db, "Plain", ANYCHAT)
    u = user(db, "erin")
    db.set_user_team(u["id"], tid)
    alias = {"enabled": True, "type": "builtin", "name": "developer", "bundled": True}
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
               (tid, "extension", "helper", json.dumps({"key": "helper", "entry": alias})))
    cfgp = tmp_path / "profiles" / "erin" / "config" / "config.yaml"
    pr.provision(u)
    exts = yaml.safe_load(cfgp.read_text()).get("extensions") or {}
    assert "helper" not in exts and exts["developer"]["enabled"] is False
    # one that is in the member's configuration already (from a time the team had the permission) is switched off
    y = yaml.safe_load(cfgp.read_text())
    y["extensions"]["helper"] = dict(alias)
    y["extensions"]["notes"] = {"enabled": True, "type": "builtin", "name": "memory", "bundled": True}   # not guarded
    cfgp.write_text(yaml.safe_dump(y), encoding="utf-8")
    changes = pr.provision(u)
    exts = yaml.safe_load(cfgp.read_text())["extensions"]
    assert exts["helper"]["enabled"] is False and any("helper disabled (it is developer" in ch for ch in changes)
    assert exts["notes"]["enabled"] is True
    # with the permission it is delivered, like the extension under its own name
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**ANYCHAT, "allow_shell": True}), tid))
    pr.provision(u)
    assert yaml.safe_load(cfgp.read_text())["extensions"]["helper"]["enabled"] is True
    # the team page names what the members do not get, by the extension's real name
    boss = user(db, "boss", role="admin")
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps(ANYCHAT), tid))
    with client_for(c) as tc:
        sign_in(tc, c, boss)
        w = [x["text"] for x in tc.get(f"/api/admin/teams/{tid}").json()["warnings"]]
    assert any("'developer'" in x and "Shell permission" in x for x in w), w
