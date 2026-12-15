"""Spec 047 (1.30.0): a team folder or extra folder cannot be a network (UNC) path.

A UNC path is accepted by the policy's dangerous-folder check no further than its share root, but the file API
refuses every UNC path (A-12) and the sandbox grants local folders only (MX-6): as a team folder it was listed to
members as writable and unusable by everyone. It is refused when saved (folder_grant_problem -> 400 bad_folder),
left out of the members' folders for a team stored that way, named on the team page and in `check`, and the gateway
never calls mkdir on it."""
import json

import pytest

from goose_web import api
from goose_web import policy as pol
from goose_web.context import HTTPError
from tests.test_team_profiles import ANYCHAT, client_for, env, sign_in, team, user  # noqa: F401  (env: fixture)

UNC = r"\\192.0.2.10\share\team"
UNC_SLASH = "//192.0.2.10/share/team"
UNC_EXT = r"\\?\UNC\192.0.2.10\share\team"
EXT_LOCAL = r"\\?\C:\Goose_Web_Profiles\_teams\x"


def _where(tmp_path):
    return dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                native_roots=[], users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))


# ------------------------------------------------------------------ the rule
def test_a_network_path_is_refused_as_a_team_folder():
    for bad in (UNC, UNC_SLASH, UNC_EXT, EXT_LOCAL, r"\\server\share"):
        why = pol.folder_grant_problem(bad, **_where(__import__("pathlib").Path(".")))
        assert "network (UNC)" in why, (bad, why)
    assert pol.network_folder_reason(UNC) and pol.network_folder_reason(UNC_SLASH)
    assert pol.network_folder_reason(r"C:\Goose_Web_Profiles\_teams\1") == ""
    assert pol.network_folder_reason("") == ""


def test_check_team_folders_refuses_a_network_share_folder(tmp_path):
    where = _where(tmp_path)
    pol.check_team_folders({"allowed_roots": [str(tmp_path / "rw")], "share_folder": str(tmp_path / "_teams" / "1")},
                           **where)      # local: accepted, as before
    for policy in ({"share_folder": UNC}, {"allowed_roots": [UNC]}, {"read_roots": [UNC_SLASH]}):
        with pytest.raises(ValueError, match="network \\(UNC\\)"):
            pol.check_team_folders(policy, **where)


def test_the_api_refuses_a_network_folder_on_save_and_the_team_is_unchanged(env, tmp_path):
    s, db, pr, c = env
    before = {**ANYCHAT, "allowed_roots": [str(tmp_path / "rw")]}
    (tmp_path / "rw").mkdir()
    tid = team(db, "Ops", before)
    for body in ({"share_folder": UNC}, {"allowed_roots": [UNC]}, {"read_roots": [UNC_SLASH]}):
        with pytest.raises(HTTPError) as e:
            api._clean_policy({**before, **body}, c, db.one("SELECT * FROM teams WHERE id=?", (tid,)))
        assert e.value.status == 400 and e.value.code == "bad_folder" and "network (UNC)" in e.value.message
    stored = db.one("SELECT policy FROM teams WHERE id=?", (tid,))["policy"]
    assert "share_folder" not in stored and stored.get("read_roots") in (None, [])


def test_a_person_override_with_a_network_folder_is_refused_too(env, tmp_path):
    s, db, pr, c = env
    tid = team(db, "Ops", {**ANYCHAT, "read_roots": []})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    admin = user(db, "root", role="admin")
    with client_for(c) as tc:
        h2 = sign_in(tc, c, admin)
        for field in ("allowed_roots", "read_roots"):
            r = tc.patch(f"/api/admin/users/{dee['id']}", json={"policyOverrides": {field: [UNC]}}, headers=h2)
            assert r.status_code == 400 and r.json()["error"] == "bad_folder" and "network (UNC)" in r.json()["message"]
        assert db.user_by_id(dee["id"]).get("policy_overrides") in (None, {}, "")


# ------------------------------------------------------------------ a team stored with one
def test_a_stored_network_folder_is_left_out_of_the_members_folders_and_warned_about(env, tmp_path):
    s, db, pr, c = env
    rw = tmp_path / "rw"
    rw.mkdir()
    tid = team(db, "Fam", {**ANYCHAT, "allowed_roots": [str(rw)], "share_folder": UNC, "read_roots": [UNC_SLASH]})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    ws = pr.workspace(dee)
    # the member's lists: workspace and the local extra folder only - the network ones never
    assert c.write_roots_for(dee) == [str(ws), str(rw)]
    assert c.read_roots_for(dee) == []
    assert c.roots_for(dee) == [str(ws), str(rw)]
    assert not c.path_ok(dee, UNC) and not c.path_ok(dee, UNC + r"\x", write=True)
    assert "team_folder" not in c.policy_for(dee)
    with pytest.raises(pol.Denied, match="folder not allowed"):
        pol.check("session/new", {"cwd": UNC}, is_admin=False, policy=c.policy_for(dee),
                  roots=c.roots_for(dee))
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        roots = [r["path"] for r in tc.get("/api/fs/roots").json()["roots"]]
        assert roots == [str(ws), str(rw)]
        assert tc.get("/api/fs/list", params={"path": UNC}).status_code == 403
        r = tc.post("/api/fs/mkdir", json={"path": UNC + r"\new"}, headers=h)
        assert r.status_code == 403 and r.json()["error"] == "path_forbidden"
        r = tc.post("/api/fs/upload", params={"dir": UNC}, headers=h, files=[("f", ("a.txt", b"a"))])
        assert r.status_code == 403
        # the Files page routes refuse it the same way
        assert tc.post("/api/files/mkdir", json={"path": UNC, "name": "n"}, headers=h).status_code == 403


def test_the_team_page_and_check_name_a_stored_network_folder(env, tmp_path):
    from goose_web.__main__ import _team_lines
    s, db, pr, c = env
    tid = team(db, "Fam", {**ANYCHAT, "default_provider": "p", "default_model": "m", "share_folder": UNC})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    rows = pol.team_warnings({**ANYCHAT, "share_folder": UNC, "allowed_roots": [UNC]}, hints=1, members=1)
    hit = [w for w in rows if w.get("code") == "network_folder"]
    assert len(hit) == 1 and hit[0]["level"] == "warn" and UNC in hit[0]["text"]
    assert "cannot serve" in hit[0]["text"]
    # a local policy gives no such warning
    assert not [w for w in pol.team_warnings({**ANYCHAT, "allowed_roots": [str(tmp_path / "rw")]},
                                            hints=1, members=1) if w.get("code") == "network_folder"]
    # the Team view carries it
    admin = user(db, "root", role="admin")
    with client_for(c) as tc:
        h2 = sign_in(tc, c, admin)
        r = tc.get(f"/api/admin/teams/{tid}", headers=h2)
        assert r.status_code == 200 and any("network (UNC)" in w["text"] for w in r.json()["warnings"])
    # goose-web check names the team
    db.close()
    import shutil
    from pathlib import Path
    target = Path(s.system_dir) / "goose-web.db"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(tmp_path / "gw.db", target)
    lines = _team_lines(s)
    assert any("[!!]" in ln and "Fam" in ln and "network (UNC)" in ln for ln in lines), lines


def test_the_gateway_never_creates_or_resolves_a_network_team_folder(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    tid = team(db, "Fam", {**ANYCHAT, "share_folder": UNC})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    called = []
    monkeypatch.setattr("pathlib.Path.mkdir", lambda self, *a, **k: called.append(str(self)))
    assert pr.ensure_team_folder(db.user_teams(dee["id"])[0]) is None
    assert not any(UNC.lower() in x.lower() for x in called)
    # ... and the policy for the member carries no team folder
    assert "team_folder" not in c.policy_for(dee)
