r"""Spec 047 (1.30.0) and spec 051 (1.32.0): network paths as a team's folders.

Spec 047 refused every network (UNC) path. Spec 051 keeps that for the team's OWN folder (share_folder) and for every
network path that is not a usable network location, and allows a team LOCATION (allowed_roots / read_roots /
deny_roots) on Windows to be `\\server\share[\folder]` on another computer - the MXC sandbox grants it (spike
2026-12-23) and the file API serves it, inside it only (A-12: no SMB connection anywhere else, ever). On Linux a share
is mounted and its mount point is a local folder; a UNC-like path stays refused there.

192.0.2.10 is TEST-NET-1 (documentation, never routed): an IP literal, so these tests never resolve a name, and
resolution of a path is stubbed wherever a test needs a reachable share."""
import os
import socket

import pytest

from goose_web import api
from goose_web import policy as pol
from goose_web.context import HTTPError
from tests.test_team_profiles import ANYCHAT, client_for, env, sign_in, team, user  # noqa: F401  (env: fixture)

UNC = r"\\192.0.2.10\share\team"
UNC_SLASH = "//192.0.2.10/share/team"
UNC_EXT = r"\\?\UNC\192.0.2.10\share\team"
EXT_LOCAL = r"\\?\C:\Goose_Web_Profiles\_teams\x"
WINDOWS = os.name == "nt"
win_only = pytest.mark.skipif(not WINDOWS, reason="UNC network locations are a Windows feature (Linux mounts shares)")
# a network path as each system writes it: on Linux a backslash path is not even absolute, //server/share is
SHARE = UNC if WINDOWS else UNC_SLASH


_MADE: list = []


def _outside_install(tmp_path):
    """A local folder that may be shared: on Linux the test's temp folder lies inside the install (the repository),
    which the POSIX rules refuse as a team folder - so a folder under the system's temp is used there (removed again
    when this module's tests are done)."""
    if WINDOWS:
        return tmp_path
    import tempfile
    from pathlib import Path
    made = Path(tempfile.mkdtemp(prefix="gw051-"))
    _MADE.append(made)
    return made


@pytest.fixture(autouse=True, scope="module")
def _remove_outside_install():
    yield
    import shutil
    while _MADE:
        shutil.rmtree(_MADE.pop(), ignore_errors=True)


def _where(tmp_path):
    return dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                native_roots=[], users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))


@pytest.fixture()
def lexical_shares(monkeypatch):
    """Stand-in for a reachable share: resolution of a KNOWN network location is lexical (no SMB)."""
    def fake(p):
        canon = pol.network_location(p)
        if not canon or not pol._known_location(canon):
            return None
        return pol._plain_path(canon)
    monkeypatch.setattr(pol, "_real_unc", fake)
    monkeypatch.setattr(pol, "unc_reachable", lambda p: True)


# ------------------------------------------------------------------ the rules
@win_only
def test_a_location_on_another_computer_is_allowed_in_every_spelling():
    for ok in (UNC, UNC_SLASH, UNC_EXT, UNC + "\\", r"\\192.0.2.10\share"):
        assert pol.network_location_problem(ok) == "", ok
        assert pol.folder_grant_problem(ok, **_where(__import__("pathlib").Path("."))) == "", ok
    assert pol.network_location(UNC_SLASH) == pol.network_location(UNC_EXT) == UNC
    assert pol.usable_root(UNC) and pol.network_folder_reason(UNC) == ""


@win_only
@pytest.mark.parametrize("bad,word", [
    (EXT_LOCAL, "device"), (r"\\.\C:\x", "device"), (r"\\192.0.2.10\c$\x", "administrative"),
    (r"\\192.0.2.10\ADMIN$", "administrative"), (r"\\192.0.2.10\share\..\x", "'..'"),
    (r"\\192.0.2.10\share\a:b", "character"), (r"\\192.0.2.10\share\x.", "ends with"),
    (r"\\127.0.0.1\share\x", "this computer"), (r"\\localhost\share", "this computer"),
    (r"\\[::1]\share", "server name"), (r"\\srv@SSL@443\DavWWWRoot", "server name"),
    (r"\\192.0.2.10", "form"), ("\\\\" + socket.gethostname() + r"\share", "this computer"),
])
def test_everything_else_stays_refused(bad, word, tmp_path):
    why = pol.folder_grant_problem(bad, **_where(tmp_path))
    assert why and word in why, (bad, why)
    assert not pol.usable_root(bad) and pol.network_folder_reason(bad)


@pytest.mark.skipif(WINDOWS, reason="Linux branch")
def test_linux_refuses_unc_like_paths_and_says_to_mount(tmp_path):
    why = pol.folder_grant_problem(UNC_SLASH, **_where(tmp_path))
    assert "mount" in why and not pol.usable_root(UNC_SLASH)


def test_the_team_folder_itself_stays_local(tmp_path, env):
    where = _where(tmp_path)
    base = _outside_install(tmp_path)
    pol.check_team_folders({"allowed_roots": [str(base / "rw")], "share_folder": str(base / "_teams" / "1")},
                           **where)      # local: accepted, as before
    with pytest.raises(ValueError, match="network \\(UNC\\)"):
        pol.check_team_folders({"share_folder": SHARE}, **where)
    s, db, pr, c = env
    tid = team(db, "Ops", {**ANYCHAT})
    with pytest.raises(HTTPError) as e:
        api._clean_policy({**ANYCHAT, "share_folder": SHARE}, c, db.one("SELECT * FROM teams WHERE id=?", (tid,)))
    assert e.value.status == 400 and "local drive" in e.value.message


@win_only
def test_the_api_stores_a_location_canonically_with_its_name(env, tmp_path):
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT})
    t = db.one("SELECT * FROM teams WHERE id=?", (tid,))
    out = api._clean_policy({**ANYCHAT, "allowed_roots": [UNC_SLASH], "read_roots": [r"\\?\UNC\192.0.2.10\intel"],
                             "root_labels": {UNC: "InfoSec share", r"\\192.0.2.10\share\gone": "dropped"}}, c, t)
    assert out["allowed_roots"] == [UNC] and out["read_roots"] == [r"\\192.0.2.10\intel"]
    assert out["root_labels"] == {UNC: "InfoSec share"}           # a label of a folder not in the lists is dropped
    with pytest.raises(HTTPError) as e:
        api._clean_policy({**ANYCHAT, "allowed_roots": [r"\\127.0.0.1\share"]}, c, t)
    assert e.value.status == 400 and e.value.code == "bad_folder" and "this computer" in e.value.message


@win_only
def test_a_person_override_follows_the_same_rule(env, tmp_path):
    s, db, pr, c = env
    tid = team(db, "Ops", {**ANYCHAT, "read_roots": []})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    admin = user(db, "root", role="admin")
    with client_for(c) as tc:
        h2 = sign_in(tc, c, admin)
        r = tc.patch(f"/api/admin/users/{dee['id']}", json={"policyOverrides": {"read_roots": [r"\\localhost\x"]}},
                     headers=h2)
        assert r.status_code == 400 and r.json()["error"] == "bad_folder"
        r = tc.patch(f"/api/admin/users/{dee['id']}", json={"policyOverrides": {"read_roots": [UNC]}}, headers=h2)
        assert r.status_code == 200


# ------------------------------------------------------------------ a member and a network location
@win_only
def test_a_members_network_location_is_one_of_their_folders(env, tmp_path, lexical_shares):
    s, db, pr, c = env
    rw = tmp_path / "rw"
    rw.mkdir()
    tid = team(db, "InfoSec", {**ANYCHAT, "allowed_roots": [str(rw), UNC], "read_roots": [r"\\192.0.2.10\intel"],
                               "deny_roots": [UNC + r"\secret"], "root_labels": {UNC: "InfoSec share"}})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    ws = pr.workspace(dee)
    wr = c.write_roots_for(dee)
    assert wr[0] == str(ws) and wr[-2:] == [str(rw), UNC]          # workspace, team folder, the locations
    assert c.read_roots_for(dee) == [r"\\192.0.2.10\intel"]
    assert c.path_ok(dee, UNC + r"\notes.md", write=True) and c.path_ok(dee, r"\\192.0.2.10\intel\x")
    assert not c.path_ok(dee, r"\\192.0.2.10\intel\x", write=True)            # read only
    assert not c.path_ok(dee, UNC + r"\secret\x") and not c.path_ok(dee, UNC + r"\SECRET")   # deny wins
    assert not c.path_ok(dee, r"\\192.0.2.10\other\x")                       # another share of the same server
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        roots = tc.get("/api/fs/roots").json()["roots"]
        net = [r for r in roots if r["path"] == UNC]
        assert net and net[0]["label"] == "InfoSec share" and net[0]["kind"] == "network"


@win_only
def test_a_network_path_outside_every_location_is_never_resolved(env, tmp_path, monkeypatch):
    """A-12: a made-up \\\\server\\share must not make the gateway connect anywhere (no name lookup, no SMB)."""
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT, "allowed_roots": [UNC]})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    touched = []
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: touched.append(a) or (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: touched.append(a) or [])
    for p in (r"\\198.51.100.7\evil\x", r"\\attacker.example\share\x", r"\\192.0.2.10\notmine\x"):
        assert not c.path_ok(dee, p) and not c.path_ok(dee, p, write=True)
        assert pol._real(p) is None
    assert touched == []
    admin = user(db, "root", role="admin")
    assert not c.path_ok(admin, r"\\198.51.100.7\evil\x")                     # administrators too
    assert touched == []


@win_only
def test_resolution_is_bounded_and_stays_on_the_share(monkeypatch):
    pol.register_network_roots([UNC])
    monkeypatch.setattr(pol, "unc_reachable", lambda p: False)
    assert pol._real_unc(UNC + r"\x") is None                                 # server down: refused, quickly
    monkeypatch.setattr(pol, "unc_reachable", lambda p: True)
    monkeypatch.setattr(pol.os.path, "realpath", lambda p: r"\\198.51.100.9\elsewhere\x")
    assert pol._real_unc(UNC + r"\x") is None                                 # a DFS-like redirect elsewhere
    monkeypatch.setattr(pol.os.path, "realpath", lambda p: UNC + r"\Long Name")
    assert pol._real_unc(UNC + r"\LONGNA~1") == (UNC + r"\Long Name").lower()


@win_only
def test_a_network_location_is_never_a_chats_working_folder(env, lexical_shares):
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT, "allowed_roots": [UNC]})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    with pytest.raises(pol.Denied, match="working folder"):
        pol.check("session/new", {"cwd": UNC}, is_admin=False, policy=c.policy_for(dee), roots=c.roots_for(dee))
    with pytest.raises(pol.Denied, match="working folder"):
        pol.check("session/new", {"cwd": UNC}, is_admin=True, policy=c.policy_for(dee), roots=c.roots_for(dee))


# ------------------------------------------------------------------ a team stored with a bad one (spec 047)
def test_a_stored_team_folder_on_a_share_is_left_out_and_warned_about(env, tmp_path):
    s, db, pr, c = env
    rw = tmp_path / "rw"
    rw.mkdir()
    tid = team(db, "Fam", {**ANYCHAT, "allowed_roots": [str(rw)], "share_folder": SHARE,
                           "read_roots": [r"\\127.0.0.1\share"]})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    ws = pr.workspace(dee)
    assert c.write_roots_for(dee) == [str(ws), str(rw)] and c.read_roots_for(dee) == []
    assert "team_folder" not in c.policy_for(dee)
    rows = pol.team_warnings({**ANYCHAT, "share_folder": SHARE, "read_roots": [r"\\127.0.0.1\share"]}, hints=1,
                             members=1)
    texts = [w["text"] for w in rows if w.get("code") == "network_folder"]
    assert any("team folder" in t and "local drive" in t for t in texts)
    if WINDOWS:
        assert any("this computer" in t for t in texts)


def test_the_gateway_never_creates_a_network_team_folder(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    tid = team(db, "Fam", {**ANYCHAT, "share_folder": SHARE})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    called = []
    monkeypatch.setattr("pathlib.Path.mkdir", lambda self, *a, **k: called.append(str(self)))
    assert pr.ensure_team_folder(db.user_teams(dee["id"])[0]) is None
    assert not any(SHARE.lower() in x.lower() for x in called)
    assert "team_folder" not in c.policy_for(dee)


# ------------------------------------------------------------------ the check endpoint
def test_location_check_reports_rules_existence_and_write(env, tmp_path):
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT})
    admin = user(db, "root", role="admin")
    ok_dir = _outside_install(tmp_path) / "playbooks"
    ok_dir.mkdir()
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        url = f"/api/admin/teams/{tid}/locations/check"
        r = tc.post(url, json={"path": str(ok_dir), "access": "write"}, headers=h).json()
        assert r["ok"] and r["exists"] and r["readable"] and r["writable"] and not r["network"]
        assert not [p for p in os.listdir(ok_dir) if p.startswith(".goose-web-check-")]   # the probe is removed
        r = tc.post(url, json={"path": str(ok_dir.parent / "missing"), "access": "read"}, headers=h).json()
        assert not r["ok"] and r["exists"] is False and "does not exist" in r["problem"]
        r = tc.post(url, json={"path": str(s.system_dir), "access": "read"}, headers=h).json()
        assert not r["ok"] and r["problem"]                                  # the C-11 rules, as for a save
        assert tc.post(url, json={"path": "x", "access": "own"}, headers=h).status_code == 400
        rows = db.query("SELECT detail FROM audit WHERE action='team.location_check'")
        assert len(rows) == 3
        tc.cookies.clear()
        dee = user(db, "dee")
        h2 = sign_in(tc, c, dee)
        assert tc.post(url, json={"path": str(ok_dir), "access": "read"}, headers=h2).status_code == 403


@win_only
def test_location_check_of_a_share_that_does_not_answer(env, monkeypatch):
    s, db, pr, c = env
    tid = team(db, "InfoSec", {**ANYCHAT})
    admin = user(db, "root", role="admin")
    monkeypatch.setattr(pol, "unc_reachable", lambda p: False)
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        r = tc.post(f"/api/admin/teams/{tid}/locations/check", json={"path": UNC, "access": "write"}, headers=h).json()
    assert r["network"] and r["reachable"] is False and "does not answer" in r["problem"]
