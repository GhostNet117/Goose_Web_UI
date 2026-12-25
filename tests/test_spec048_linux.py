"""Spec 048 (1.31.0): Linux support and the finer MXC controls.

- deny_roots: folders a team may not reach at all - DENY WINS over any read or write grant, also for a sub-folder
  of a granted folder: policy (_split_roots, path_allowed, Roots slicing), the API clean-up and checks, the file
  listing, and the MXC sandbox (deniedPaths, Windows and Linux: filter_denies / deny_problem).
- per-team network mode: policy `network` (none | internet | internet+lan) used instead of sandbox.network in the
  member's sandbox spec.
- Linux MXC: the bubblewrap policy builder (no credentials in runtimeConfig.networkProxy; the proxy wrapper script
  carries the per-start credential; shlex-quoted command line), the Linux environment allow-list of a sandboxed
  worker, the egress proxy's url_plain/credential.
- Linux update button: selfupdate.command_line dispatches to scripts/upgrade.sh under bash; describe() no longer
  refuses non-Windows; elevated() is root on POSIX.
- logging: every agent tool call is audited (agent.tool at the start, agent.tool.end on completion with its
  duration), attributed to the profile's owner, and names the sandbox/container the worker runs in.
"""
import asyncio
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from goose_web import api
from goose_web import mxc
from goose_web import policy as pol
from tests.test_team_profiles import ANYCHAT, env  # noqa: F401  (env: fixture)

WIN = sys.platform == "win32"
POSIX = os.name != "nt"
ANYCHAT = {"allowed_providers": ["*"], "allowed_models": ["*"], "allowed_modes": ["*"]}   # noqa: F811


# ------------------------------------------------------------------ deny_roots: policy
def test_deny_roots_is_a_list_key_with_defaults():
    assert "deny_roots" in pol.LIST_KEYS
    assert pol.DEFAULT_POLICY["deny_roots"] == [] and pol.ADMIN_POLICY["deny_roots"] == []
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {"deny_roots": ["/x"]}}])
    assert e["deny_roots"] == ["/x"] and e["allowed_roots"] == []
    # a person's override (only keys of DEFAULT_POLICY pass)
    e = pol.effective_policy({"role": "user", "policy_overrides": {"deny_roots": ["/y"]}}, [{"id": 1, "name": "t", "policy": {}}])
    assert e["deny_roots"] == ["/y"]


def test_deny_wins_over_a_grant_in_path_allowed_and_the_roots_keep_it(tmp_path):
    rw = tmp_path / "shared"
    (rw / "secret").mkdir(parents=True)
    (rw / "public").mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    W = str(ws)
    p = {"team_folder": str(rw), "deny_roots": [str(rw / "secret")]}
    w, r = pol._split_roots(p, W)
    assert str(rw) in w and isinstance(w, pol.Roots) and w.deny == [str(rw / "secret")]
    # a granted parent stays granted; the denied child is refused
    assert pol.path_allowed(str(rw / "public" / "a.txt"), w)
    assert not pol.path_allowed(str(rw / "secret"), w)
    assert not pol.path_allowed(str(rw / "secret" / "x.txt"), w)
    assert not pol.path_allowed(str(rw / "secret" / "x.txt"), pol.user_roots(p, W))
    # a slice and an addition keep the deny list (policy.check slices roots[:1])
    assert isinstance(w[:1], pol.Roots) and w[:1].deny == [str(rw / "secret")]
    assert (w + ["Z"]).deny == [str(rw / "secret")] and (["Z"] + w).deny == [str(rw / "secret")]
    assert pol.roots_of([str(rw)]).deny == []
    # the team folder and an extra folder with the same deny
    p = {"allowed_roots": [str(rw)], "deny_roots": [str(rw / "secret")]}
    assert not pol.path_allowed(str(rw / "secret" / "x"), pol.user_write_roots(p, W))
    # a deny outside every grant restricts nothing (nothing granted it anyway)
    p = {"allowed_roots": [str(tmp_path / "other")], "deny_roots": [str(rw / "secret")]}
    assert not pol.path_allowed(str(rw / "secret" / "x"), pol.user_roots(p, W))


def test_cleaning_a_team_policy_removes_a_grant_that_is_also_denied(tmp_path):
    rw, sub = str(tmp_path / "rw"), str(tmp_path / "rw" / "sub")
    c = api._clean_policy_fields
    out = c({"allowed_roots": [rw, sub], "read_roots": [rw], "deny_roots": [rw]})
    assert out["deny_roots"] == [rw] and out["allowed_roots"] == [sub] and out["read_roots"] == []
    # a denied sub-folder stays alongside its granted parent
    out = c({"allowed_roots": [rw], "deny_roots": [sub]})
    assert out["allowed_roots"] == [rw] and out["deny_roots"] == [sub]
    for bad in (["relative/x"], ["*"]):
        with pytest.raises(api.HTTPError) as e:
            c({"deny_roots": bad})
        assert e.value.status == 400 and e.value.code == "bad_folder"
    out = c({"deny_roots": [sub, sub]})
    assert out["deny_roots"] == [sub]


def test_deny_roots_validation_and_warnings(tmp_path, monkeypatch):
    # Linux refuses a team folder in the Goose Web install folder (policy._folder_grant_problem_posix), and tmp_path
    # lies in this clone (--basetemp=.pytest_tmp): the install is somewhere else for this test
    monkeypatch.setattr(pol, "__file__", str(tmp_path / "install" / "goose_web" / "policy.py"))
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "sys"),
                 native_roots=[], users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    rw = tmp_path / "shared"
    (rw / "sub").mkdir(parents=True)
    (tmp_path / "profiles").mkdir()
    pol.check_team_folders({"allowed_roots": [str(rw)], "deny_roots": [str(rw / "sub")]}, **where)  # fine
    pol.check_team_folders({"deny_roots": [str(rw)]}, **where)                                       # outside any grant: fine
    if POSIX:
        with pytest.raises(ValueError, match="install folder"):
            pol.check_team_folders({"allowed_roots": [str(tmp_path / "install" / "data")]}, **where)
    for bad, match in ((str(tmp_path / "profiles"), "profiles root"),
                       (str(tmp_path / "sys"), "system folder"),
                       (str(tmp_path), "profiles root")):
        with pytest.raises(ValueError, match=match):
            pol.check_team_folders({"deny_roots": [bad]}, **where)
    with pytest.raises(ValueError, match="team's own folder"):
        pol.check_team_folders({"deny_roots": [str(rw)]}, **where, own_team_folder=str(rw))
    base = {**ANYCHAT, "default_provider": "p", "default_model": "m"}
    ws = pol.team_warnings({**base, "deny_roots": [str(rw / "sub")]}, hints=1, members=1)
    assert any("restrict nothing" in w["text"] for w in ws)
    ws = pol.team_warnings({**base, "allowed_roots": [str(rw)], "deny_roots": [str(rw / "sub")]}, hints=1, members=1)
    assert not any("restrict nothing" in w["text"] for w in ws)


# ------------------------------------------------------------------ deny_roots: the file API
def test_files_listing_hides_a_denied_child_and_refuses_it(env, tmp_path):
    s, db, pr, c = env
    from tests.test_team_profiles import client_for, sign_in, team, user
    rw = tmp_path / "cases"
    (rw / "hr").mkdir(parents=True)
    (rw / "public").mkdir()
    (rw / "public" / "ok.txt").write_text("ok", encoding="utf-8")
    (rw / "hr" / "salaries.txt").write_text("secret", encoding="utf-8")
    tid = team(db, "SOC", {**ANYCHAT, "allowed_roots": [str(rw)], "deny_roots": [str(rw / "hr")], "files": True})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        r = tc.get("/api/files/list", params={"path": str(rw)}, headers=h)
        assert r.status_code == 200
        names = [e["name"] for e in r.json()["entries"]]
        assert "public" in names and "hr" not in names
        assert tc.get("/api/files/list", params={"path": str(rw / "hr")}, headers=h).status_code == 403
        assert tc.get("/api/files/download", params={"path": str(rw / "hr" / "salaries.txt")}, headers=h).status_code == 403
        assert tc.get("/api/fs/download", params={"path": str(rw / "hr" / "salaries.txt")}, headers=h).status_code == 403
        assert tc.get("/api/fs/list", params={"path": str(rw / "hr")}, headers=h).status_code == 403
        r = tc.get("/api/files/list", params={"path": str(rw / "public")}, headers=h)
        assert r.status_code == 200


# ------------------------------------------------------------------ round 1 fixes (spec 048)
def test_deny_cannot_be_escaped_by_renaming_or_moving_an_ancestor(env, tmp_path):
    """Review round 1 finding 2: deny_roots name absolute paths; renaming or moving an ANCESTOR of a denied folder
    used to leave the deny pointing at a path that no longer existed. _protect now refuses it."""
    s, db, pr, c = env
    from tests.test_team_profiles import client_for, sign_in, team, user
    rw = tmp_path / "shared"
    (rw / "proj" / "secret").mkdir(parents=True)
    (rw / "proj" / "public.txt").write_text("ok", encoding="utf-8")
    (rw / "proj" / "secret" / "key.txt").write_text("s3cret", encoding="utf-8")
    other = tmp_path / "elsewhere"
    other.mkdir()
    tid = team(db, "Dev", {**ANYCHAT, "allowed_roots": [str(rw), str(other)],
                           "deny_roots": [str(rw / "proj" / "secret")], "files": True, "files_manage": True})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    csrf = {"X-CSRF-Token": "t"}
    with client_for(c) as tc:
        h = {**sign_in(tc, c, dee), **csrf}
        r = tc.post("/api/files/rename", json={"path": str(rw / "proj"), "name": "proj2"}, headers=h)
        assert r.status_code == 403 and r.json().get("error", "denied") == "denied", r.text
        assert (rw / "proj" / "secret").is_dir() and not (rw / "proj2").exists()
        r = tc.post("/api/files/move", json={"paths": [str(rw / "proj")], "to": str(other)}, headers=h)
        assert r.status_code == 200 and r.json()["failed"] and r.json()["failed"][0]["path"] == str(rw / "proj")
        assert (rw / "proj" / "secret").is_dir() and not (other / "proj").exists()
        # the denied folder itself cannot be moved or renamed either
        r = tc.post("/api/files/rename", json={"path": str(rw / "proj" / "secret"), "name": "x"}, headers=h)
        assert r.status_code == 403
        # deleting an ancestor is refused the same way (it would take the denied folder with it)
        r = tc.post("/api/files/delete", json={"paths": [str(rw / "proj")]}, headers=h)
        assert r.status_code == 200 and r.json()["failed"] and (rw / "proj" / "secret").is_dir()
        # a sibling folder that neither holds nor lies inside a denied folder is still ordinary
        r = tc.post("/api/files/rename", json={"path": str(rw / "proj" / "public.txt"), "name": "public2.txt"},
                    headers=h)
        assert r.status_code == 200, r.text


def test_folder_picker_listing_hides_a_denied_child(env, tmp_path):
    """Review round 1 finding 5: /api/fs/list (the folder picker) now filters denied entries like files.list_route."""
    s, db, pr, c = env
    from tests.test_team_profiles import client_for, sign_in, team, user
    rw = tmp_path / "cases"
    (rw / "hr").mkdir(parents=True)
    (rw / "public").mkdir()
    tid = team(db, "SOC", {**ANYCHAT, "allowed_roots": [str(rw)], "deny_roots": [str(rw / "hr")]})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        r = tc.get("/api/fs/list", params={"path": str(rw)}, headers=h)
        assert r.status_code == 200, r.text
        names = [e["name"] for e in r.json()["entries"]]
        assert "public" in names and "hr" not in names


def test_proxy_wrapper_refuses_a_linked_component_above_the_proxy_folder(tmp_path):
    """Review round 1 finding 3: a linked `.goose-web` (not only a linked `proxy` folder) is refused, and nothing
    is created through the link."""
    real = tmp_path / "real"
    real.mkdir()
    prof = tmp_path / "carol"
    prof.mkdir()
    link = prof / ".goose-web"
    try:
        os.symlink(str(real), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    assert mxc.proxy_wrapper(str(prof), "gw:tok", 1) == ""
    assert not (real / "proxy").exists()
    # a linked `proxy` folder under a real `.goose-web`
    prof2 = tmp_path / "dave"
    (prof2 / ".goose-web").mkdir(parents=True)
    try:
        os.symlink(str(real), str(prof2 / ".goose-web" / "proxy"))
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    assert mxc.proxy_wrapper(str(prof2), "gw:tok", 1) == ""
    assert not (real / "exec.sh").exists()
    # the plain profile still works
    prof3 = tmp_path / "erin"
    prof3.mkdir()
    w = mxc.proxy_wrapper(str(prof3), "gw:tok", 1234)
    assert w and Path(w).is_file() and Path(w).resolve().is_relative_to(prof3.resolve())


def test_appcontainer_refuses_a_member_with_denied_folders(env, tmp_path, monkeypatch):
    """Review round 1 finding 4: the AppContainer backend cannot enforce deny_roots, so a worker with denied folders
    fails closed there instead of starting with the denied folder open. The team warning names it."""
    from goose_web import workers as wk
    from goose_web import policy as P
    from goose_web.workers import SandboxUnavailable
    s, db, pr, c = env
    deny = str(tmp_path / "shared" / "hr")
    (tmp_path / "alice").mkdir()

    def spec(deny_list):
        return {"name": "GooseWeb.t.alice.abc", "profile_root": str(tmp_path / "alice"), "relays": [], "grants": {},
                "caps": [], "backend": "appcontainer", "config_problems": [], "network": "internet",
                "relay_targets": [], "mxc_grants": {}, "deny": deny_list, "path_dirs": [], "python_shim": "",
                "profiles_root": str(tmp_path / "profiles"), "system_dir": str(s.system_dir),
                "protected_write": [], "protected_any": []}

    wm = wk.WorkerManager(s)
    events = []
    wm.on_sandbox_event = lambda action, w, detail: events.append((action, w.key, detail))
    started = []

    async def fake_start_appcontainer(ww):
        started.append(ww)

    monkeypatch.setattr(wm, "_start_appcontainer", fake_start_appcontainer)
    w = wm.register("alice", "alice", None, False, [], sandbox=spec([deny]))
    with pytest.raises(SandboxUnavailable):
        asyncio.run(wm._start_sandboxed(w))
    assert started == [] and w.state == "crashed"
    assert "deny_roots" in w.last_error and "AppContainer" in w.last_error
    assert events and events[-1][0] == "sandbox.unavailable"
    # no denied folders: the AppContainer start is attempted as before
    w2 = wm.register("bob", "bob", None, False, [], sandbox=spec([]))
    asyncio.run(wm._start_sandboxed(w2))
    assert started == [w2]
    asyncio.run(wm.shutdown())
    # the team warning (only with sandbox.backend appcontainer)
    base = {**ANYCHAT, "deny_roots": [deny]}
    ws = P.team_warnings(base, hints=1, members=1, sandbox=True, sandbox_backend="appcontainer")
    assert any(w2.get("code") == "deny_needs_mxc" for w2 in ws)
    ws = P.team_warnings(base, hints=1, members=1, sandbox=True, sandbox_backend="mxc")
    assert not any(w2.get("code") == "deny_needs_mxc" for w2 in ws)


def test_linux_update_handoff_uses_the_fixed_worker_not_a_transient_unit():
    """Review round 1 finding 1: upgrade.sh -Detached must not start a transient unit through systemd-run; it writes
    the request file for the fixed root-owned worker, and install.sh installs that worker plus a polkit rule that
    names only goose-web.service."""
    repo = Path(__file__).resolve().parents[1]
    up = (repo / "scripts" / "upgrade.sh").read_text(encoding="utf-8")
    assert "systemd-run" not in "\n".join(x for x in up.splitlines() if not x.lstrip().startswith("#"))
    assert "request.json" in up and "goose-web-upgrade.path" in up
    inst = (repo / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert "upgrade-worker.sh" in inst and "goose-web-upgrade.path" in inst
    pol = inst[inst.index("polkit.addRule"):inst.index("EOF", inst.index("polkit.addRule"))]
    assert 'unit === "goose-web.service"' in pol and "goose-web-upgrade" not in pol
    worker = (repo / "scripts" / "upgrade-worker.sh").read_text(encoding="utf-8")
    assert "[0-9a-f]{40}" in worker and "exec bash" in worker
    assert (repo / "scripts" / "upgrade-worker.sh").is_file()


# ------------------------------------------------------------------ deny_roots: the MXC policy builder
def test_filter_denies_and_deny_problem(tmp_path):
    prof = tmp_path / "profiles" / "alice"
    (prof / "workspace").mkdir(parents=True)
    shared = tmp_path / "shared"
    (shared / "secret").mkdir(parents=True)
    ctx = dict(profile_root=str(prof), profiles_root=str(tmp_path / "profiles"),
               system_dir=str(tmp_path / "system"), protected_write=[str(tmp_path / "install")],
               protected_any=[str(tmp_path / "native")])
    kept, refused = mxc.filter_denies([str(shared / "secret")], **ctx)
    assert kept == [mxc.resolved(str(shared / "secret"))] and refused == []
    assert mxc.deny_problem(str(shared / "secret"), **ctx) == ""
    for bad, match in ((str(prof), "own profile"), (str(tmp_path / "profiles"), "own profile (or a folder above it)"),
                       (str(tmp_path / "system"), "system folder"), (str(tmp_path / "install"), "protected folder"),
                       (str(tmp_path / "native"), "protected folder")):
        assert match in mxc.deny_problem(bad, **ctx), bad
    kept, refused = mxc.filter_denies([str(tmp_path / "system"), str(shared / "secret")], **ctx)
    assert len(kept) == 1 and len(refused) == 1 and refused[0][0] == str(tmp_path / "system")


def test_policy_denied_paths_windows_and_linux(tmp_path):
    grants = {str(tmp_path / "p"): "modify", str(tmp_path / "share"): "modify", str(tmp_path / "ro"): "read"}
    deny = [str(tmp_path / "share" / "secret"), str(tmp_path / "ro" / "x")]
    env = {"PATH": "/usr/bin", "HOME": str(tmp_path / "p")}
    kw = dict(command=["/usr/bin/goose", "acp"], cwd=str(tmp_path / "p"), env=env, grants=grants,
              proxy_url="http://gw-1:tok@127.0.0.1:5555", denied=deny)
    if WIN:
        a = mxc.build_policy(**kw, system_drive="C:")
        assert a["containment"] == "processcontainer"
        assert a["filesystem"]["deniedPaths"] == sorted(deny, key=os.path.normcase)
        assert a["runtimeConfig"] == {"networkProxy": "http://gw-1:tok@127.0.0.1:5555"}
        none = mxc.build_policy(**{**kw, "denied": []}, system_drive="C:")
        assert "deniedPaths" not in none["filesystem"]
    else:
        a = mxc.build_policy(**kw)
        assert a["containment"] == "bubblewrap"
        assert a["filesystem"]["deniedPaths"] == sorted(deny, key=os.path.normcase)
        # bubblewrap refuses credentials in the proxy URL: only the plain address goes into the policy
        assert a["runtimeConfig"] == {"networkProxy": "http://127.0.0.1:5555"}
        assert "@" not in json.dumps(a)


def test_linux_policy_builder_quotes_the_command_and_locks_the_network(tmp_path):
    a = mxc._build_policy_linux(command=["/usr/bin/goose", "acp", "--x y"], cwd="/tmp", env={"PATH": "/usr/bin"},
                                grants={"/tmp/p": "modify"}, proxy_url="http://u:p@127.0.0.1:9")
    assert a["containment"] == "bubblewrap" and "processContainer" not in a and "ui" not in a
    assert a["process"]["commandLine"] == "/usr/bin/goose acp '--x y'"
    assert a["process"]["inheritDefaultEnv"] is False
    assert a["network"] == {"egress": {"default": "deny"}, "ingress": {"default": "deny", "hostLoopback": "deny"}}
    assert a["runtimeConfig"]["networkProxy"] == "http://127.0.0.1:9"
    b = mxc._build_policy_linux(command=["/usr/bin/goose", "acp"], cwd="/tmp", env={}, grants={}, proxy_url="")
    assert "runtimeConfig" not in b and "NODE_USE_ENV_PROXY" not in json.dumps(b)


def test_proxy_wrapper_carries_the_credential_and_refuses_odd_ones(tmp_path):
    prof = tmp_path / "alice"
    (prof / ".goose-web").mkdir(parents=True)
    w = mxc.proxy_wrapper(str(prof), "gw-abcd:tok-SECRET", 18090)
    assert w and Path(w).is_file()
    text = Path(w).read_text(encoding="utf-8")
    assert "_gw_cred=gw-abcd:tok-SECRET" in text and "_gw_proxy_port=18090" in text and 'exec "$@"' in text
    assert Path(w).parent.name == "proxy" and Path(w).parent.parent.name == ".goose-web"
    if POSIX:
        assert stat.S_IMODE(os.stat(w).st_mode) == 0o700
    # a credential with a quote or newline is refused (nothing unsafe is written into a shell script)
    assert mxc.proxy_wrapper(str(tmp_path / "bob"), "u:p'x", 1) == ""
    assert mxc.proxy_wrapper(str(tmp_path / "bob"), "no-colon", 1) == ""
    # a linked folder is never written through
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "carol" / ".goose-web"
    link.parent.mkdir()
    try:
        os.symlink(str(real), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links not available")
    assert mxc.proxy_wrapper(str(tmp_path / "carol"), "gw:tok", 1) == ""


# ------------------------------------------------------------------ per-team network
def test_team_network_setting_is_cleaned_and_used(tmp_path, monkeypatch):
    c = api._clean_policy_fields
    assert c({"network": "none"})["network"] == "none"
    assert c({"network": " Internet+LAN "})["network"] == "internet+lan"
    assert "network" not in c({"network": ""})
    with pytest.raises(api.HTTPError) as e:
        c({"network": "everything"})
    assert e.value.code == "bad_network"
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {"network": "none"}}])
    assert e["network"] == "none"
    e = pol.effective_policy({"role": "user"}, [{"id": 1, "name": "t", "policy": {"network": "bogus"}}])
    assert "network" not in e
    base = {**ANYCHAT, "default_provider": "p", "default_model": "m"}
    ws = pol.team_warnings({**base, "network": "internet+lan"}, hints=1, members=1)
    assert any("internet+lan" in w["text"] for w in ws)
    ws = pol.team_warnings({**base, "network": "bogus"}, hints=1, members=1)
    assert any("not one of" in w["text"] for w in ws)


def test_sandbox_spec_takes_the_team_network(env, monkeypatch):
    """context.Ctx.sandbox_spec: the team's `network` replaces sandbox.network for that member's proxy."""
    from goose_web import workers as wk
    s, db, pr, c = env
    from tests.test_team_profiles import team, user
    s.data["sandbox"]["enabled"] = True
    monkeypatch.setattr(mxc, "availability", lambda st, refresh=False: {"available": False, "reason": "x"})
    tid = team(db, "Locked", {**ANYCHAT, "network": "none"})
    dee = user(db, "dee")
    db.set_user_team(dee["id"], tid)
    dee = db.user_by_id(dee["id"])
    pr.ensure_layout(dee)
    spec = c.sandbox_spec(dee)
    assert spec and spec["network"] == "none"
    tid2 = team(db, "Open", {**ANYCHAT, "network": "internet+lan"})
    db.set_user_team(dee["id"], tid2)
    assert c.sandbox_spec(db.user_by_id(dee["id"]))["network"] == "internet+lan"
    assert wk is not None


# ------------------------------------------------------------------ Linux: worker environment and egress
def test_linux_sandbox_env_is_an_allow_list(tmp_path, monkeypatch):
    from goose_web import workers as wk
    from goose_web.config import load_settings
    monkeypatch.setenv("OPENAI_API_KEY", "gateway-secret")
    s = load_settings()
    s.data["paths"]["profiles_root"] = str(tmp_path / "profiles")
    root = tmp_path / "profiles" / "alice"
    (root / "workspace").mkdir(parents=True)
    wm = wk.WorkerManager(s)
    w = wk.Worker(key="alice", username="alice", path_root=str(root), native=False,
                  sandbox={"name": "GooseWeb.t.alice.x", "profile_root": str(root), "path_dirs": []})
    monkeypatch.setattr(wk, "IS_WINDOWS", False)
    monkeypatch.delenv("LANG", raising=False)                 # not set: C.UTF-8 (the gateway's own LANG is passed on)
    env = wm._sandbox_env(w, "mxc")
    assert env["PATH"] == wk.LINUX_DEFAULT_PATH
    assert env["HOME"] == str(root) and env["XDG_CONFIG_HOME"] == str(root / "config")
    assert env["TMPDIR"] == str(root / "tmp") and os.path.isdir(env["TMPDIR"])
    assert env["LANG"] == "C.UTF-8" and "APPDATA" not in env and "USERPROFILE" not in env
    assert "gateway-secret" not in json.dumps(env) and "OPENAI_API_KEY" not in env
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert wm._sandbox_env(w, "mxc")["LANG"] == "de_DE.UTF-8"


async def test_egress_plain_url_and_credential():
    from goose_web.egress import EgressProxy
    p = EgressProxy("alice")
    assert p.url_plain() == f"http://127.0.0.1:{p.port}" and "@" not in p.url_plain()
    assert p.credential() == f"{p.user}:{p.token}"
    old = p.token
    p.rotate()
    assert p.credential().endswith(p.token) and p.token != old


# ------------------------------------------------------------------ Linux: update button
def test_selfupdate_linux_command_line(env, tmp_path, monkeypatch):
    from goose_web import selfupdate as su
    s, db, pr, c = env
    monkeypatch.setattr(su, "install_dir", lambda: tmp_path)
    monkeypatch.setattr(su, "IS_WINDOWS", False)
    monkeypatch.setattr(su, "bash_exe", lambda: "/bin/bash")
    cmd = su.command_line(s, commit="d" * 40, log_path=tmp_path / "u.log")
    assert cmd[0] == "/bin/bash" and cmd[1] == str(tmp_path / "scripts" / "upgrade.sh")
    assert cmd[cmd.index("-Ref") + 1] == "d" * 40 and "-Detached" in cmd and "-Force" not in cmd
    assert cmd[cmd.index("-WaitHours") + 1] == "12" and cmd[cmd.index("-Log") + 1] == str(tmp_path / "u.log")
    forced = su.command_line(s, commit="d" * 40, log_path=tmp_path / "u.log", force=True)
    assert "-Force" in forced


def test_selfupdate_linux_describe_requires_upgrade_sh_and_refuses_root(env, tmp_path, monkeypatch):
    from goose_web import selfupdate as su
    s, db, pr, c = env
    s.data["update"]["host"] = "*"
    s.data["update"]["repository"] = "GhostNet117/Goose_Web_UI"
    inst = tmp_path / "inst"
    (inst / ".git").mkdir(parents=True)
    (inst / "scripts").mkdir()
    monkeypatch.setattr(su, "install_dir", lambda: inst)
    monkeypatch.setattr(su, "IS_WINDOWS", False)
    monkeypatch.setattr(su, "elevated", lambda: False)
    monkeypatch.setattr(su, "_git", lambda args, cwd, timeout=15: (0, "https://github.com/GhostNet117/Goose_Web_UI.git", ""))
    monkeypatch.setattr(su.shutil, "which", lambda name: "/usr/bin/bash" if name == "bash" else None)
    d = su.describe(s)
    assert d["supported"] is False and "upgrade.sh" in d["reason"]
    (inst / "scripts" / "upgrade.sh").write_text("#!/bin/bash\n", encoding="utf-8")
    d = su.describe(s)
    assert d["supported"] is True and d["reason"] == "", d
    monkeypatch.setattr(su, "elevated", lambda: True)
    d = su.describe(s)
    assert d["supported"] is False and "root" in d["reason"]
    monkeypatch.setattr(su, "elevated", lambda: False)


def test_elevated_is_root_on_posix(monkeypatch):
    from goose_web import selfupdate as su
    if not POSIX:
        pytest.skip("POSIX only")
    monkeypatch.setattr(su, "IS_WINDOWS", False)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert su.elevated() is True
    monkeypatch.setattr(os, "geteuid", lambda: 999)
    assert su.elevated() is False


# ------------------------------------------------------------------ the MXC worker start path: deny + start audit
async def test_mxc_worker_start_uses_denied_paths_and_is_audited(tmp_path, monkeypatch):
    """workers._start_mxc: the policy's deniedPaths comes from the spec's deny list (spec 048); the start is audited
    as sandbox.start with the user and container; on Linux the proxy URL in the policy has no credential and the
    command runs through the wrapper in the profile."""
    from tests import test_mxc as tm
    wm, s, events = tm._manager(tmp_path, monkeypatch)
    tm._layout(tmp_path)
    shared = tmp_path / "shared"
    (shared / "secret").mkdir(parents=True)
    spec = tm._spec(tmp_path, s, network="internet", deny=[str(shared / "secret")])
    w = wm.register("alice", "alice", None, False, [], sandbox=spec)
    w.path_root = spec["profile_root"]
    launched = []

    def fake_launch(exe, policy_file, stderr_file, jobs, desktop=""):
        launched.append((exe, json.loads(Path(policy_file).read_text(encoding="utf-8"))))
        return subprocess.Popen([sys.executable, "-c", tm.FAKE_AGENT], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=stderr_file)

    monkeypatch.setattr(mxc, "launch", fake_launch)
    await wm.ensure("alice")
    assert w.state == "ready" and launched, w.last_error
    exe, pol_ = launched[0]
    assert exe.name == mxc.MXC_PIN["exe"]
    assert pol_["filesystem"]["deniedPaths"] == [mxc.resolved(str(shared / "secret"))]
    url = pol_["runtimeConfig"]["networkProxy"]
    if WIN:
        assert pol_["containment"] == "processcontainer"
        assert url.startswith("http://") and "@" in url and url.endswith(f"127.0.0.1:{w.proxy_port}")
    else:
        assert pol_["containment"] == "bubblewrap"
        assert url == f"http://127.0.0.1:{w.proxy_port}" and "@" not in url
        cmd = pol_["process"]["commandLine"]
        wrapper = Path(spec["profile_root"]) / ".goose-web" / "proxy" / "exec.sh"
        assert wrapper.is_file() and "/bin/sh" in cmd and str(wrapper) in cmd
        proxy = wm.proxies.proxies["alice"]
        assert f"gw-" in wrapper.read_text(encoding="utf-8") and proxy.token in wrapper.read_text(encoding="utf-8")
    assert any(e[0] == "sandbox.start" and e[2].get("container") == spec["name"] for e in events), events
    await wm.stop("alice")
    await wm.shutdown()


# ------------------------------------------------------------------ logging: every agent tool call
async def test_every_tool_call_is_audited_with_the_user_and_the_container():
    import websockets
    from tests import test_sec_agent as tsa
    agent = tsa.FakeAgent()
    server = await websockets.serve(agent.handler, "127.0.0.1", 0)
    from goose_web.hub import Hub
    hub = Hub(tsa.FakeWorkers(server.sockets[0].getsockname()[1]))
    audit = []
    hub.on_audit = lambda client, action, target, detail, ok: audit.append((action, target, detail, ok))
    hub.start()
    try:
        await _tool_audit_body(hub, audit)
    finally:
        server.close()
        await server.wait_closed()


async def _tool_audit_body(hub, audit):
    from tests.test_sec_agent import mk
    up = hub.upstream("alice", "alice")
    c, s = mk()
    hub.attach(up, c)
    st = up.sess("s1")
    w = hub.workers.workers["alice"]
    w.backend = "mxc"
    w.sandbox = {"name": "GooseWeb.t.alice.abc"}
    up._herd_from_update(st, "session/update", {
        "sessionUpdate": "tool_call", "toolCallId": "t1", "title": "developer__shell \u00b7 ls",
        "kind": "execute", "status": "in_progress",
        "rawInput": {"command": "ls -la", "api_key": "SHOULD-NOT-APPEAR", "path": "/ws"},
        "_meta": {"goose": {"toolCall": {"toolName": "developer__shell", "extensionName": "developer"}}}}, False)
    up._herd_from_update(st, "session/update", {
        "sessionUpdate": "tool_call_update", "toolCallId": "t1", "status": "in_progress"}, False)
    up._herd_from_update(st, "session/update", {
        "sessionUpdate": "tool_call_update", "toolCallId": "t1", "status": "completed",
        "content": [{"type": "content", "content": {"type": "text", "text": "SECRET-OUTPUT"}}]}, False)
    tools = [a for a in audit if a[0] == "agent.tool"]
    ends = [a for a in audit if a[0] == "agent.tool.end"]
    assert len(tools) == 1 and len(ends) == 1                     # the in_progress update is not a second record
    d = tools[0][2]
    assert d["tool"] == "developer__shell" and d["extension"] == "developer" and d["callId"] == "t1"
    assert d["profile"] == "alice" and d["container"] == "GooseWeb.t.alice.abc" and d["sandbox"] == "mxc"
    assert "ls -la" in d["args"] and "SHOULD-NOT-APPEAR" not in json.dumps(d)
    assert tools[0][0] == "agent.tool" and tools[0][1] == "s1" and tools[0][3] is True
    e = ends[0][2]
    assert e["status"] == "completed" and "durationMs" in e and e["callId"] == "t1"
    assert e["resultChars"] == len("SECRET-OUTPUT") and "SECRET-OUTPUT" not in json.dumps(ends)
    # a failure is recorded too, with its status
    up._herd_from_update(st, "session/update", {
        "sessionUpdate": "tool_call", "toolCallId": "t2", "title": "shell \u00b7 rm", "status": "pending"}, False)
    up._herd_from_update(st, "session/update", {
        "sessionUpdate": "tool_call_update", "toolCallId": "t2", "status": "failed"}, False)
    assert [a[2]["status"] for a in audit if a[0] == "agent.tool.end"] == ["completed", "failed"]


# ------------------------------------------------------------------ bring-up fix (2026-12-18): AppArmor check
def test_apparmor_problem_is_functional_when_the_profile_list_is_unreadable(tmp_path, monkeypatch):
    """Bring-up fix: as the unprivileged gateway user /sys/kernel/security/apparmor/profiles is root-only, so the
    profile cannot be checked by name: apparmor_problem() asks lxc-exec itself (--dry-run with a minimal proxy
    policy). Root (the list is readable) keeps the by-name check. On Windows: no problem."""
    fake = tmp_path / "lxc-exec"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    if not POSIX:
        monkeypatch.setattr(mxc, "IS_LINUX", False)
        assert mxc.apparmor_problem(fake) == ""
        return
    monkeypatch.setattr(mxc, "IS_LINUX", True)
    monkeypatch.setattr(mxc.shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else None)
    monkeypatch.setattr(mxc, "_userns_restricted", lambda: True)
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)

        class R:
            returncode = 0
            stdout = "Dry run completed. Result: validation passed"
            stderr = ""
        return R()

    monkeypatch.setattr(mxc.subprocess, "run", fake_run)
    # unreadable profile list (None) -> functional dry-run, ok
    monkeypatch.setattr(mxc, "_profile_listed", lambda: None)
    assert mxc.apparmor_problem(fake) == "" and seen and seen[0][1] == "--dry-run"

    # dry-run refused: says so, names the AppArmor profile and the sysctl
    def fake_fail(cmd, **kw):
        class R:
            returncode = 255
            stdout = ("Bubblewrap: runtimeConfig.networkProxy requires unprivileged user and network namespaces, "
                      "which this host refused (unshare --user --net exited with exit status: 1).")
            stderr = ""
        return R()

    monkeypatch.setattr(mxc.subprocess, "run", fake_fail)
    p = mxc.apparmor_problem(fake)
    assert "AppArmor profile" in p and "apparmor_restrict_unprivileged_userns" in p
    # a readable profile list with the profile missing: the by-name answer, no dry-run
    seen.clear()
    monkeypatch.setattr(mxc, "_profile_listed", lambda: False)
    assert "is not loaded" in mxc.apparmor_problem(fake) and seen == []
    # readable and loaded: ok
    monkeypatch.setattr(mxc, "_profile_listed", lambda: True)
    assert mxc.apparmor_problem(fake) == ""
    # the restriction off: ok without any probe
    monkeypatch.setattr(mxc, "_userns_restricted", lambda: False)
    assert mxc.apparmor_problem(fake) == ""


def test_availability_keeps_the_linux_probe_answer_for_status(env, tmp_path, monkeypatch):
    """sandbox status showed 'bubblewrap backend: NO; capabilities: -' on a healthy Linux host: the availability
    record dropped the probe's backends/bubblewrap/capabilities. They are kept now."""
    s, db, pr, c = env
    s.data["sandbox"]["backend"] = "mxc"
    if WIN:
        pytest.skip("Linux probe shape")
    monkeypatch.setattr(mxc, "IS_LINUX", True)
    monkeypatch.setattr(mxc, "IS_WINDOWS", False)
    exe = tmp_path / "lxc-exec"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(mxc, "exe_path", lambda st: exe)
    monkeypatch.setattr(mxc, "verify_install", lambda d: "")
    monkeypatch.setattr(mxc, "run_probe", lambda e, timeout=30.0: ({
        "backends": ["bubblewrap"], "bubblewrap": True, "capabilities": ["proxyEnforcement"],
        "warnings": [], "tier": "base-container", "probes": {}}, ""))
    monkeypatch.setattr(mxc, "apparmor_problem", lambda e=None: "")
    st = mxc.Availability().check(s, refresh=True)
    assert st["available"] is True
    assert st["probe"]["bubblewrap"] is True and st["probe"]["capabilities"] == ["proxyEnforcement"]
    assert st["probe"]["backends"] == ["bubblewrap"]
