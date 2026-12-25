"""Spec 051, security review round 1: network locations never stall the event loop, never leak other teams'
locations, never let a deny or a protected folder be passed by, and the front end leaves nothing of the last person.

- CWE-400: every check of a path on a share runs in a worker thread (request handlers, the ACP firewall of the hub
  and of REST calls, the admin's team saves); on the loop itself reachability, name lookups and link resolution
  answer from what is known and fail closed (a missed call site is refused, never waited on);
- A-12: canonical_dir never opens a network path a member sent (no SMB before the checks);
- CWE-204: share_unreachable (503) only for a location the caller holds - anyone else gets the usual 403;
- CWE-400: the folder picker compares a share's entries as listed (no SMB round trip per entry);
- CWE-636: path_allowed resolves once, and a path that cannot be resolved counts as denied while there are denies;
- CWE-284 (C-11 on shares): a location that is, lies in or holds a protected folder's network form is refused - in
  the team save, the MXC grant and the file API;
- CWE-226 / CWE-117 (front end): toasts are removed when a sign-in ends; audit details show control characters.

Security review round 2:
- CWE-41: share listings compare entries under the listed folder RESOLVED once (no //?/UNC/ or 8.3 spelling
  shows a denied folder); _check_path hands on the canonical form; protected folders are compared by server
  identity (address sets, first labels) and in their resolved (DFS) form; another share of such a server is
  warned about;
- CWE-400 / CWE-770: upload file-handle calls never on the loop; share checks at most 4 at once per person (429);
  at most 4 resolutions per server and 16 in all, a timed-out server marked unreachable, deep paths not walked;
- CWE-636: a network deny is kept lexically (file API and MXC) whatever the cached 'this computer' answer says;
- CWE-400: MXC compares protected network folders lexically (no SMB at a worker start);
- the reviewer route's host is shown without any user:password; an unresolvable share item counts as a top.

Security review round 3:
- CWE-770: a share REQUEST holds one of its person's 4 slots from its first share call until its answer has been
  sent (context.ShareRequests), so its listing, reads and writes count too;
- CWE-636: a server whose addresses are unknown counts as the same server (fail closed; warnings need a known
  match); share grants are decided off the event loop only (MXC worker start in a thread, refused on the loop);
- CWE-226: an expired sign-in draws the sign-in screen, closes every dialog and stands the leave-the-page guards
  down before the fresh page (see test_nothing_of_the_last_person_survives_an_expired_sign_in).

Security review round 4:
- CWE-41: share tops (rename / move / delete, the recycle location) are matched by server identity; a location
  is resolved before it is saved or granted (a DFS namespace path leading elsewhere is refused, its real place is
  checked against the protected folders, an unresolvable one is not granted);
- CWE-636: protected folders whose real place is not known (a resolution failed or timed out) refuse every
  network location until it is known - kept only briefly;
- A-12: \\??\\ (the NT namespace) counts as a network / device path; a page that held a sign-in reloads at
  every sign-in end.

Security review round 5:
- CWE-41: share tops are matched as resolved too (an 8.3 alias under another server name); share denies match
  by server identity in the file API, and MXC gets each deny in the spelling of every grant of that server;
- CWE-770: a share slot is given back once and a late task cannot use it; all people together hold at most
  half of asyncio's default pool, one person at most half of that;
- CWE-226: sign-out draws the sign-in screen and closes every dialog before the fresh page.

Security review round 6 (the loop's cap; fixed after it, for the next review):
- CWE-770: a request gives its share slots back before it waits on the client (download body, upload piece);
- CWE-41: a read-only network location inside a writable one is found by server identity too;
- CWE-367: the content Goose Web reads itself from a share is read from a handle still on the checked share;
- CWE-226: sign-out stands the leave-the-page guards down; a sign-in on a page that held one reloads.
"""
from __future__ import annotations

import asyncio
import os
import socket
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import goose_web
from goose_web import api, context, files, mxc, winshare
from goose_web import policy as pol
from tests.test_team_profiles import ANYCHAT, client_for, env, sign_in, team, user  # noqa: F401  (env: fixture)

WINDOWS = os.name == "nt"
win_only = pytest.mark.skipif(not WINDOWS, reason="UNC network locations are a Windows feature (Linux mounts shares)")
UNC = r"\\192.0.2.10\share\team"
JS = Path(goose_web.__file__).parent / "static" / "js"


@pytest.fixture(autouse=True)
def _no_protected_smb(monkeypatch):
    """No real SMB for protected folders written as network paths (their DFS / link resolution), fresh caches."""
    monkeypatch.setattr(pol, "_resolve_protected_unc", lambda canon: ("", True))
    pol._PROTECTED_NET.clear()
    pol._SERVER_ADDRS.clear()
    yield
    pol._PROTECTED_NET.clear()
    pol._SERVER_ADDRS.clear()


def _member(db, c, policy, name="dee"):
    tid = team(db, "T-" + name, {**ANYCHAT, "files": True, "files_manage": True, **policy})
    u = user(db, name)
    db.set_user_team(u["id"], tid)
    return db.user_by_id(u["id"])


@pytest.fixture()
def recorded_shares(monkeypatch):
    """A reachable share whose resolution is lexical (no SMB) and records whether it ran on the event loop."""
    seen: list[bool] = []

    def fake(p):
        seen.append(pol.on_event_loop())
        canon = pol.network_location(p)
        if not canon or not pol._known_location(canon):
            return None
        return pol._plain_path(canon)
    monkeypatch.setattr(pol, "_real_unc", fake)
    monkeypatch.setattr(pol, "unc_reachable", lambda p: (seen.append(pol.on_event_loop()), True)[1])
    return seen


@pytest.fixture()
def no_smb(monkeypatch):
    """No real SMB in a test: a file system call on a share fails at once (as for a share that is gone) and records
    whether it was made on the event loop."""
    seen: list[tuple[str, bool]] = []

    def wrap(fn):
        def inner(p, *a, **k):
            s = "" if isinstance(p, int) else os.fspath(p)
            if isinstance(s, str) and pol.is_unc_path(s):
                seen.append((fn.__name__, pol.on_event_loop()))
                raise FileNotFoundError(2, "no such share (test)", s)
            return fn(p, *a, **k)
        inner.__name__ = fn.__name__
        return inner
    for name in ("stat", "lstat", "scandir", "mkdir", "open", "rmdir"):
        monkeypatch.setattr(os, name, wrap(getattr(os, name)))
    # R6-3: share folders and downloads are opened through a verified handle (CreateFileW), not os.* - no SMB there
    monkeypatch.setattr(winshare, "open_verified", wrap(winshare.open_verified))

    def wrap_test(name):
        real = getattr(os.path, name)

        def inner(p):
            if isinstance(p, (str, os.PathLike)) and pol.is_unc_path(os.fspath(p)):
                seen.append((name, pol.on_event_loop()))
                return False
            return real(p)
        return inner
    for name in ("isdir", "isfile", "exists", "lexists"):
        monkeypatch.setattr(os.path, name, wrap_test(name))
    long_name = files._long_name

    def no_smb_long_name(p):          # GetLongPathNameW (ctypes) on a share is an SMB call too
        if pol.is_unc_path(str(p)):
            seen.append(("GetLongPathNameW", pol.on_event_loop()))
            return os.path.basename(str(p))
        return long_name(p)
    monkeypatch.setattr(files, "_long_name", no_smb_long_name)
    return seen


# ------------------------------------------------------------------ CWE-400: off the event loop
@win_only
def test_share_paths_are_checked_off_the_event_loop(env, recorded_shares, no_smb):
    s, db, pr, c = env
    dee = _member(db, c, {"allowed_roots": [UNC]})
    pr.ensure_layout(dee)
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        tc.get("/api/fs/list", params={"path": UNC + r"\x"})                     # 404 later: the share is not real
        tc.get("/api/files/list", params={"path": UNC + r"\x"})
        tc.get("/api/files/info", params={"path": UNC + r"\x"})
        tc.post("/api/fs/mkdir", json={"path": UNC + r"\new"}, headers=h)
        tc.post("/api/files/mkdir", json={"path": UNC, "name": "n"}, headers=h)
        tc.post("/api/files/rename", json={"path": UNC + r"\a.txt", "name": "b.txt"}, headers=h)
        tc.post("/api/files/delete", json={"paths": [UNC + r"\a.txt"]}, headers=h)
        tc.post("/api/fs/uploads", json={"dir": UNC, "size": 1, "name": "a.txt", "target": "folder"}, headers=h)
    assert recorded_shares, "no share path was checked"
    assert not any(recorded_shares), "a share path was resolved or probed on the event loop"
    assert no_smb and not [n for n, loop in no_smb if loop], f"file system calls on a share on the loop: {no_smb}"


@win_only
def test_chat_attachments_never_go_to_a_share(env, recorded_shares):
    s, db, pr, c = env
    dee = _member(db, c, {"allowed_roots": [UNC]})
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        r = tc.post("/api/fs/upload", params={"dir": UNC}, files={"f": ("a.txt", b"x")}, headers=h)
    assert r.status_code == 400 and r.json()["error"] == "bad_path"


def test_acp_checks_with_a_network_folder_run_in_a_worker_thread(monkeypatch):
    seen: list[tuple[str, bool]] = []
    monkeypatch.setattr(api.acp_policy, "check", lambda method, params, **kw: seen.append((method, pol.on_event_loop())))
    share = UNC if WINDOWS else "//192.0.2.10/share/team"

    async def go():
        await api._acp_check("session/new", {"cwd": "/w", "additionalDirectories": [share]}, is_admin=False)
        await api._acp_check("session/new", {"cwd": "/w", "additionalDirectories": ["/local"]}, is_admin=False)
    asyncio.run(go())
    assert seen == [("session/new", False), ("session/new", True)]
    assert pol.touches_network({"workingDir": share}) and not pol.touches_network({"cwd": "/w"})


@win_only
def test_a_missed_call_site_fails_closed_instead_of_waiting(monkeypatch):
    """The network steps refuse to wait on the event loop: link resolution is refused; reachability answers from the
    last probe and asks again in the background thread."""
    pol.register_network_roots([UNC])
    server = "192.0.2.10"
    pol._UNC_REACH.pop(server, None)
    probes: list[str] = []

    def probe(srv):
        probes.append(threading.current_thread().name)
        pol._UNC_REACH[srv] = (time.monotonic(), True)
        return True
    monkeypatch.setattr(pol, "_probe_server", probe)
    monkeypatch.setattr(pol.os.path, "realpath", lambda p: (_ for _ in ()).throw(AssertionError("resolved on the loop")))

    async def on_loop():
        return pol._real_unc(UNC + r"\x"), pol.unc_reachable(UNC)
    real, reach = asyncio.run(on_loop())
    assert real is None and reach is False                       # nothing known yet: refused, not waited on
    for _ in range(100):
        if probes:
            break
        time.sleep(0.02)
    assert probes and probes[0].startswith("gw-net")             # ... asked in the background thread
    assert asyncio.run(on_loop())[1] is True                     # and the answer is used from then on


@win_only
def test_a_host_name_is_never_looked_up_on_the_event_loop(monkeypatch):
    looked: list[bool] = []
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: (looked.append(pol.on_event_loop()), ["192.0.2.77"])[1])
    for k in ("nas-test-051.example", "192.0.2.10"):
        pol._LOCAL_CACHE.pop(k, None)

    async def on_loop():
        return pol._is_this_computer("nas-test-051.example"), pol._is_this_computer("192.0.2.10")
    first, literal = asyncio.run(on_loop())
    assert first is True and literal is False                    # a name not known yet is refused; an address at once
    for _ in range(100):
        if looked:
            break
        time.sleep(0.02)
    assert looked == [False]                                     # the lookup ran off the loop
    assert asyncio.run(on_loop())[0] is False                    # then its answer counts


# ------------------------------------------------------------------ A-12: nothing is opened before the checks
@win_only
def test_canonical_dir_never_opens_a_network_path(env, monkeypatch):
    s, db, pr, c = env
    dee = _member(db, c, {})
    pr.ensure_layout(dee)
    opened: list = []
    real_isdir = os.path.isdir
    monkeypatch.setattr(pol.os.path, "isdir", lambda p: opened.append(p) if pol.is_unc_path(str(p)) else real_isdir(p))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: opened.append(a) or (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: opened.append(a) or [])
    assert pol.canonical_dir("//attacker.example/share/x") == r"\\attacker.example\share\x"
    with pytest.raises(pol.Denied, match="folder not allowed"):
        pol.check("session/new", {"cwd": str(pr.workspace(dee)), "additionalDirectories": [r"\\attacker.example\s"]},
                  is_admin=False, policy=c.policy_for(dee), roots=c.roots_for(dee))
    assert opened == []


# ------------------------------------------------------------------ CWE-204: no word about other teams' locations
@win_only
def test_share_unreachable_only_for_a_location_of_ones_own(env, monkeypatch):
    s, db, pr, c = env
    ann = _member(db, c, {"allowed_roots": [UNC]}, name="ann")
    bob = _member(db, c, {"allowed_roots": [r"\\192.0.2.20\bobs"]}, name="bob")
    probed: list[str] = []
    monkeypatch.setattr(pol, "unc_reachable", lambda p: probed.append(str(p)) and False)
    monkeypatch.setattr(pol, "_real_unc", lambda p: None)                      # the server does not answer
    with client_for(c) as tc:
        sign_in(tc, c, ann)
        r = tc.get("/api/fs/list", params={"path": UNC + r"\x"})
        assert r.status_code == 503 and r.json()["error"] == "share_unreachable"
    probed.clear()
    with client_for(c) as tc:
        sign_in(tc, c, bob)
        r = tc.get("/api/fs/list", params={"path": UNC + r"\x"})
        assert r.status_code == 403 and r.json()["error"] == "path_forbidden"
        r = tc.get("/api/files/list", params={"path": UNC + r"\x"})
        assert r.status_code == 403 and r.json()["error"] == "denied"
    assert probed == []                                          # and ann's server was not probed for bob


# ------------------------------------------------------------------ CWE-400: the picker lists a share as listed
def test_the_folder_picker_compares_listed_entries_as_listed(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    root = tmp_path / "loc"
    (root / "secret").mkdir(parents=True)
    (root / "open").mkdir()
    dee = _member(db, c, {"allowed_roots": [str(root)], "deny_roots": [str(root / "secret")]})
    calls: list[tuple[str, bool]] = []
    real = pol._hits_deny
    monkeypatch.setattr(api.acp_policy, "_hits_deny",
                        lambda path, deny, lexical_unc=False, **kw: calls.append((str(path), lexical_unc))
                        or real(path, deny, lexical_unc, **kw))
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        r = tc.get("/api/fs/list", params={"path": str(root)})
    assert r.status_code == 200 and [e["name"] for e in r.json()["entries"]] == ["open"]
    listed = [lx for p, lx in calls if os.path.dirname(p) == str(root)]    # the entries (not the folder's own check)
    assert len(listed) == 2 and all(listed)


# ------------------------------------------------------------------ CWE-636: one resolution, unresolvable = denied
def test_path_allowed_resolves_once_and_an_unresolvable_path_is_denied(tmp_path, monkeypatch):
    root, deny = tmp_path / "loc", tmp_path / "loc" / "secret"
    deny.mkdir(parents=True)
    roots = pol.Roots([str(root)], [str(deny)])
    target = str(root / "a.txt")
    real = pol._real
    calls: list[str] = []
    monkeypatch.setattr(pol, "_real", lambda p: (calls.append(str(p)), real(p))[1])
    assert pol.path_allowed(target, roots)
    assert calls.count(target) == 1                              # resolved once for the deny and the roots
    monkeypatch.setattr(pol, "_real", lambda p: None)
    assert pol._hits_deny(target, [str(deny)]) is True          # cannot be resolved: it may be the denied folder
    assert pol.holds_deny(target, [str(deny)]) is True
    assert pol._hits_deny(target, []) is False                  # no denies: nothing to protect


# ------------------------------------------------------------------ CWE-284: C-11 on shares
@win_only
def test_a_location_exposing_a_protected_folder_is_refused(tmp_path, monkeypatch):
    native = r"\\192.0.2.10\users\admin\AppData\Roaming\Block\goose"
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                 native_roots=[native], users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    for bad in (r"\\192.0.2.10\users", r"\\192.0.2.10\users\admin", native, native + r"\sessions"):
        assert pol.folder_grant_problem(bad, **where) == pol.PROTECTED_ON_SHARE, bad
    assert pol.folder_grant_problem(r"\\192.0.2.10\users\team-docs", **where) == ""
    # the account Goose Web runs as, with its profile on a share: not that folder or above it, nor its AppData
    monkeypatch.setenv("USERPROFILE", r"\\192.0.2.10\home\svc")
    monkeypatch.setenv("APPDATA", r"\\192.0.2.10\home\svc\AppData\Roaming")
    for bad in (r"\\192.0.2.10\home", r"\\192.0.2.10\home\svc", r"\\192.0.2.10\home\svc\AppData\Roaming\x"):
        assert pol.folder_grant_problem(bad, **{**where, "native_roots": []}) == pol.PROTECTED_ON_SHARE, bad
    assert pol.folder_grant_problem(r"\\192.0.2.10\home\svc\Documents\team", **{**where, "native_roots": []}) == ""
    # the MXC grant says the same
    ctx = dict(profile_root=str(tmp_path / "profiles" / "dee"), profiles_root=where["profiles_root"],
               system_dir=where["system_dir"], protected_any=[native], protected_write=[])
    assert mxc.grant_problem(r"\\192.0.2.10\users", "read", **ctx) == pol.PROTECTED_ON_SHARE
    assert mxc.grant_problem(r"\\192.0.2.10\users\team-docs", "modify", **ctx) == ""


@win_only
def test_the_file_api_never_reaches_a_protected_folder_on_a_share(env, monkeypatch, recorded_shares):
    s, db, pr, c = env
    dee = _member(db, c, {"allowed_roots": [UNC]})
    monkeypatch.setattr(type(c), "protected_folders", lambda self: [UNC + r"\goose-system"])
    assert c.path_ok(dee, UNC + r"\notes.md")
    assert not c.path_ok(dee, UNC + r"\goose-system\goose-web.db")
    assert not c.path_ok(dee, UNC + r"\GOOSE-SYSTEM")


# ------------------------------------------------------------------ the front end
def test_nothing_of_the_last_person_survives_an_expired_sign_in():
    """Rounds 1-2 (CWE-226): toasts go at every teardown, and an expired sign-in reloads the page like a sign-out - so
    toasts the last person's in-flight uploads raise later, open dialogs, the upload queue and the folder picker's
    cached roots go too. The sign-in screen says why, from a marker taken out of the address at once."""
    ui = (JS / "ui.js").read_text(encoding="utf-8")
    app = (JS / "app.js").read_text(encoding="utf-8")
    assert "export function clearToasts()" in ui and "toastRoot.replaceChildren()" in ui
    teardown = app.split("function teardown() {", 1)[1].split("\n}\n", 1)[0]
    assert "clearToasts();" in teardown
    lost = app.split("bus.on('unauthorized', () => {", 1)[1].split("\n});", 1)[0]
    # round 3: the sign-in screen at once, every dialog closed, the leave-the-page guards off, then the fresh page
    order = ["signIn.ended = true;", "closeAllModals();", "showLogin();", "clearClientState()",
             "location.replace('/?signin=expired')"]
    assert [lost.index(x) for x in order] == sorted(lost.index(x) for x in order)
    files_js = (JS / "views" / "files.js").read_text(encoding="utf-8")
    for src in (app, files_js):                      # no "Leave site?" prompt can keep the old page
        guard = src.split("window.addEventListener('beforeunload', (e) => {", 1)[1].split("});", 1)[0]
        assert guard.strip().startswith("if (signIn.ended) return;")
    assert "export function closeAllModals()" in ui and "export const signIn = { ended: false };" in ui
    marker = app.split("const SIGNIN_EXPIRED = (() => {", 1)[1].split("})();", 1)[0]
    assert "q.get('signin') !== 'expired'" in marker and "history.replaceState" in marker
    login = app.split("function showLogin() {", 1)[1].split("\n}\n", 1)[0]
    assert login.index("teardown();") < login.index("Your sign-in expired")     # the notice survives its teardown


def test_audit_details_cannot_fake_fields():
    """Rounds 1-2 (CWE-117): escapes for control and line-break characters in every branch (strings and the JSON of
    arrays and objects), white space collapsed, one block per field with indented wrapped lines - never pre-wrap."""
    admin = (JS / "views" / "admin.js").read_text(encoding="utf-8")
    css = (JS.parent / "css" / "app.css").read_text(encoding="utf-8")
    block = admin.split("const LINE_BREAKS =", 1)[1].split("const rowEl", 1)[0]
    assert "[\\u0085\\u2028\\u2029]" in block and ".replace(/\\s+/g, ' ')" in block
    assert "const esc = (s) => shown(JSON.stringify(String(s)).slice(1, -1));" in block
    assert "shown(JSON.stringify(v))" in block                                  # arrays and objects get it too
    assert "h('div', { class: 'adm-kv' }" in block and "detailEl(r.detail)" in admin
    assert "pre-wrap adm-detail" not in admin
    assert ".adm-audit .adm-kv { white-space: normal;" in css and "text-indent: -2ch" in css


# ====================================================================== security review round 2
class _Entry:
    """A directory entry of a fake share listing (os.DirEntry cannot be made by hand)."""
    def __init__(self, folder, name, is_dir):
        self.name, self.path, self._dir = name, folder.rstrip("\\") + "\\" + name, is_dir

    def is_dir(self, follow_symlinks=True):
        return self._dir

    def stat(self, follow_symlinks=True):
        return SimpleNamespace(st_mode=(stat.S_IFDIR | 0o755) if self._dir else (stat.S_IFREG | 0o644), st_size=1,
                               st_mtime=1.0, st_mtime_ns=10 ** 9, st_ctime=1.0, st_file_attributes=0)


@pytest.fixture()
def fake_share_listing(monkeypatch):
    """A share folder whose listing is made up (no SMB): register (folder, names) and the listing gives them;
    an alias spelling of the folder resolves to its long form (policy._real_unc stub)."""
    listings: dict[str, list[tuple[str, bool]]] = {}
    aliases: dict[str, str] = {}
    real_scandir, real_isdir = os.scandir, os.path.isdir

    class _It:
        def __init__(self, items):
            self.items = items

        def __enter__(self):
            return iter(self.items)

        def __exit__(self, *a):
            return False

    def key(p):
        return pol._plain_path(pol.network_location(os.fspath(p)) or os.fspath(p))

    def scandir(p="."):
        k = key(p)
        if k in listings:
            return _It([_Entry(os.fspath(p), n, d) for n, d in listings[k]])
        return real_scandir(p)
    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(os.path, "isdir", lambda p: True if pol.is_unc_path(os.fspath(p)) and key(p) in listings
                        else real_isdir(p))
    real_is_dir = Path.is_dir
    monkeypatch.setattr(Path, "is_dir", lambda self, *a, **k: True if key(self) in listings else real_is_dir(self, *a, **k))

    def fake_real_unc(p):
        canon = pol.network_location(p)
        if not canon or not pol._known_location(canon):
            return None
        k = pol._plain_path(canon)
        for a, longf in aliases.items():
            if k == a or k.startswith(a + "\\"):
                k = longf + k[len(a):]
        return k
    monkeypatch.setattr(pol, "_real_unc", fake_real_unc)
    monkeypatch.setattr(pol, "unc_reachable", lambda p: True)
    real_share_entries = files._share_entries

    def share_entries(folder, limit):
        """R6-3: a Windows share folder is listed through its verified handle - here the made-up listing, with the
        folder's final path as the share would answer it (its long form)."""
        k = key(folder)
        if k in listings:
            return ([_Entry(os.fspath(folder), n, d) for n, d in listings[k]][:limit],
                    files._share_base(fake_real_unc(os.fspath(folder)) or "", folder))
        return real_share_entries(folder, limit)
    monkeypatch.setattr(files, "_share_entries", share_entries)

    def add(folder, names, alias=None):
        listings[key(folder)] = names
        if alias:
            aliases[key(alias)] = key(folder)
            listings[key(alias)] = names
    return add


@win_only
def test_share_listings_hide_denied_folders_in_every_spelling(env, fake_share_listing):
    s, db, pr, c = env
    folder = UNC + r"\team folder"
    dee = _member(db, c, {"allowed_roots": [UNC], "deny_roots": [folder + r"\secret"]})
    fake_share_listing(folder, [("secret", True), ("open", True), ("a.txt", False)], alias=UNC + r"\TEAMFO~1")
    spellings = [folder, "//?/UNC/192.0.2.10/share/team/team folder", UNC + r"\TEAMFO~1", folder.replace("\\", "/")]
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        for sp in spellings:
            r = tc.get("/api/fs/list", params={"path": sp})
            assert r.status_code == 200, (sp, r.text)
            assert sorted(e["name"] for e in r.json()["entries"]) == ["a.txt", "open"], sp
            r = tc.get("/api/files/list", params={"path": sp})
            assert r.status_code == 200, (sp, r.text)
            assert sorted(e["name"] for e in r.json()["entries"]) == ["a.txt", "open"], sp
    # the folder goes on in its canonical form, whatever the caller wrote
    assert str(api._check_path(c, dee, "//?/UNC/192.0.2.10/share/team/team folder")) == folder


@win_only
def test_a_share_folder_that_cannot_be_resolved_lists_nothing(env, fake_share_listing, monkeypatch):
    s, db, pr, c = env
    folder = UNC + r"\x"
    dee = _member(db, c, {"allowed_roots": [UNC], "deny_roots": [UNC + r"\secret"]})
    fake_share_listing(folder, [("a.txt", False)])
    monkeypatch.setattr(pol, "listing_base", lambda p: None)
    monkeypatch.setattr(files, "_share_base", lambda final, p: None)     # R6-3: the base from the listing's handle
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        assert tc.get("/api/fs/list", params={"path": folder}).json()["entries"] == []
        assert tc.get("/api/files/list", params={"path": folder}).json()["entries"] == []


def test_upload_file_handle_calls_never_run_on_the_event_loop():
    """Round 2 (CWE-400): fstat / ftruncate / close of an upload's file and _set_hidden are SMB round trips on a share
    - inside uploads.py's async functions they are only ever handed to a worker thread, never called."""
    import ast
    src = (Path(goose_web.__file__).parent / "uploads.py").read_text(encoding="utf-8")
    bad = []
    for fn in ast.walk(ast.parse(src)):
        if not isinstance(fn, ast.AsyncFunctionDef):
            continue
        stack = list(fn.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue                      # a nested sync function runs in a thread (or is its own check)
            if isinstance(node, ast.Call):
                f = node.func
                name = f.attr if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "os" \
                    else f.id if isinstance(f, ast.Name) else ""
                if name in ("fstat", "ftruncate", "close", "_set_hidden"):
                    bad.append(f"{fn.name}:{node.lineno} {name}")
            stack.extend(ast.iter_child_nodes(node))
    assert bad == []


def test_one_person_runs_at_most_four_share_checks_at_once():
    gate = threading.Event()

    async def go():
        user = {"id": 4242}
        tasks = [asyncio.create_task(context.share_thread(user, gate.wait, 5)) for _ in range(context.SHARE_CHECKS_PER_PERSON)]
        await asyncio.sleep(0.05)
        with pytest.raises(context.HTTPError) as e:
            await context.share_thread(user, lambda: True)
        assert e.value.status == 429 and e.value.code == "busy"
        assert await context.share_thread({"id": 4343}, lambda: "other") == "other"     # someone else is not held
        gate.set()
        assert all(await asyncio.gather(*tasks))
        assert await context.share_thread(user, lambda: "again") == "again"
    asyncio.run(go())


@win_only
def test_share_resolution_is_capped_per_server_and_a_stall_marks_the_server(monkeypatch):
    pol.register_network_roots([UNC])
    monkeypatch.setattr(pol, "unc_reachable", lambda p: True)
    server = "192.0.2.10"
    called: list[str] = []
    monkeypatch.setattr(pol.os.path, "realpath", lambda p: (called.append(p), p)[1])
    pol._UNC_INFLIGHT.clear()
    monkeypatch.setitem(pol._UNC_INFLIGHT, server, pol.UNC_INFLIGHT_PER_SERVER)
    assert pol._real_unc(UNC + r"\x") is None and called == []           # this server is busy: refused at once
    pol._UNC_INFLIGHT.clear()
    deep = UNC + "".join(rf"\d{i}" for i in range(pol.UNC_RESOLVE_PARTS + 1))
    assert pol._real_unc(deep) is None and called == []                 # deeper than any share folder: not walked
    assert pol._real_unc(UNC + r"\x") == (UNC + r"\x").lower() and pol._UNC_INFLIGHT == {}
    # a server that accepts the connection and then does not answer: refused, and marked unreachable
    monkeypatch.setattr(pol, "UNC_RESOLVE_SECONDS", 0.2)
    release = threading.Event()
    monkeypatch.setattr(pol.os.path, "realpath", lambda p: release.wait(5) and p)
    pol._UNC_REACH.pop(server, None)
    t0 = time.monotonic()
    assert pol._real_unc(UNC + r"\slow") is None and time.monotonic() - t0 < 2
    assert pol._UNC_REACH[server][1] is False
    release.set()


@win_only
def test_protected_folders_are_compared_by_server_identity(tmp_path, monkeypatch):
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                 users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    native = r"\\nas01\users\admin\AppData\Roaming\Block\goose"
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: {"nas01": ["192.0.2.10"],
                                                                   "nas01.corp.example": ["192.0.2.10"],
                                                                   "files": ["192.0.2.10"],
                                                                   "other": ["192.0.2.99"]}.get(name, ["192.0.2.55"]))
    for k in ("nas01", "nas01.corp.example", "files", "other", "192.0.2.10"):
        pol._LOCAL_CACHE.pop(k, None)
    for alias in (r"\\nas01.corp.example\users", r"\\192.0.2.10\users", r"\\files\users\admin"):
        assert pol.folder_grant_problem(alias, native_roots=[native], **where) == pol.PROTECTED_ON_SHARE, alias
    assert pol.folder_grant_problem(r"\\other\users", native_roots=[native], **where) == ""
    assert pol.folder_grant_problem(r"\\192.0.2.10\teams\infosec", native_roots=[native], **where) == ""
    # ... but the admin page warns: another share of that server could name the same folder
    w = pol.team_warnings({**ANYCHAT, "allowed_roots": [r"\\192.0.2.10\teams\infosec"]}, hints=1, members=1,
                          protected=[native])
    assert any(x.get("code") == "share_server_protected" for x in w)
    # a DFS namespace path of a protected folder: its target counts too
    monkeypatch.setattr(pol, "_resolve_protected_unc",
                        lambda canon: (r"\\192.0.2.10\users\admin\AppData\Roaming\Block\goose" if "dfs" in canon.lower()
                                       else "", True))
    pol._PROTECTED_NET.clear()
    dfs = r"\\corp.example\dfs\home\admin\AppData\Roaming\Block\goose"
    assert pol.folder_grant_problem(r"\\192.0.2.10\users", native_roots=[dfs], **where) == pol.PROTECTED_ON_SHARE


@win_only
def test_the_file_api_refuses_a_protected_folder_by_another_server_name(env, monkeypatch, recorded_shares):
    s, db, pr, c = env
    dee = _member(db, c, {"allowed_roots": [r"\\192.0.2.10\data"]})
    monkeypatch.setattr(type(c), "protected_folders", lambda self: [r"\\nas01\data\goose-system"])
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["192.0.2.10"] if name == "nas01" else [])
    assert c.path_ok(dee, r"\\192.0.2.10\data\notes.md")
    assert not c.path_ok(dee, r"\\192.0.2.10\data\goose-system\goose-web.db")


def test_a_network_deny_is_kept_whatever_the_cached_answer_says(monkeypatch, tmp_path):
    share_deny = (r"\\nas-flip\share\team\secret" if WINDOWS else None)
    if not WINDOWS:
        pytest.skip("UNC denies are a Windows feature")
    monkeypatch.setattr(pol, "_is_this_computer", lambda server, fresh=False: True)    # the answer flipped
    assert pol.deny_list({"deny_roots": [share_deny, "*", ""]}) == [share_deny]
    ctx = dict(profile_root=str(tmp_path / "p" / "dee"), profiles_root=str(tmp_path / "p"),
               system_dir=str(tmp_path / "p" / "_system"), protected_write=[], protected_any=[])
    kept, refused = mxc.filter_denies([share_deny, r"\\nas-flip\share"], **ctx)
    assert kept == [share_deny] and [d for d, _ in refused] == [r"\\nas-flip\share"]     # a share root: refused


@win_only
def test_mxc_compares_protected_network_folders_without_resolving_them(monkeypatch):
    monkeypatch.setattr(mxc.os.path, "realpath", lambda p: (_ for _ in ()).throw(AssertionError("resolved over SMB")))
    assert mxc._forms(r"\\192.0.2.10\users\admin\AppData") == {mxc._norm(r"\\192.0.2.10\users\admin\AppData")}


def test_the_reviewer_route_host_never_shows_a_password():
    class R:
        id, models, engine, origin, provider_id = "r1", ["m"], "openai", "config", ""
        base_url = "https://svc:s3cr3t@api.example.com:8443/v1"
    gw = SimpleNamespace(routes=[R()], probe_cache=lambda: {})
    opt = api._reviewer_options(gw)[0]
    assert opt["host"] == "api.example.com:8443" and "s3cr3t" not in str(opt)


@win_only
def test_an_unresolvable_share_item_counts_as_a_top_folder(monkeypatch):
    monkeypatch.setattr(files, "_real", lambda p: "")
    monkeypatch.setattr(files.os, "lstat", lambda p: SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0,
                                                                    st_reparse_tag=0))
    assert files._is_top(UNC + r"\TOPFOL~1", [UNC + r"\top folder"])


# ====================================================================== security review round 3
def test_a_share_request_holds_one_slot_until_its_answer():
    """Round 3 (CWE-770): with ShareRequests, a request's first share call takes one of the person's slots for the
    WHOLE request - its later share work (the listing, a read) runs in it - and a request beyond them is refused."""
    import httpx
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    gate = threading.Event()

    async def endpoint(request):
        u = {"id": 77}
        try:
            await context.share_thread(u, lambda: True)              # the check
            await context.share_thread(u, gate.wait, 5)              # the listing or read: in the same slot
            await context.share_thread(u, lambda: True)
        except context.HTTPError as e:
            return PlainTextResponse(e.code, status_code=e.status)
        return PlainTextResponse("ok")
    app = context.ShareRequests(Starlette(routes=[Route("/x", endpoint)]))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            first = [asyncio.create_task(client.get("/x")) for _ in range(context.SHARE_CHECKS_PER_PERSON)]
            await asyncio.sleep(0.3)
            fifth = await client.get("/x")
            assert fifth.status_code == 429 and fifth.text == "busy"
            gate.set()
            done = await asyncio.gather(*first)
            assert [r.status_code for r in done] == [200] * context.SHARE_CHECKS_PER_PERSON
            assert (await client.get("/x")).status_code == 200      # every slot was given back
    asyncio.run(go())
    from goose_web import app as gw_app
    import inspect
    assert "add_middleware(ShareRequests)" in inspect.getsource(gw_app.create_app)


@win_only
def test_an_unknown_server_address_counts_as_the_same_server(tmp_path, monkeypatch):
    """Round 3 (CWE-636): a lookup that fails is no proof of another server - a location with the share name of a
    protected folder is refused; another share is not; no warning comes from an unknown answer."""
    def no_answer(name, budget=3.0):
        raise OSError("no answer")
    monkeypatch.setattr(pol, "_resolve", no_answer)
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                 users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    native = r"\\nas01\users\admin\AppData\Roaming\Block\goose"
    assert pol.folder_grant_problem(r"\\192.0.2.10\users", native_roots=[native], **where) == pol.PROTECTED_ON_SHARE
    assert pol.folder_grant_problem(r"\\192.0.2.10\teams", native_roots=[native], **where) == ""
    w = pol.team_warnings({**ANYCHAT, "allowed_roots": [r"\\192.0.2.10\teams"]}, hints=1, members=1,
                          protected=[native])
    assert not any(x.get("code") == "share_server_protected" for x in w)
    assert pol._SERVER_ADDRS["nas01"][1] == frozenset()          # kept as unknown, and only briefly
    assert pol.SERVER_ADDRS_FAILED_SECONDS < pol._LOCAL_CACHE_SECONDS


@win_only
def test_a_share_grant_is_never_decided_on_the_event_loop(tmp_path):
    ctx = dict(profile_root=str(tmp_path / "p" / "dee"), profiles_root=str(tmp_path / "p"),
               system_dir=str(tmp_path / "p" / "_system"), protected_any=[], protected_write=[])

    async def on_loop():
        return mxc.grant_problem(r"\\192.0.2.10\teams\x", "modify", **ctx)
    assert "off the event loop" in asyncio.run(on_loop())          # a missed call site: refused, never granted
    assert mxc.grant_problem(r"\\192.0.2.10\teams\x", "modify", **ctx) == ""
    src = (Path(goose_web.__file__).parent / "workers.py").read_text(encoding="utf-8")
    start = src.split("async def _start_mxc", 1)[1].split("\n    async def ", 1)[0]
    assert "await asyncio.to_thread(\n            mxc.filter_grants," in start
    assert "await asyncio.to_thread(\n            mxc.filter_denies," in start


# ====================================================================== security review round 4
@win_only
def test_share_tops_are_matched_by_server_identity(monkeypatch):
    """Round 4 (CWE-41): another team's share top reached by another name of its server is still a top (never
    renamed, moved or deleted), and the deepest location by identity is the item's location."""
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    tops = [r"\\10.0.0.5\share", r"\\fs\share\B"]
    monkeypatch.setattr(files, "_real", lambda p: pol._plain_path(pol.network_location(str(p)) or str(p)))
    monkeypatch.setattr(files.os, "lstat", lambda p: SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0,
                                                                    st_reparse_tag=0))
    assert files._is_top(r"\\10.0.0.5\share\B", tops) and files._is_top(r"\\10.0.0.5\share\b", tops)
    assert not files._is_top(r"\\10.0.0.5\share\C", tops)
    assert files._location_of(r"\\10.0.0.5\share\B\x.txt", tops) == r"\\fs\share\B"
    assert files._location_of(r"\\10.0.0.5\share\C\x.txt", tops) == r"\\10.0.0.5\share"
    assert pol.unc_contains(r"\\fs\share\B", r"\\10.0.0.5\SHARE\b\deep") and not pol.unc_contains(
        r"\\fs\share\B", r"\\10.0.0.5\other\B")


@win_only
def test_a_location_is_resolved_before_it_is_saved_or_granted(tmp_path, monkeypatch):
    """Round 4 (CWE-41): a location that leads elsewhere (a DFS namespace path, a redirect) is refused; its real
    place is checked against the protected folders; one that cannot be checked now is not granted."""
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                 users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    native = r"\\192.0.2.20\users\admin\AppData\Roaming\Block\goose"
    ctx = dict(profile_root=str(tmp_path / "p" / "dee"), profiles_root=where["profiles_root"],
               system_dir=where["system_dir"], protected_any=[native], protected_write=[])
    leads = {r"\\192.0.2.10\dfs\team": (r"\\192.0.2.30\real\team", True),
             r"\\192.0.2.10\dfs\home": (r"\\192.0.2.10\dfs\home", True),
             r"\\192.0.2.10\dfs\down": ("", False)}
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: leads.get(pol.network_location(canon),
                                                                            (pol.network_location(canon), True)))
    # leads to another server and share: refused at the save and at the grant
    assert "leads to another place" in pol.folder_grant_problem(r"\\192.0.2.10\dfs\team", native_roots=[native], **where)
    assert "leads to another place" in mxc.grant_problem(r"\\192.0.2.10\dfs\team", "modify", **ctx)
    # its real place holds a protected folder: refused
    leads[r"\\192.0.2.10\dfs\home"] = (r"\\192.0.2.20\users\admin", True)
    assert "leads to another place" in pol.folder_grant_problem(r"\\192.0.2.10\dfs\home", native_roots=[native], **where)
    monkeypatch.setattr(pol, "location_leads_elsewhere", lambda canon, r: False)     # say the server only renames
    assert pol.folder_grant_problem(r"\\192.0.2.10\dfs\home", native_roots=[native], **where) == pol.PROTECTED_ON_SHARE
    assert mxc.grant_problem(r"\\192.0.2.10\dfs\home", "read", **ctx) == pol.PROTECTED_ON_SHARE
    # cannot be checked now: saved (it is resolved again before use) but not granted at this start
    assert pol.folder_grant_problem(r"\\192.0.2.10\dfs\down", native_roots=[native], **where) == ""
    assert "could not be checked" in mxc.grant_problem(r"\\192.0.2.10\dfs\down", "read", **ctx)


@win_only
def test_protected_folders_of_unknown_place_refuse_every_network_location(tmp_path, monkeypatch, env):
    """Round 4 (CWE-636): while a protected folder's real place is not known (its resolution failed or timed out),
    no network location is saved, granted or reached - and that answer is kept only briefly."""
    s, db, pr, c = env
    monkeypatch.setattr(pol, "_resolve_protected_unc", lambda canon: ("", False))
    where = dict(profiles_root=str(tmp_path / "profiles"), system_dir=str(tmp_path / "profiles" / "_system"),
                 users_root=str(tmp_path / "Users"), own_home=str(tmp_path / "Users" / "me"))
    native = r"\\corp.example\dfs\home\admin\AppData\Roaming\Block\goose"
    assert pol.folder_grant_problem(r"\\192.0.2.10\teams", native_roots=[native], **where) == pol.PROTECTED_ON_SHARE
    key = next(k for k, v in pol._PROTECTED_NET.items() if native in k)
    assert pol._PROTECTED_NET[key][2] is False and pol.PROTECTED_INCOMPLETE_SECONDS < 60
    assert pol.network_overlaps_protected(r"\\192.0.2.10\teams\x", [native], contains=False)
    monkeypatch.setattr(pol, "_resolve_protected_unc", lambda canon: (r"\\192.0.2.40\home\admin\AppData", True))
    pol._PROTECTED_NET.clear()
    assert pol.folder_grant_problem(r"\\192.0.2.10\teams", native_roots=[native], **where) == ""   # known now


def test_the_nt_namespace_prefix_counts_as_a_network_path(monkeypatch):
    from goose_web import security
    assert security.is_unc_path("\\??\\UNC\\attacker.example\\share") and security.is_unc_path("\\??\\C:\\x")
    assert not security.is_unc_path("/??/x")                 # only the backslash form reaches the NT namespace
    if WINDOWS:
        opened: list = []
        real_isdir = os.path.isdir
        monkeypatch.setattr(pol.os.path, "isdir", lambda p: opened.append(p) or real_isdir(p))
        assert pol.canonical_dir("\\??\\UNC\\attacker.example\\share") == "\\??\\UNC\\attacker.example\\share"
        assert opened == []
        assert pol.network_location("\\??\\UNC\\attacker.example\\share") == ""     # never a usable share form
        assert pol.network_location_problem("\\??\\UNC\\attacker.example\\share")


def test_a_page_that_held_a_sign_in_reloads_at_every_sign_in_end():
    app = (JS / "app.js").read_text(encoding="utf-8")
    boot = app.split("if (e.status === 401 || e.status === 403) {", 1)[1].split("\n    }\n", 1)[0]
    assert "if (hadSession) { signIn.ended = true; closeAllModals(); showLogin();" in boot
    assert "location.replace('/?signin=expired')" in boot
    assert "hadSession = true;" in app.split("async function startApp(me) {", 1)[1].split("\n}\n", 1)[0]


# ====================================================================== security review round 5
@win_only
def test_share_tops_are_matched_as_they_resolve_too(monkeypatch):
    """Round 5 (CWE-41): the 8.3 alias of another team's share top, under another name of its server, is a top."""
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    tops = [r"\\10.0.0.5\share", r"\\fs\share\TeamLocationB"]
    aliases = {r"\\10.0.0.5\share\teamlo~1": r"\\10.0.0.5\share\teamlocationb"}

    def real(p):
        k = pol._plain_path(pol.network_location(str(p)) or str(p))
        for a, longf in aliases.items():
            if k == a or k.startswith(a + "\\"):
                return longf + k[len(a):]
        return k
    monkeypatch.setattr(files, "_real", real)
    monkeypatch.setattr(files.os, "lstat", lambda p: SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0,
                                                                    st_reparse_tag=0))
    assert files._is_top(r"\\10.0.0.5\share\TEAMLO~1", tops)
    assert files._location_of(r"\\10.0.0.5\share\TEAMLO~1\x.txt", tops) == r"\\fs\share\TeamLocationB"


@win_only
def test_share_denies_match_by_server_identity(monkeypatch):
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    monkeypatch.setattr(pol, "_real", lambda p: pol._plain_path(pol.network_location(str(p)) or str(p)))
    deny = [r"\\fs\share\secret"]
    assert pol._hits_deny(r"\\10.0.0.5\share\secret\x.txt", deny)
    assert pol._hits_deny(r"\\10.0.0.5\share\SECRET", deny, lexical_unc=True)
    assert not pol._hits_deny(r"\\10.0.0.5\share\open\x.txt", deny)
    assert pol.holds_deny(r"\\10.0.0.5\share", deny) and not pol.holds_deny(r"\\10.0.0.5\share\open", deny)
    # MXC compares paths as text: the deny also goes in the spelling of each grant of the same server
    out = mxc.align_network_denies([r"\\fs\share\secret"], {r"\\10.0.0.5\share": "modify", r"\\other\x": "read"})
    assert r"\\10.0.0.5\share\secret" in out and r"\\fs\share\secret" in out and len(out) == 2
    src = (Path(goose_web.__file__).parent / "workers.py").read_text(encoding="utf-8")
    assert "await asyncio.to_thread(mxc.align_network_denies, denies, grants)" in src


def test_a_share_slot_is_given_back_once_and_never_used_late():
    """Round 5 (CWE-770): a task a share request left behind runs per call on its own slot, never on the request's
    given-back one; all people together hold at most SHARE_WORK_TOTAL share slots."""
    async def go():
        loop = asyncio.get_running_loop()
        hold = context._ShareHold()
        hold.done = True
        tok = context._SHARE_REQUEST.set(hold)
        try:
            ev = threading.Event()
            task = asyncio.create_task(context.share_thread({"id": 91}, ev.wait, 5))
            await asyncio.sleep(0.1)
            gates = context._SHARE_GATES[loop]
            assert gates[91]._value == context.SHARE_CHECKS_PER_PERSON - 1 and hold.gate is None
            ev.set()
            await task
            assert gates[91]._value == context.SHARE_CHECKS_PER_PERSON
        finally:
            context._SHARE_REQUEST.reset(tok)
        # the total: one slot each for SHARE_WORK_TOTAL people fills it, the next person is refused at once
        ev2 = threading.Event()
        held = [asyncio.create_task(context.share_thread({"id": 1000 + i}, ev2.wait, 5))
                for i in range(context.SHARE_WORK_TOTAL)]
        await asyncio.sleep(0.2)
        with pytest.raises(context.HTTPError) as e:
            await context.share_thread({"id": 2000}, lambda: True)
        assert e.value.status == 429
        ev2.set()
        await asyncio.gather(*held)
        assert await context.share_thread({"id": 2000}, lambda: "ok") == "ok"
    asyncio.run(go())
    assert context.SHARE_CHECKS_PER_PERSON <= max(1, context.SHARE_WORK_TOTAL // 2)


def test_sign_out_draws_the_sign_in_screen_before_the_fresh_page():
    app = (JS / "app.js").read_text(encoding="utf-8")
    out = app.split("async function logout() {", 1)[1].split("\n}\n", 1)[0]
    order = ["teardown();", "closeAllModals();", "showLogin();", "await clearClientState();", "location.replace('/')"]
    assert [out.index(x) for x in order] == sorted(out.index(x) for x in order)


# ====================================================================== security review round 6
@win_only
def test_read_only_nesting_is_found_by_server_identity(monkeypatch):
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    assert pol.read_only_nesting_problem([r"\\fs\share\finance"], [r"\\10.0.0.5\share"])
    assert pol.read_only_nesting_problem([r"\\10.0.0.5\SHARE\Finance\x"], [r"\\fs\share\finance"])
    assert pol.read_only_nesting_problem([r"\\other\share\finance"], [r"\\10.0.0.5\share"]) == ""


def test_a_request_gives_its_share_slots_back_before_it_waits_on_the_client():
    """Round 6 (CWE-770): after share_release a request holds no slot (a stalled download or a slow upload piece
    cannot take them all); its later share calls wait for a slot instead of being refused."""
    import httpx
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    gate = threading.Event()

    async def stalled(request):
        u = {"id": 501}
        await context.share_thread(u, lambda: True)           # the checks of the request
        context.share_release()                               # then the body goes out slowly
        await asyncio.to_thread(gate.wait, 5)
        await context.share_thread(u, lambda: True)           # a later share call: waits its turn, never 429
        return PlainTextResponse("ok")

    async def quick(request):
        try:
            await context.share_thread({"id": 501}, lambda: True)
        except context.HTTPError as e:
            return PlainTextResponse(e.code, status_code=e.status)
        return PlainTextResponse("ok")
    app = context.ShareRequests(Starlette(routes=[Route("/stalled", stalled), Route("/quick", quick)]))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            slow = [asyncio.create_task(client.get("/stalled")) for _ in range(context.SHARE_CHECKS_PER_PERSON)]
            await asyncio.sleep(0.3)
            assert (await client.get("/quick")).status_code == 200      # nothing is held while they wait
            gate.set()
            assert [r.status_code for r in await asyncio.gather(*slow)] == [200] * context.SHARE_CHECKS_PER_PERSON
    asyncio.run(go())
    src = (Path(goose_web.__file__).parent / "files.py").read_text(encoding="utf-8")
    dl = src.split("async def download_response(", 1)[1].split("\nasync def ", 1)[0]
    # R6-3: a Windows share file is opened once through a verified handle and sent from it (opened=fp)
    assert dl.index("_open_share_file, p") < dl.index("share_release()") < dl.index("return _SentFile(")
    assert "opened=fp, stat_result=st" in dl.split("share_release()", 1)[1].split("return _SentFile(", 1)[1][:200]
    rest = dl.split("return _SentFile(", 1)[1]
    assert rest.index("open_checked(p)") < rest.index("share_release()") < rest.index("return _SentFile(")
    up = (Path(goose_web.__file__).parent / "uploads.py").read_text(encoding="utf-8")
    assert up.index("share_release()") < up.index("n = await _receive(request, fd, offset")


@win_only
def test_content_is_read_from_a_handle_still_on_the_checked_share(tmp_path, monkeypatch):
    """Round 6 (CWE-367): a share's server could answer the check and the read differently (a DFS referral on the
    second open) - the content is read only from a handle whose final path is still on the checked server and share.
    Security loop 2: through winshare (one verified handle), and where the handle PHYSICALLY is must be on the checked
    share too (a DFS referral's target); here local NTFS stands in for the share's open."""
    f = tmp_path / "x.txt"
    f.write_bytes(b"hello")
    real_open_verified = winshare.open_verified
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: real_open_verified(str(f), **kw))
    place = {"final": r"\\192.0.2.10\share\team\x.txt", "physical": r"\\192.0.2.10\share\team\x.txt"}
    monkeypatch.setattr(winshare, "final_path", lambda h: place["final"])
    monkeypatch.setattr(winshare, "physical_path", lambda h: place["physical"])
    assert files._read_upto(Path(UNC + r"\x.txt"), 5) == b"hello"
    place["final"] = r"\\127.0.0.1\C$\Goose_Web_Profiles\_system\db"
    with pytest.raises(PermissionError):
        files._read_upto(Path(UNC + r"\x.txt"), 5)
    with pytest.raises(PermissionError):
        files._hash_file(UNC + r"\x.txt")
    place["final"] = r"\\192.0.2.10\share\team\x.txt"
    place["physical"] = r"\\dfs-target\other\x.txt"                       # loop 2: a DFS referral elsewhere
    with pytest.raises(PermissionError):
        files._read_head(Path(UNC + r"\x.txt"))
    place["physical"] = None                                                # cannot be told: refused too
    with pytest.raises(PermissionError):
        files._read_head(Path(UNC + r"\x.txt"))


def test_sign_out_lets_nothing_hold_the_fresh_page_and_a_second_sign_in_reloads():
    app = (JS / "app.js").read_text(encoding="utf-8")
    out = app.split("async function logout() {", 1)[1].split("\n}\n", 1)[0]
    assert out.index("signIn.ended = true;") < out.index("teardown();") < out.index("location.replace('/')")
    logged = app.split("onLoggedIn: async (res) => {", 1)[1].split("\n    },", 1)[0]
    assert logged.strip().splitlines()[0].startswith("//") and \
        "if (hadSession) { signIn.ended = true; location.replace('/'); return; }" in logged
    ui = (JS / "ui.js").read_text(encoding="utf-8")
    assert "const r = await fn(e); if (opts.success && r !== false)" in ui
