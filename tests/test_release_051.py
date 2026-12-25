"""Spec 051, release fixes (2026-12-24): a share that sends a file elsewhere is said as such and a plain access denied
as such (/api/fs/read once gave the share text for every access denied, a local file's too); the preview's read of
the content answers a refused read instead of a 500; every change and read that goes through files._os_error tells a
referral from an access denied; the save error for a relative location says "Locations".

Security loop 4 round 1 (the release review): a network location stays a protected top folder while its server name
does not resolve (CWE-636); an administrator's recipe whose source is on a share - or in a person's own extra
folder - does not feed the team by itself (Z-4, CWE-829); an administrator's chat folder on a share, or resolving to
one, counts as member-writable for the plugin confirmation (SD-2, CWE-829), as does a person's own extra folder."""
import json
import os
from pathlib import Path

import pytest
import yaml

from goose_web import api, files, winshare
from goose_web import guard as G
from goose_web import policy as pol
from goose_web.app import wire_security_hooks
from goose_web.context import HTTPError
from goose_web.hub import Hub
from tests.test_files import crew
from tests.test_guard_hub import Workers
from tests.test_library import refs, with_team
from tests.test_profiles import make
from tests.test_team_profiles import client_for, env, sign_in, user  # noqa: F401  (env: fixture)

# conftest's autouse _no_share_resolution replaces these for every test; the originals, taken at import (before any
# fixture runs), are exercised below (security loop 4 round 1 observation: no test ran them)
_REAL_PROTECTED = pol._resolve_protected_unc
_REAL_BOUNDED = pol._bounded_realpath

DENIED = "Access denied by the file system (or the file is in use)"
SENT = "The share sent this item to another place; nothing was read or changed."


def test_os_error_tells_a_referral_from_an_access_denied():
    e = files._os_error(winshare.SentElsewhere("the share sent x to another place"))
    assert (e.status, e.code, e.message) == (403, "denied", SENT)
    e = files._os_error(PermissionError(13, "Access is denied"))
    assert (e.status, e.code, e.message) == (403, "denied", DENIED)
    assert files._os_error(winshare.SentElsewhere("x"), " - kept").message == SENT + " - kept"
    assert files._os_error(FileNotFoundError(2, "gone")).status == 404


@pytest.mark.parametrize("raised, status, text", [
    (winshare.SentElsewhere("the share sent it elsewhere"), 403, "The share sent this file to another place; it is not read."),
    (PermissionError(13, "Access is denied"), 403, DENIED),
    (FileNotFoundError(2, "gone"), 404, "File not found"),
    (IsADirectoryError(21, "a folder now"), 404, "File not found"),
])
def test_fs_read_says_what_refused_the_read(env, monkeypatch, raised, status, text):
    s, db, pr, c = env
    dee, _ann, _tid, tf = crew(env)
    f = tf / "notes.txt"
    f.write_text("hello")

    def refuse(p, mode="rb"):
        raise raised
    monkeypatch.setattr(files, "open_checked", refuse)
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        r = tc.get("/api/fs/read", params={"path": str(f)})
    assert r.status_code == status, r.text
    assert r.json()["message"] == text
    assert not db.query("SELECT id FROM audit WHERE action='files.read'")      # nothing was read, nothing audited


@pytest.mark.parametrize("raised, text", [
    (winshare.SentElsewhere("the share sent it elsewhere"), SENT),
    (PermissionError(13, "Access is denied"), DENIED),
])
@pytest.mark.parametrize("name, data", [("notes.txt", b"hello"), ("img.png", b"\x89PNG\r\n\x1a\n" + bytes(40))])
def test_the_preview_answers_a_refused_read_of_the_content(env, monkeypatch, raised, text, name, data):
    s, db, pr, c = env
    dee, _ann, _tid, tf = crew(env)
    (tf / name).write_bytes(data)

    def refuse(p, n):
        raise raised
    monkeypatch.setattr(files, "_read_upto", refuse)      # the read after the file check and its first bytes
    with client_for(c) as tc:
        sign_in(tc, c, dee)
        r = tc.get("/api/files/preview", params={"path": str(tf / name)})
    assert r.status_code == 403, r.text                     # before the release fix: 500 server_error
    assert r.json()["error"] == "denied" and r.json()["message"] == text
    assert not db.query("SELECT id FROM audit WHERE action='files.preview'")


def test_a_sha256_sent_elsewhere_says_so(env, monkeypatch):
    s, db, pr, c = env
    dee, _ann, _tid, tf = crew(env)
    (tf / "big.bin").write_bytes(b"x" * 100)

    def refuse(*a, **kw):
        raise winshare.SentElsewhere("the share sent it elsewhere")
    monkeypatch.setattr(files, "_hash_file", refuse)
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        r = tc.post("/api/files/hash", json={"path": str(tf / "big.bin")}, headers=h)
    assert r.status_code == 403 and r.json()["message"] == SENT, r.text


def test_a_relative_location_is_refused_with_the_word_locations():
    for key in ("allowed_roots", "read_roots", "deny_roots"):
        with pytest.raises(HTTPError) as e:
            api._clean_policy_fields({key: ["relative\\kb"]})
        assert (e.value.status, e.value.code) == (400, "bad_folder")
        assert e.value.message == "Locations must be absolute paths: relative\\kb"
        assert "Extra folders" not in e.value.message


# ---------------------------------------------------------------------- security loop 4 round 1
def test_a_network_location_stays_a_top_while_its_server_does_not_resolve(monkeypatch):
    stored = {"allowed_roots": [r"\\fs.example\share\team", r"C:\Local\Kb"], "read_roots": ["//fs.example/docs"]}
    monkeypatch.setattr(pol, "usable_root", lambda r: True)
    up = files._stored_tops(stored)
    # a failed name lookup makes every network location unusable for a while: its top stays (lexically)
    monkeypatch.setattr(pol, "usable_root", lambda r: False)
    down = files._stored_tops(stored)
    if os.name == "nt":
        assert up == [r"\\fs.example\share\team", r"C:\Local\Kb", r"\\fs.example\docs"]
        assert down == [r"\\fs.example\share\team", r"\\fs.example\docs"]   # the local one follows usable_root
    else:
        # Linux has no network locations (a share is a mount point there): every entry follows usable_root, and
        # "//fs.example/docs" is an absolute local path
        assert up == ["//fs.example/docs"] and down == []
    assert files._stored_tops({"allowed_roots": [r"\\.\pipe\x", "\\\\fs\\a\x00b", 7, None]}) == []


def test_a_recipe_on_a_share_or_in_a_persons_own_folder_does_not_feed_the_team(tmp_path, monkeypatch):
    """Z-4 since spec 051: members may write network locations - a source on a share is never followed by itself;
    a person's own extra folder (policy overrides) is a folder that member writes."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    tid = with_team(db, alice)
    own = Path(native) / "config" / "recipes"
    own.mkdir(parents=True, exist_ok=True)
    (own / "daily.yaml").write_text(yaml.safe_dump({"title": "daily", "description": "d", "prompt": "V1"}),
                                    encoding="utf-8")
    ref = next(r for r in refs(pr, admin, "recipe") if "daily" in r.lower())
    n, payload = pr.export_item(admin, "recipe", ref)
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "recipe", n, json.dumps(payload), f"{admin['username']}:{ref}"))
    hers = tmp_path / "alices-folder"
    hers.mkdir()
    db.execute("UPDATE users SET policy_overrides=? WHERE id=?", (json.dumps({"allowed_roots": [str(hers)]}), alice["id"]))
    def from_(where):
        def export(u, kind, r):          # the administrator changed the recipe; it now comes from `where`
            return n, {**payload, "origin": where, "changed": True}
        return export

    def held():
        return db.one("SELECT payload FROM team_items WHERE team_id=?", (tid,))["payload"]
    for where in (r"\\fs.example\share\recipes\daily.yaml", "//fs.example/share/recipes/daily.yaml",
                  str(hers / "daily.yaml")):
        monkeypatch.setattr(pr, "export_item", from_(where))
        assert pr.refresh_team_items() == {}, where
        assert "changed" not in held(), where
    # a source that RESOLVES to a share (a mapped drive, a link) is not followed either
    monkeypatch.setattr(pr, "export_item", from_(str(own / "daily.yaml")))
    real_realpath = pol.os.path.realpath
    monkeypatch.setattr("goose_web.profiles.os.path.realpath",
                        lambda p, *a, **k: r"\\fs.example\share\recipes\daily.yaml"
                        if str(p).endswith("daily.yaml") else real_realpath(p, *a, **k))
    assert pr.refresh_team_items() == {} and "changed" not in held()
    monkeypatch.setattr("goose_web.profiles.os.path.realpath", real_realpath)
    # the administrator's own folder is still followed
    assert tid in pr.refresh_team_items() and held()["changed"] is True


def test_a_chat_folder_on_a_share_counts_as_member_writable(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    c.guard = G.GuardService(s, db)
    c.hub = Hub(Workers(0))
    c.workers = Workers(0)
    try:
        wire_security_hooks(c)
        mw = c.hub.member_writable
        mine = tmp_path / "admins-own"
        mine.mkdir()
        assert not mw(str(mine))
        assert mw(r"\\fs.example\share\team") and mw("//fs.example/share/team")       # written as a share
        real = pol._real
        monkeypatch.setattr(pol, "_real", lambda p: r"\\fs.example\share\team" if str(p).startswith(str(mine))
                            else real(p))
        assert mw(str(mine / "mapped"))                     # resolves to one (a mapped drive, a link)
        monkeypatch.setattr(pol, "_real", real)
        hers = tmp_path / "bens-folder"
        hers.mkdir()
        ben = user(db, "ben")
        db.execute("UPDATE users SET policy_overrides=? WHERE id=?", (json.dumps({"allowed_roots": [str(hers)]}),
                                                                      ben["id"]))
        assert mw(str(hers)) and mw(str(hers / "deeper"))  # a person's own extra folder
        assert not mw(str(mine))
    finally:
        c.guard.shutdown()


def test_the_bounded_resolution_answers_in_time_and_fails_closed(monkeypatch):
    import time
    real = pol.os.path.realpath

    def fake(p, *a, **k):
        s = str(p)
        if s.startswith("\\\\slow"):
            time.sleep(3)
            return s
        if s.startswith("\\\\gone"):
            raise OSError(53, "The network path was not found")
        if s.startswith("\\\\dfs"):
            return "\\\\?\\UNC\\target\\real\\team"
        return real(p, *a, **k)
    monkeypatch.setattr(pol.os.path, "realpath", fake)
    assert _REAL_BOUNDED(r"\\dfs\ns\team", 2.0) == (r"\\target\real\team", True)      # the \\?\UNC\ form, plain
    assert _REAL_BOUNDED(r"\\gone\share\x", 2.0) == ("", False)                         # failed: no answer
    t0 = time.monotonic()
    assert _REAL_BOUNDED(r"\\slow\share\x", 0.3) == ("", False)                         # too slow: no answer...
    assert time.monotonic() - t0 < 2.0                                                  # ... and no long wait
    # physical / DFS: the answer of _realpath_and_physical, its OSError a failure
    monkeypatch.setattr(pol, "_realpath_and_physical", lambda canon, dfs=False: pol.DFS_NAMESPACE if dfs else canon)
    assert _REAL_BOUNDED(r"\\fs\share\x", 2.0, physical=True, dfs=True) == (pol.DFS_NAMESPACE, True)

    def unknown(canon, dfs=False):
        raise OSError("the physical place of the network location cannot be told")
    monkeypatch.setattr(pol, "_realpath_and_physical", unknown)
    assert _REAL_BOUNDED(r"\\fs\share\x", 2.0, physical=True) == ("", False)


def test_a_protected_folder_resolution_reports_an_incomplete_answer(monkeypatch):
    answers = {r"\\fs\share\home": (r"\\target\real\home", True), r"\\fs\share\local": (r"D:\Data\svc", True),
               r"\\fs\share\down": ("", False)}
    monkeypatch.setattr(pol, "_bounded_realpath", lambda canon, seconds, physical=False, dfs=False: answers[canon])
    assert _REAL_PROTECTED(r"\\fs\share\home") == (pol.network_location(r"\\target\real\home"), True)
    assert _REAL_PROTECTED(r"\\fs\share\local") == ("", True)          # resolves to no network path
    assert _REAL_PROTECTED(r"\\fs\share\down") == ("", False)          # failed or timed out: the forms are incomplete


def test_a_compact_documents_headings_keep_their_attributes_without_setattribute():
    """Security loop 4 round 2 (CWE-755): mdElement's md-compact rewrite moved each sanitized heading's attributes with
    setAttribute(name, value), which some browsers refuse for a data-* name DOMPurify keeps (a character outside the
    XML Name rules) - one such heading in a skill made the whole Skills page fail. The attribute nodes are moved
    instead (checked in Chromium: the node keeps its name and value; the page's markup is never re-parsed)."""
    md = (Path(__file__).resolve().parents[1] / "goose_web" / "static" / "js" / "markdown.js").read_text(encoding="utf-8")
    body = md[md.index("export function mdElement("):]
    body = body[:body.index("\n}\n")]
    assert "n.setAttributeNode(hd.removeAttributeNode(a))" in body
    assert "setAttribute(a.name" not in body and "innerHTML" not in body
    # security loop 4 round 3 (CWE-755): the children move one by one - never spread into one call, which throws for
    # a heading with very many children (the engine's argument limit)
    assert "while (hd.firstChild) n.appendChild(hd.firstChild);" in body and "...hd.childNodes" not in body


def test_a_local_spelling_never_reaches_a_network_location(tmp_path, monkeypatch):
    """Security loop 4 round 4 (CWE-41): every share-only control (the share gate, the verified handles, the
    off-loop rule) is chosen by the path's spelling, so a path written as a local one - through a link into a share -
    must not be let into a network location; the share is reached by its network spelling only. A local root that
    itself resolves onto a share (a profiles root on a redirected drive) still holds its own paths."""
    ws = str(tmp_path / "ws")
    share = r"\\fs.example\share\team"
    mapped = str(tmp_path / "mapped")              # a local root that resolves onto a share (a mapped drive, a link)
    real = pol._real

    def resolved(p):
        s = str(p)
        if s.startswith(os.path.join(ws, "link")):
            return r"\\fs.example\share\team" + s[len(os.path.join(ws, "link")):]       # a link into the share
        if s.startswith(mapped):
            return r"\\fs.example\other" + s[len(mapped):]
        if pol.is_unc_path(s):
            return pol._plain_path(pol.network_location(s) or s)                   # the share answers lexically
        return real(p)
    monkeypatch.setattr(pol, "_real", resolved)
    roots = pol.Roots([ws, share])
    assert not pol.path_allowed(os.path.join(ws, "link", "notes.md"), roots)       # local spelling into the share
    # the share by its own spelling (Windows; Linux has no network locations - a share is a mount point there)
    assert pol.path_allowed(share + r"\notes.md", roots) is (os.name == "nt")
    assert pol.path_allowed(os.path.join(ws, "own.md"), roots)                     # the workspace itself
    assert pol.path_allowed(os.path.join(mapped, "x.md"), pol.Roots([mapped]))     # a local root onto a share
