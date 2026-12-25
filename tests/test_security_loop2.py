r"""Spec 051, security review loop 2 round 1 (Mythos reviewers): regression tests for each finding.
1 (CWE-636) an Anthropic-engine reviewer answer ended for another reason than end_turn/stop_sequence holds no ALLOW.
2 (CWE-59) a network location that resolves to a place that is no network location is reported (it leads elsewhere).
3 (CWE-367) a share handle must ALSO be physically on the checked server and share (a DFS referral's target), for the
  file API's own operations, content reads and the location check at save and grant.
4 (CWE-367) a restore makes missing folders on a share through verified handles (shareio.makedirs).
5 (CWE-367) a chunked chat-attachment upload to a network folder is refused, as the single-request route refuses it.
Note: share downloads need Starlette's FileResponse._open_file hook, or they are refused."""
import contextlib
import inspect
import os
import sys
from pathlib import Path

import pytest

from goose_web import files, modelgw, winshare
from goose_web import policy as pol
from goose_web.modelgw import from_anthropic_response, review_verdict
from tests.test_files import crew
from tests.test_team_profiles import client_for, env, sign_in  # noqa: F401  (env: fixture)

REAL_RESOLVE = pol.resolve_location_unc          # taken before conftest's stand-in replaces it for a test
win = pytest.mark.skipif(sys.platform != "win32", reason="Windows shares")


# ------------------------------------------------------------------------------------------------ finding 1
@pytest.mark.parametrize("reason", ["refusal", "pause_turn", "model_context_window_exceeded", None, "", "new_reason"])
def test_an_anthropic_review_ended_early_holds_no_allow(reason):
    j = from_anthropic_response({"content": [{"type": "text", "text": "ALLOW\nlooks fine"}], "stop_reason": reason},
                                "m", review=True)
    assert j["choices"][0]["finish_reason"] != "stop"
    assert review_verdict(j) is None
    j = from_anthropic_response({"content": [{"type": "text", "text": "BLOCK\nno"}], "stop_reason": reason}, "m",
                                review=True)
    assert review_verdict(j) == "BLOCK\nno"            # a BLOCK still counts (failing closed)


@pytest.mark.parametrize("reason", ["end_turn", "stop_sequence"])
def test_an_anthropic_review_that_ended_normally_keeps_its_allow(reason):
    j = from_anthropic_response({"content": [{"type": "text", "text": "ALLOW\nok"}], "stop_reason": reason}, "m",
                                review=True)
    assert review_verdict(j) == "ALLOW\nok"


def test_a_chat_keeps_stop_for_a_reason_it_does_not_know_and_names_the_known_ones():
    assert modelgw._anthropic_stop(None) == "stop" and modelgw._anthropic_stop("whatever") == "stop"
    assert modelgw._anthropic_stop("refusal") == "content_filter"
    assert modelgw._anthropic_stop("model_context_window_exceeded") == "length"
    src = inspect.getsource(modelgw.GatewayApp._send_review) if hasattr(modelgw, "GatewayApp") else \
        open(modelgw.__file__, encoding="utf-8").read().split("async def _send_review", 1)[1].split("\n    def ", 1)[0]
    assert "review=True" in src


# ------------------------------------------------------------------------------------------------ finding 2
@win
@pytest.mark.parametrize("place", ["C:\\Windows", "\\\\?\\Volume{0}\\x", "\\\\?\\GLOBALROOT\\Device\\x"])
def test_a_location_that_leads_to_no_network_place_is_reported_and_refused(monkeypatch, place):
    monkeypatch.setattr(pol, "resolve_location_unc", REAL_RESOLVE)
    monkeypatch.setattr(pol, "_bounded_realpath", lambda canon, seconds, **kw: (place, True))
    pol._LOCATION_REAL.clear()
    r, ok = pol.resolve_location_unc("\\\\fs\\share\\team")
    assert ok and r == place
    assert pol.location_leads_elsewhere("\\\\fs\\share\\team", r)
    pol._LOCATION_REAL.clear()


# ------------------------------------------------------------------------------------------------ finding 3
@contextlib.contextmanager
def _network(monkeypatch, final: str, physical):
    """Handles on local NTFS that say they are on `final` and physically on `physical` (None: cannot be told)."""
    monkeypatch.setattr(winshare, "final_path", lambda h: final)
    monkeypatch.setattr(winshare, "physical_path", lambda h: physical)
    yield


def _on_fs_share(fp: str) -> bool:
    return fp.lower().startswith("\\\\fs\\share\\") or fp.lower() == "\\\\fs\\share"


@win
@pytest.mark.parametrize("physical, ok", [("\\\\fs\\share\\x", True), ("\\\\FS\\Share\\x", True),
                                          ("\\\\other\\share\\x", False), ("\\\\fs\\other\\x", False),
                                          (None, False), ("C:\\x", False)])
def test_a_share_handle_must_be_physically_on_the_checked_share(tmp_path, monkeypatch, physical, ok):
    (tmp_path / "f.txt").write_bytes(b"x")
    with _network(monkeypatch, "\\\\fs\\share\\x", physical):
        if ok:
            winshare.close(winshare.open_verified(str(tmp_path / "f.txt"), expect=_on_fs_share))
        else:
            with pytest.raises(winshare.SentElsewhere):
                winshare.open_verified(str(tmp_path / "f.txt"), expect=_on_fs_share)


@pytest.mark.parametrize("raw, want", [("\\192.0.2.150\\share", "\\\\192.0.2.150\\share"),
                                       ("\\fs\\share\\a\\b", "\\\\fs\\share\\a\\b"),
                                       ("\\\\fs\\share\\a", "\\\\fs\\share\\a"),
                                       ("\\\\?\\UNC\\fs\\share", "\\\\fs\\share"),
                                       ("C:\\x", "C:\\x")])
def test_the_physical_name_comes_in_the_usual_spelling(raw, want):
    """Measured on the NAS (SMB 3.1.1): the redirector gives the physical name with ONE leading backslash."""
    assert winshare._unc_of_physical(raw) == want


@win
def test_a_new_item_physically_elsewhere_is_removed_and_refused(tmp_path, monkeypatch):
    real_final = winshare.final_path
    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as d:
        monkeypatch.setattr(winshare, "final_path", lambda h: "\\\\fs\\share\\" + os.path.relpath(
            real_final(h), tmp_path.parent).replace(os.sep, "\\"))
        monkeypatch.setattr(winshare, "physical_path", lambda h: "\\\\other\\share\\x")
        with pytest.raises(winshare.SentElsewhere):
            winshare.create_child(d, "n.txt", expect=_on_fs_share)
    assert not (tmp_path / "n.txt").exists()


@win
def test_content_reads_on_a_share_go_through_the_verified_handle(tmp_path, monkeypatch):
    p = tmp_path / "c.txt"
    p.write_bytes(b"content")
    monkeypatch.setattr(files, "_share_here", lambda q: True)
    calls = []
    real = winshare.open_verified
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: calls.append(path) or real(path, **kw))
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    with files.open_checked(p) as f:
        assert f.read() == b"content"
    assert calls == [str(p)]
    monkeypatch.setattr(files, "_same_share", lambda a, b: False)
    with pytest.raises(winshare.SentElsewhere):
        files.open_checked(p)


@win
@pytest.mark.parametrize("physical, want", [("\\\\fs\\share\\team", "\\\\fs\\share\\team\\x"),
                                            ("\\\\dfs-target\\real\\team", "\\\\dfs-target\\real\\team")])
def test_the_location_check_sees_where_a_location_physically_leads(monkeypatch, physical, want):
    monkeypatch.setattr(os.path, "realpath", lambda p: "\\\\fs\\share\\team\\x")
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: 1)
    monkeypatch.setattr(winshare, "held", lambda h: contextlib.nullcontext(h))
    monkeypatch.setattr(winshare, "physical_path", lambda h: physical)
    assert pol._realpath_and_physical("\\\\fs\\share\\team\\x") == want


@win
def test_a_location_whose_physical_place_cannot_be_told_is_not_resolved(monkeypatch):
    monkeypatch.setattr(os.path, "realpath", lambda p: "\\\\fs\\share\\team")
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: 1)
    monkeypatch.setattr(winshare, "held", lambda h: contextlib.nullcontext(h))
    monkeypatch.setattr(winshare, "physical_path", lambda h: None)
    with pytest.raises(OSError):
        pol._realpath_and_physical("\\\\fs\\share\\team")


@win
def test_the_physical_place_of_a_location_not_made_yet_is_its_deepest_folder(monkeypatch):
    opened = []

    def opener(path, **kw):
        opened.append(path)
        if path.lower() != "\\\\fs\\share\\team":
            raise FileNotFoundError(path)
        return 1
    monkeypatch.setattr(os.path, "realpath", lambda p: "\\\\fs\\share\\team\\new\\deeper")
    monkeypatch.setattr(winshare, "open_verified", opener)
    monkeypatch.setattr(winshare, "held", lambda h: contextlib.nullcontext(h))
    monkeypatch.setattr(winshare, "physical_path", lambda h: "\\\\fs\\share\\team")
    assert pol._realpath_and_physical("\\\\fs\\share\\team\\new\\deeper") == "\\\\fs\\share\\team\\new\\deeper"
    assert opened == ["\\\\fs\\share\\team\\new\\deeper", "\\\\fs\\share\\team\\new", "\\\\fs\\share\\team"]


# ------------------------------------------------------------------------------------------------ findings 4, 5
def test_a_restore_makes_missing_folders_through_shareio():
    src = Path(files.__file__).read_text(encoding="utf-8")
    assert "asyncio.to_thread(shareio.makedirs, parent, True)" in src and "parent.mkdir(" not in src


@win
@pytest.mark.parametrize("share", ["\\\\fs\\share\\team", "//fs/share/team", "\\\\?\\UNC\\fs\\share\\team"])
def test_a_chat_attachment_upload_to_a_network_folder_is_refused(env, share):
    s, db, pr, c = env
    dee, tid, tf = crew(env, names=("dee",))
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        for body in ({"dir": share, "name": "a.txt", "size": 1, "target": "chat"},
                     {"dir": share, "name": "a.txt", "size": 1}):
            r = tc.post("/api/fs/uploads", json=body, headers=h)
            assert r.status_code == 400 and r.json()["error"] == "bad_path", r.text


# ------------------------------------------------------------------------------------------------ the note
def test_share_downloads_are_sent_through_starlettes_file_open_hook():
    from starlette.responses import FileResponse
    assert files._OPEN_HOOK is True
    for name in ("_handle_simple", "_handle_single_range", "_handle_multiple_ranges"):
        assert "self._open_file()" in inspect.getsource(getattr(FileResponse, name)), name


@win
def test_without_the_hook_a_share_download_is_refused(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    (tmp_path / "x.txt").write_bytes(b"x")
    monkeypatch.setattr(files, "_share_here", lambda q: True)
    monkeypatch.setattr(files, "_OPEN_HOOK", False)
    with pytest.raises(files.HTTPError) as e:
        asyncio.run(files.download_response(SimpleNamespace(audit=lambda *a, **k: None), SimpleNamespace(headers={}),
                                            {"username": "d"}, tmp_path / "x.txt"))
    assert e.value.status == 503


# ====================================================================== loop 2 round 2
REAL_ADD_PHYSICAL = pol._add_physical           # taken before conftest's stand-in replaces it for a test


@win
def test_r2_1_a_protected_folder_on_a_dfs_namespace_is_compared_on_its_target_too(monkeypatch):
    monkeypatch.setattr(pol, "_bounded_realpath", lambda canon, seconds, **kw: ("\\\\fs2\\data\\profiles", True))
    out = ["\\\\ns\\dfs\\profiles"]
    assert REAL_ADD_PHYSICAL(out, "\\\\ns\\dfs\\profiles") is True
    assert out == ["\\\\ns\\dfs\\profiles", "\\\\fs2\\data\\profiles"]
    monkeypatch.setattr(pol, "_bounded_realpath", lambda canon, seconds, **kw: ("", False))
    assert REAL_ADD_PHYSICAL([], "\\\\ns\\dfs\\profiles") is False          # cannot be told: incomplete


@win
@pytest.mark.parametrize("dfs, want", [(True, "dfs"), (False, "path"), (None, "error")])
def test_r2_2_a_location_on_a_dfs_namespace_share_is_not_a_place_to_grant(monkeypatch, dfs, want):
    monkeypatch.setattr(os.path, "realpath", lambda p: "\\\\dc1\\dfs\\team")
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: 1)
    monkeypatch.setattr(winshare, "held", lambda h: contextlib.nullcontext(h))
    monkeypatch.setattr(winshare, "physical_path", lambda h: "\\\\dc1\\dfs\\team")
    monkeypatch.setattr(winshare, "share_is_dfs", lambda h: dfs)
    if want == "error":
        with pytest.raises(OSError):
            pol._realpath_and_physical("\\\\dc1\\dfs\\team", dfs=True)
        return
    got = pol._realpath_and_physical("\\\\dc1\\dfs\\team", dfs=True)
    assert got == (pol.DFS_NAMESPACE if want == "dfs" else "\\\\dc1\\dfs\\team")
    assert pol._realpath_and_physical("\\\\dc1\\dfs\\team") == "\\\\dc1\\dfs\\team"   # a protected folder: no DFS ask


@win
def test_r2_2_the_dfs_answer_reaches_the_save_and_grant_checks(monkeypatch):
    monkeypatch.setattr(pol, "resolve_location_unc", REAL_RESOLVE)
    monkeypatch.setattr(pol, "_bounded_realpath", lambda canon, seconds, **kw: (pol.DFS_NAMESPACE, True)
                        if kw.get("dfs") else ("", False))
    pol._LOCATION_REAL.clear()
    r, ok = pol.resolve_location_unc("\\\\dc1\\dfs\\team")
    assert ok and r == pol.DFS_NAMESPACE and pol.location_leads_elsewhere("\\\\dc1\\dfs\\team", r)
    pol._LOCATION_REAL.clear()
    src = Path(pol.__file__).read_text(encoding="utf-8") + Path(pol.__file__).with_name("mxc.py").read_text(
        encoding="utf-8")
    assert src.count("DFS_NAMESPACE") >= 4


@win
def test_r2_2_a_local_handle_has_no_dfs_answer(tmp_path):
    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        assert winshare.share_is_dfs(h) is None and winshare.physical_path(h) is None


@pytest.mark.parametrize("finish", [None, "", "length", "tool_calls", "content_filter"])
def test_r2_3_an_allow_needs_an_answer_that_says_it_ended_normally(finish):
    choice = {"message": {"content": "ALLOW\nfine"}}
    if finish is not None:
        choice["finish_reason"] = finish
    assert review_verdict({"choices": [choice]}) is None
    choice["message"]["content"] = "BLOCK\nno"
    assert review_verdict({"choices": [choice]}) == "BLOCK\nno"


@win
def test_r2_4_an_item_held_for_a_move_must_be_physically_where_its_final_path_says(tmp_path, monkeypatch):
    from goose_web import security
    (tmp_path / "m.txt").write_bytes(b"x")
    monkeypatch.setattr(security, "is_unc_path", lambda p: True)
    monkeypatch.setattr(winshare, "final_path", lambda h: "\\\\fs\\share\\m.txt")
    for physical in ("\\\\other\\share\\m.txt", "\\\\fs\\elsewhere\\m.txt", None):
        monkeypatch.setattr(winshare, "physical_path", lambda h, physical=physical: physical)
        with pytest.raises(winshare.SentElsewhere):
            files._hopen(tmp_path / "m.txt", files._DELETE, follow=False)
    monkeypatch.setattr(winshare, "physical_path", lambda h: "\\\\FS\\Share\\m.txt")
    os.close(files._hopen(tmp_path / "m.txt", files._DELETE, follow=False))
    os.remove(tmp_path / "m.txt")                       # nothing held it open


@win
def test_r2_4_the_folders_a_copy_or_delete_walks_are_listed_through_verified_handles(tmp_path, monkeypatch):
    for i in range(5):
        (tmp_path / f"f{i}").write_bytes(b"")
    monkeypatch.setattr(files, "_share_here", lambda p: True)
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    calls = []
    real = winshare.open_verified
    monkeypatch.setattr(winshare, "open_verified", lambda path, **kw: calls.append(path) or real(path, **kw))
    assert sorted(files._names_in(str(tmp_path))) == [f"f{i}" for i in range(5)] and calls == [str(tmp_path)]
    monkeypatch.setattr(files, "SHARE_LIST_MAX", 5)
    with pytest.raises(OSError):
        files._names_in(str(tmp_path))
    src = Path(files.__file__).read_text(encoding="utf-8")
    body = src.split("def _copy_dir(", 1)[1].split("\ndef _delete_entries(", 1)
    assert "os.scandir" not in body[0] and "os.scandir" not in body[1].split("\ndef ", 1)[0]


@win
def test_r2_5_the_deny_base_is_the_final_path_not_the_physical_spelling(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    monkeypatch.setattr(winshare, "final_path", lambda h: "\\\\fs\\share\\Team Folder")
    monkeypatch.setattr(winshare, "physical_path", lambda h: "\\\\fs\\share\\TEAMFO~1")
    entries, base = files._share_entries(str(tmp_path), 10)
    assert base == "\\\\fs\\share\\team folder"


@win
def test_r2_6_a_share_items_info_comes_from_its_verified_handle(tmp_path, monkeypatch):
    (tmp_path / "i.txt").write_bytes(b"12345")
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    st = files._share_stat(tmp_path / "i.txt")
    assert st.st_size == 5 and st.st_mtime_ns == os.stat(tmp_path / "i.txt").st_mtime_ns
    assert stat_is_dir(files._share_stat(tmp_path))
    monkeypatch.setattr(files, "_same_share", lambda a, b: False)
    with pytest.raises(winshare.SentElsewhere):
        files._share_stat(tmp_path / "i.txt")
    src = Path(files.__file__).read_text(encoding="utf-8").split("async def info_route(", 1)[1].split("\nasync def ", 1)[0]
    assert "_share_stat if _share_here(p) else os.stat" in src


def stat_is_dir(st) -> bool:
    import stat as _stat
    return _stat.S_ISDIR(st.st_mode)


def test_r2_7_a_share_request_gives_its_slots_back_when_its_answer_starts():
    """A preview, read or listing whose client reads its body slowly holds no share slot (CWE-770)."""
    import asyncio
    import threading
    import httpx
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse, StreamingResponse
    from starlette.routing import Route
    from goose_web import context
    gate = threading.Event()

    async def slow(request):
        try:
            await context.share_thread({"id": 777}, lambda: True)      # the request's share work
        except context.HTTPError as e:
            return PlainTextResponse(e.code, status_code=e.status)

        async def body():
            yield b"first"
            await asyncio.to_thread(gate.wait, 5)                      # the client is slow to read the rest
            yield b"rest"
        return StreamingResponse(body())

    async def quick(request):
        try:
            await context.share_thread({"id": 777}, lambda: True)
        except context.HTTPError as e:
            return PlainTextResponse(e.code, status_code=e.status)
        return PlainTextResponse("ok")
    app = context.ShareRequests(Starlette(routes=[Route("/slow", slow), Route("/quick", quick)]))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            stuck = [asyncio.create_task(client.get("/slow")) for _ in range(context.SHARE_CHECKS_PER_PERSON + 1)]
            await asyncio.sleep(0.3)
            r = await client.get("/quick")
            gate.set()
            done = await asyncio.gather(*stuck)
            return r.status_code, [x.status_code for x in done]
    quick_status, slow_statuses = asyncio.run(go())
    assert quick_status == 200
    assert all(s in (200, 429) for s in slow_statuses) and slow_statuses.count(200) >= context.SHARE_CHECKS_PER_PERSON


# ====================================================================== loop 2 round 3
@win
def test_r3_2_a_read_only_share_folder_demotes_its_writable_share_even_while_it_is_not_usable(monkeypatch):
    """READ-ONLY WINS is decided against every read-only folder, whatever usable_root says at the moment (a failed
    name lookup) - a read-only folder only takes write access away (CWE-636)."""
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    real_usable = pol.usable_root
    monkeypatch.setattr(pol, "usable_root", lambda r: False if "\\fs\\" in str(r).lower() else real_usable(r))
    write, read = pol._split_roots({"allowed_roots": ["\\\\10.0.0.5\\share"], "read_roots": ["\\\\fs\\share\\finance"]},
                                   "C:\\ws")
    assert "\\\\10.0.0.5\\share" not in list(write) and "\\\\10.0.0.5\\share" in list(read)
    assert "\\\\fs\\share\\finance" not in list(read)               # not usable now: not shown, still demoting
    pol._SERVER_ADDRS.clear()


@win
def test_r3_3_preview_hash_audit_and_read_stat_a_share_item_through_its_verified_handle(tmp_path, monkeypatch):
    (tmp_path / "s.txt").write_bytes(b"abc")
    monkeypatch.setattr(files, "_share_here", lambda q: True)
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    assert files.stat_checked(tmp_path / "s.txt").st_size == 3 and files.is_file_checked(tmp_path / "s.txt")
    assert not files.is_file_checked(tmp_path)
    monkeypatch.setattr(files, "_same_share", lambda a, b: False)
    assert not files.is_file_checked(tmp_path / "s.txt")
    with pytest.raises(winshare.SentElsewhere):
        files.stat_checked(tmp_path / "s.txt")
    src = Path(files.__file__).read_text(encoding="utf-8")
    for fn in ("async def hash_route(", "async def audit_file(", "async def preview_route("):
        body = src.split(fn, 1)[1].split("\nasync def ", 1)[0].split("\ndef ", 1)[0]
        assert "asyncio.to_thread(stat_checked, p)" in body and "asyncio.to_thread(os.stat, p)" not in body, fn
    api_src = Path(files.__file__).with_name("api.py").read_text(encoding="utf-8")
    read = api_src.split("async def fs_read(", 1)[1].split("\nasync def ", 1)[0]
    assert "files_api.is_file_checked, p" in read and "p.is_file" not in read


@win
def test_r3_4_a_listed_name_with_a_colon_is_left_out_and_a_name_never_replaces_its_folder(tmp_path, monkeypatch):
    def rec(name: str, nxt: int) -> bytes:
        raw = name.encode("utf-16-le")
        body = winshare._DIR.pack(nxt, 0, 0, 0, 0, 0, 0, 0, 0x80, len(raw), 0, 0, b"\0" * 24, 1) + raw
        return body + b"\0" * (nxt - len(body) if nxt else 0)
    data = rec("C:", 120) + rec("D:foo", 128) + rec("ok.txt", 128) + rec("x:y", 0)
    calls = []

    def fake(h, cls, buf, size):
        calls.append(cls)
        if len(calls) > 1:
            return winshare._ERROR_NO_MORE_FILES
        ctypes_mod.memmove(buf, data, len(data))
        return 0
    import ctypes as ctypes_mod
    monkeypatch.setattr(winshare, "_query", fake)
    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        assert [e["name"] for e in winshare.list_dir(h)] == ["ok.txt"]
    e = files._ShareEntry("\\\\fs\\share\\x", {"name": "D:foo", "attributes": 0x80, "is_dir": False,
                                               "is_reparse": False, "reparse_tag": 0, "file_id": 1, "size": 0,
                                               "atime_ns": 0, "mtime_ns": 0, "ctime_ns": 0})
    assert e.path == "\\\\fs\\share\\x\\D:foo"
    root = files._ShareEntry("\\\\fs\\share\\", {"name": "a", "attributes": 0x80, "is_dir": False, "is_reparse": False,
                                                 "reparse_tag": 0, "file_id": 1, "size": 0, "atime_ns": 0,
                                                 "mtime_ns": 0, "ctime_ns": 0})
    assert root.path == "\\\\fs\\share\\a"


# ====================================================================== loop 2 round 4
def test_r4_1_a_refusal_in_another_form_of_the_word_is_a_block():
    for content, want in (("BLOCKED: it deletes files", "BLOCK\nit deletes files"), ("Blocking - no", "BLOCK\nno"),
                          ("ALLOWED", None), ("ALLOW: fine", "ALLOW\nfine")):
        assert review_verdict({"choices": [{"message": {"content": content}, "finish_reason": "stop"}]}) == want
    cut = {"choices": [{"message": {"content": "BLOCKED - it del"}, "finish_reason": "length"}]}
    assert review_verdict(cut) == "BLOCK\nit del"                  # a cut-off block still counts


@win
@pytest.mark.parametrize("real, want_refused", [("\\\\fs\\share\\team\\v7\\private", True),
                                               ("\\\\fs\\share\\team\\latest\\private", False),
                                               ("\\\\FS\\Share\\Team\\Latest\\Private", False),
                                               (None, True)])      # round 5: cannot be checked now = not saved
def test_r4_2_a_network_deny_or_read_only_folder_must_be_written_as_it_really_is(monkeypatch, real, want_refused):
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: (real or "", real is not None))
    why = pol.network_alias_problem("\\\\fs\\share\\team\\latest\\private")
    assert bool(why) == want_refused and (not why or real is None or "\\\\fs\\share\\team\\v7\\private" in why)
    deny = pol.deny_grant_problem("\\\\fs\\share\\team\\latest\\private", profiles_root="C:\\profiles")
    assert bool(deny) == want_refused
    if want_refused:
        with pytest.raises(ValueError, match="really is" if real else "cannot be checked now"):
            pol.check_team_folders({"read_roots": ["\\\\fs\\share\\team\\latest\\private"]},
                                   profiles_root="C:\\profiles")


@win
def test_r4_2_a_dfs_answer_does_not_block_a_deny_and_an_unanswered_one_does(monkeypatch):
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: (pol.DFS_NAMESPACE, True))
    assert pol.network_alias_problem("\\\\fs\\share\\team\\x") == ""
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: ("", False))       # round 5 (CWE-636)
    assert "cannot be checked now" in pol.network_alias_problem("\\\\fs\\share\\team\\x")
    assert pol.network_alias_problem("\\\\fs\\share\\team\\x", strict=False) == ""


def test_r4_3_every_blocking_step_of_an_upload_on_a_share_goes_through_the_share_gate(monkeypatch):
    import asyncio
    from goose_web import uploads
    gated, plain = [], []

    async def gate(user, fn, *args):
        gated.append((user, fn.__name__))
        return fn(*args)
    monkeypatch.setattr(uploads, "share_thread", gate)
    real_to_thread = asyncio.to_thread

    async def counting(fn, *args):
        plain.append(fn.__name__)
        return await real_to_thread(fn, *args)
    monkeypatch.setattr(uploads.asyncio, "to_thread", counting)

    def step(x):
        return x * 2
    share_row = {"dir": "\\\\fs\\share\\team", "partial": "\\\\fs\\share\\team\\.p", "user_id": 7}
    assert asyncio.run(uploads._upload_io(None, share_row)(step, 2)) == 4
    assert gated == [({"id": 7}, "step")] and plain == [] if pol.is_unc_path("\\\\fs\\share") else True
    gated.clear()
    assert asyncio.run(uploads._upload_io({"id": 1}, {"dir": "C:\\local" if os.name == "nt" else "/srv/x"})(step, 3)) == 6
    assert gated == [] and plain == ["step"]
    src = Path(uploads.__file__).read_text(encoding="utf-8")
    for fn in ("async def _abort(", "async def _put(", "async def _hash_at(", "async def _receive(",
               "async def _finish("):
        body = src.split(fn, 1)[1].split("\nasync def ", 1)[0].split("\ndef ", 1)[0]
        assert "asyncio.to_thread(" not in body.replace("lambda fn, *a: asyncio.to_thread(fn, *a)", ""), fn


# ====================================================================== loop 2 round 5
def _fs_is_foreign(monkeypatch):
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name == "fs" else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()


@win
def test_r5_1_a_location_written_through_an_alias_is_not_granted_to_the_sandbox(monkeypatch):
    from goose_web import mxc
    _fs_is_foreign(monkeypatch)
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: ("\\\\fs\\share\\projects", True))
    why = mxc.grant_problem("\\\\fs\\share\\PROJEC~1", "modify", profile_root="C:\\p\\u", profiles_root="C:\\p",
                            system_dir="C:\\sys")
    assert "really is" in why and "\\\\fs\\share\\projects" in why
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: ("\\\\FS\\Share\\Projects", True))
    assert "really is" not in mxc.grant_problem("\\\\fs\\share\\projects", "modify", profile_root="C:\\p\\u",
                                                profiles_root="C:\\p", system_dir="C:\\sys")
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: ("\\\\fs\\share\\projects", True))
    with pytest.raises(ValueError, match="really is"):
        pol.check_team_folders({"allowed_roots": ["\\\\fs\\share\\PROJEC~1"]}, profiles_root="C:\\profiles")


@win
def test_r5_2_a_deny_or_read_only_folder_that_cannot_be_checked_now_is_not_saved(monkeypatch):
    _fs_is_foreign(monkeypatch)
    monkeypatch.setattr(pol, "resolve_location_unc", lambda canon: ("", False))
    assert "cannot be checked now" in pol.network_alias_problem("\\\\fs\\share\\team\\private")
    assert pol.network_alias_problem("\\\\fs\\share\\team", strict=False) == ""     # a location: grant re-checks
    assert "cannot be checked now" in pol.deny_grant_problem("\\\\fs\\share\\team\\private", profiles_root="C:\\p")
    with pytest.raises(ValueError, match="cannot be checked now"):
        pol.check_team_folders({"read_roots": ["\\\\fs\\share\\team\\ro"]}, profiles_root="C:\\profiles")
    pol.check_team_folders({"allowed_roots": ["\\\\fs\\share\\team"]}, profiles_root="C:\\profiles")


@win
def test_r5_3_a_share_downloads_reads_go_through_the_share_gate(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    p = tmp_path / "d.bin"
    data = os.urandom(300_000)
    p.write_bytes(data)
    monkeypatch.setattr(files, "_share_here", lambda q: True)
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)
    gated = []
    real_gate = files.share_thread

    async def gate(user, fn, *args):
        gated.append(getattr(fn, "__name__", str(fn)))
        return await real_gate(user, fn, *args)
    monkeypatch.setattr(files, "share_thread", gate)
    c = SimpleNamespace(audit=lambda *a, **k: None)
    resp = asyncio.run(files.download_response(c, SimpleNamespace(headers={}), {"id": 9, "username": "d"}, p))

    async def call():
        msgs, asked = [], []

        async def receive():
            if not asked:
                asked.append(1)
                return {"type": "http.request", "body": b"", "more_body": False}
            await asyncio.Event().wait()

        async def send(m):
            msgs.append(m)
        await resp({"type": "http", "method": "GET", "headers": [], "extensions": {}}, receive, send)
        return b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body")
    assert asyncio.run(call()) == data
    assert gated.count("read") >= 2 and gated[-1] == "close"


@win
def test_r5_list_dir_gives_up_on_a_listing_that_never_ends(tmp_path, monkeypatch):
    dot = winshare._DIR.pack(0, 0, 0, 0, 0, 0, 0, 0, 0x10, 2, 0, 0, b"\0" * 24, 1) + ".".encode("utf-16-le")

    def endless(h, cls, buf, size):
        import ctypes
        ctypes.memmove(buf, dot, len(dot))
        return 0
    monkeypatch.setattr(winshare, "_query", endless)
    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        with pytest.raises(OSError, match="does not end"):
            winshare.list_dir(h, limit=5)


# ====================================================================== loop 2 round 6
@win
def test_r6_1_a_share_deny_holds_for_a_local_path_that_resolves_into_the_share(monkeypatch):
    monkeypatch.setattr(pol, "_resolve", lambda name, budget=3.0: ["10.0.0.5"] if name in ("fs", "fs.example")
                        else ["198.51.100.9"])
    pol._SERVER_ADDRS.clear()
    deny = ["\\\\10.0.0.5\\share\\secret"]
    into = "\\\\fs.example\\share\\secret\\x.txt"           # the same server by another name
    assert pol._hits_deny("C:\\ws\\link\\x.txt", deny, resolved=into)
    assert not pol._hits_deny("C:\\ws\\link\\x.txt", deny, resolved="\\\\fs.example\\share\\open\\x.txt")
    monkeypatch.setattr(pol, "_real", lambda p: into)
    assert pol.holds_deny("C:\\ws\\link", deny)
    pol._SERVER_ADDRS.clear()


def test_r6_2_one_person_never_holds_every_resolution_slot_of_a_server():
    from goose_web import context
    assert 1 <= context.SHARE_CHECKS_PER_PERSON <= max(1, pol.UNC_INFLIGHT_PER_SERVER // 2)


def test_r6_3_a_cancel_that_the_share_gate_refuses_changes_nothing(monkeypatch):
    import asyncio
    from goose_web import uploads
    from goose_web.context import HTTPError

    class DB:
        def __init__(self):
            self.calls = []

        def execute(self, *a):
            self.calls.append(a)
    c = type("C", (), {})()
    c.db = DB()
    row = {"id": "u1", "state": "open", "partial": "\\\\fs\\share\\x\\.goose-web-upload-1.partial", "file_id": "1:2",
           "dir": "\\\\fs\\share\\x", "user_id": 5, "target": "folder"}

    async def refuse(user, fn, *args):
        raise HTTPError(429, "busy", "busy")
    monkeypatch.setattr(uploads, "share_thread", refuse)
    if not pol.is_unc_path(row["dir"]):
        pytest.skip("a network path is a share path on Windows only")
    with pytest.raises(HTTPError):
        asyncio.run(uploads._abort(c, row))
    assert c.db.calls == []                                        # still open: the cancel can be sent again
    discarded = []

    async def run(user, fn, *args):
        return fn(*args)
    monkeypatch.setattr(uploads, "share_thread", run)
    monkeypatch.setattr(uploads, "_discard", lambda path, ident: discarded.append(path) or True)
    assert asyncio.run(uploads._abort(c, row)) == {"state": "aborted"}
    assert discarded == [row["partial"]] and "state='aborted'" in c.db.calls[0][0]


# ====================================================================== loop 3 round 1
def test_l3r1_an_upload_finish_on_a_share_hashes_the_file_through_the_share_gate():
    """The whole-file read of a finished folder upload on a share goes through the upload's gated runner (uio);
    a local folder keeps the Files pool (files.heavy) - CWE-770."""
    from goose_web import uploads
    src = Path(uploads.__file__).read_text(encoding="utf-8")
    fin = src.split("async def _finish(", 1)[1].split("\nasync def ", 1)[0].split("\ndef ", 1)[0]
    assert "uio(_hash_finished, target, row[\"file_id\"]) if on_share else" in fin
    assert "files.heavy(_hash_finished" in fin                      # local folders only
