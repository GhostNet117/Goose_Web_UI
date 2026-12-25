r"""Spec 051 hardening of security finding R6-3 (CWE-367), step 2: on Windows a share folder is listed, and a share file
is downloaded, through ONE verified handle - never looked up or opened again by name after the check. Local NTFS
stands in for the share (files._share_here and files._same_share patched), so the very code that runs for a share
runs here; the item is swapped under its name after the open, and the handle must still be what is used."""
import asyncio
import errno
import hashlib
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from goose_web import files, winshare

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows handles (winshare)")


@pytest.fixture()
def as_share(monkeypatch):
    """Local folders take the share path: handle-based, with every final path accepted as on the checked share."""
    monkeypatch.setattr(files, "_share_here", lambda p: True)
    monkeypatch.setattr(files, "_same_share", lambda a, b: True)


async def _call(resp, method="GET", headers=()):
    msgs = []
    scope = {"type": "http", "method": method, "headers": [(k.encode(), v.encode()) for k, v in headers],
             "extensions": {}}

    asked = []

    async def receive():
        """The request once; then, as a server does, nothing until the client goes (which it never does here)."""
        if not asked:
            asked.append(1)
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Event().wait()

    async def send(m):
        msgs.append(m)
    await resp(scope, receive, send)
    status = next(m["status"] for m in msgs if m["type"] == "http.response.start")
    return status, b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body")


def _swap(p: Path, data: bytes) -> None:
    """Another item put under the name after the open (the original is renamed away, as a referral would send
    a second open elsewhere)."""
    os.replace(p, p.with_name(p.name + ".away"))
    p.write_bytes(data)


def _download(p: Path, records: list):
    c = SimpleNamespace(audit=lambda request, action, u, target=None, detail=None: records.append(detail))
    request = SimpleNamespace(headers={})
    return asyncio.run(files.download_response(c, request, {"username": "dee"}, p, route="/t"))


def test_a_share_download_is_sent_from_the_handle_that_was_checked(tmp_path, as_share):
    p = tmp_path / "report.txt"
    original = b"the checked file " * 1000
    p.write_bytes(original)
    records: list = []
    resp = _download(p, records)
    _swap(p, b"ANOTHER FILE")
    status, body = asyncio.run(_call(resp))
    assert status == 200 and body == original
    assert records[-1]["sha256"] == hashlib.sha256(original).hexdigest() and records[-1]["size"] == len(original)
    assert resp._opened is None


@pytest.mark.parametrize("rng, want", [("bytes=2-4", b"e c"), ("bytes=-3", b"le "), ("bytes=0-1,5-6", None)])
def test_ranges_come_from_the_same_handle(tmp_path, as_share, rng, want):
    p = tmp_path / "r.txt"
    p.write_bytes(b"the checked file ")
    resp = _download(p, [])
    _swap(p, b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX")
    status, body = asyncio.run(_call(resp, headers=[("range", rng)]))
    assert status == 206
    if want is not None:
        assert body == want
    else:
        assert b"\r\n\r\nth\r\n" in body and b"\r\n\r\nhe\r\n" in body and b"XX" not in body


def test_head_and_a_bad_range_close_the_handle_unread(tmp_path, as_share):
    p = tmp_path / "h.txt"
    p.write_bytes(b"x" * 10)
    for method, headers, code in (("HEAD", (), 200), ("GET", [("range", "bytes=50-60")], 416),
                                  ("GET", [("range", "bytes=x")], 400)):
        resp = _download(p, [])
        fp = resp._opened
        status, body = asyncio.run(_call(resp, method=method, headers=headers))
        assert status == code and fp.closed and resp._opened is None, (method, headers)
        assert body in (b"", ) or code != 200


def test_a_share_that_sends_the_file_elsewhere_gets_403(tmp_path, monkeypatch):
    p = tmp_path / "x.txt"
    p.write_bytes(b"x")
    monkeypatch.setattr(files, "_share_here", lambda p: True)
    monkeypatch.setattr(files, "_same_share", lambda a, b: False)
    with pytest.raises(files.HTTPError) as e:
        _download(p, [])
    assert e.value.status == 403 and "another place" in str(e.value.message)


def test_a_share_folder_or_a_missing_file_is_not_found(tmp_path, as_share):
    for p in (tmp_path, tmp_path / "missing.txt"):
        with pytest.raises(files.HTTPError) as e:
            _download(p, [])
        assert e.value.status == 404


def test_a_share_folder_is_listed_through_its_handle(tmp_path, as_share, monkeypatch):
    for i in range(40):
        (tmp_path / f"f{i}.txt").write_bytes(b"x" * i)
    (tmp_path / "sub").mkdir()
    (tmp_path / ".hidden").write_bytes(b"")
    calls = []
    real = winshare.open_verified
    monkeypatch.setattr(winshare, "open_verified", lambda *a, **k: calls.append(a[0]) or real(*a, **k))
    entries, truncated, base = files._scan(tmp_path, True, "")
    assert calls == [str(tmp_path)] and not truncated
    assert base is None                     # a local final path is no share: nothing to compare a deny under
    with os.scandir(tmp_path) as it:
        want = {e.name: e.stat() for e in it}
    got = {x["name"]: x for x in entries}
    assert set(got) == set(want)
    for n, st in want.items():
        assert got[n]["mtime_ns"] == st.st_mtime_ns and got[n]["dir"] == (n == "sub")
        assert got[n]["size"] == (0 if n == "sub" else st.st_size)
    assert got[".hidden"]["hidden"] is True


def test_a_listing_stops_after_the_scan_cap(tmp_path, as_share, monkeypatch):
    monkeypatch.setattr(files, "SCAN_MAX", 5)
    for i in range(12):
        (tmp_path / f"f{i}").write_bytes(b"")
    entries, truncated, _ = files._scan(tmp_path, True, "")
    assert truncated and len(entries) == 5


def test_a_walk_on_a_share_goes_through_handles_and_refuses_a_folder_too_big(tmp_path, as_share, monkeypatch):
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "deep.txt").write_bytes(b"123")
    (tmp_path / "top.txt").write_bytes(b"1")
    seen = {os.path.relpath(e.path, tmp_path) for _, e, _ in files._walk(str(tmp_path), strict=True)}
    assert seen == {"a", os.path.join("a", "b"), os.path.join("a", "b", "deep.txt"), "top.txt"}
    assert files._measure(tmp_path) == (4, True)
    monkeypatch.setattr(files, "SHARE_LIST_MAX", 2)
    with pytest.raises(OSError) as e:
        list(files._walk(str(tmp_path), strict=True))
    assert e.value.errno == errno.E2BIG


def test_a_link_in_a_share_listing_is_its_own_entry(tmp_path, as_share):
    import subprocess
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "in.txt").write_bytes(b"x")
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path / "j"), str(tmp_path / "target")],
                      capture_output=True).returncode:
        pytest.skip("mklink /J unavailable")
    walked = {e.name: st for _, e, st in files._walk(str(tmp_path))}
    assert files._is_link_entry(walked["j"]) and "in.txt" in walked        # in.txt once: from target, never via j
    assert sum(1 for _, e, _ in files._walk(str(tmp_path)) if e.name == "in.txt") == 1
    assert files._find_link(str(tmp_path)) == str(tmp_path / "j")


def test_the_listed_entry_reads_like_a_dir_entry(tmp_path):
    (tmp_path / "f.txt").write_bytes(b"12345")
    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        (raw,) = winshare.list_dir(h)
    e = files._ShareEntry(str(tmp_path), raw)
    with os.scandir(tmp_path) as it:
        (d,) = list(it)
    a, b = e.stat(), d.stat(follow_symlinks=False)
    assert (e.name, e.path, e.is_dir(), e.is_file(), e.is_symlink()) == (d.name, d.path, False, True, False)
    for k in ("st_mode", "st_size", "st_mtime_ns", "st_atime_ns", "st_file_attributes", "st_mtime"):
        assert getattr(a, k) == getattr(b, k), k
    # st_birthtime_ns is Python 3.12+; before it, Windows gave the creation time as st_ctime (GitHub CI runs 3.11)
    assert a.st_ctime_ns == getattr(b, "st_birthtime_ns", b.st_ctime_ns)
