r"""goose_web.winshare - handle-based operations for network shares (spec 051 hardening of security finding R6-3,
CWE-367: the share check and the operation were two opens by name). The pure rules run everywhere; the handle tests
run on Windows against local NTFS (the live share check is run by hand against a team share, see converge.md)."""
import ctypes
import os
import subprocess
import sys

import pytest

from goose_web import winshare as ws

win = pytest.mark.skipif(sys.platform != "win32", reason="Windows handles: winshare is Windows-only")
SAME = object()


@pytest.mark.parametrize("raw, plain", [
    ("\\\\?\\UNC\\fs\\share\\team\\a.txt", "\\\\fs\\share\\team\\a.txt"),
    ("\\\\?\\unc\\fs\\share\\", "\\\\fs\\share\\"),
    ("\\\\?\\C:\\Users\\x", "C:\\Users\\x"),
    ("\\\\?\\z:\\", "z:\\"),
    ("\\\\?\\GLOBALROOT\\Device\\Mup\\fs\\share\\x", SAME),
    ("\\\\?\\Volume{0b1c2d3e-0000-0000-0000-100000000000}\\x", SAME),
    ("\\\\?\\\u0130:\\x", SAME),            # not an ASCII letter
    ("\\\\?\\\uff23:\\x", SAME),            # FULLWIDTH C
    ("\\\\?\\C:x", SAME),
    ("\\\\?\\CC:\\x", SAME),
    ("C:\\plain", SAME),
    ("\\\\fs\\share\\x", SAME),
])
def test_final_paths_get_the_usual_spelling_and_only_those(raw, plain):
    assert ws.plain_final(raw) == (raw if plain is SAME else plain)


@pytest.mark.parametrize("name", ["", ".", "..", "a\\b", "a/b", "a\x00b", "a:b", ":stream", "x" * 256,
                                  "\U0001F600" * 128, 123, None, b"a"])
def test_one_name_and_nothing_else(name):
    for new in (False, True):
        with pytest.raises(ValueError):
            ws.one_part(name, new=new)


@pytest.mark.parametrize("name", ["a.", "a ", "a. ", "CON", "con.txt", "Lpt1", "COM\u00b9", "nul .txt", "CONIN$",
                                  "a<b", "a>b", "a?b", "a*b", 'a"b', "a|b", "tab\tname", "x\x01"])
def test_a_new_name_keeps_the_win32_rules(name):
    with pytest.raises(ValueError):
        ws.one_part(name, new=True)
    if name[-1] not in ". " and ":" not in name:
        assert ws.one_part(name, new=False) == name          # an existing item of that name can still be opened


@pytest.mark.parametrize("name", ["a.txt", "\u00fcn\u00efc\u00f6d\u00e9", "\U0001F600", "with spaces", ".hidden",
                                  "..x", "CONSOLE", "con1", "x" * 255, "\U0001F600" * 127])
def test_ordinary_names_pass(name):
    assert ws.one_part(name, new=True) == name


def test_off_windows_nothing_touches_a_handle(monkeypatch):
    monkeypatch.setattr(ws, "IS_WINDOWS", False)
    monkeypatch.setattr(ws, "_API", None)
    with pytest.raises(NotImplementedError):
        ws.open_verified("x", expect=lambda fp: True)


# ------------------------------------------------------------------------------------------------ Windows
def _handles() -> int:
    k = ctypes.WinDLL("kernel32")
    n = ctypes.c_ulong()
    k.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    k.GetCurrentProcess.restype = ctypes.c_void_p
    assert k.GetProcessHandleCount(k.GetCurrentProcess(), ctypes.byref(n))
    return n.value


def _real(p) -> str:
    return os.path.normcase(os.path.realpath(p))


def _at(p):
    return lambda fp: os.path.normcase(fp) == _real(p)


def _junction(link, target) -> bool:
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    return r.returncode == 0


@win
def test_a_verified_handle_reads_the_item_that_was_checked(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"hello share")
    import msvcrt
    fd = ws.fd_of(ws.open_verified(str(p), expect=_at(p)))
    try:
        assert os.read(fd, 100) == b"hello share"
        assert os.path.normcase(ws.final_path(msvcrt.get_osfhandle(fd))) == _real(p)
        with pytest.raises(OSError):
            os.write(fd, b"no")                      # read-only unless asked for
    finally:
        os.close(fd)


@win
@pytest.mark.parametrize("answer", [False, None, 1, "yes", [True]])
def test_anything_but_true_from_expect_refuses_and_closes_the_handle(tmp_path, answer):
    p = tmp_path / "a.txt"
    p.write_bytes(b"x")
    before = _handles()
    for _ in range(50):
        with pytest.raises(PermissionError, match="another place"):
            ws.open_verified(str(p), expect=lambda fp: answer)
    assert _handles() - before < 10


@win
def test_expect_sees_the_final_path(tmp_path):
    seen = []
    p = tmp_path / "b.txt"
    p.write_bytes(b"x")
    ws.close(ws.open_verified(str(p), expect=lambda fp: seen.append(fp) or True))
    assert [os.path.normcase(s) for s in seen] == [_real(p)]


@win
@pytest.mark.parametrize("bad", ["", "a\x00b", b"C:\\x", None, 5])
def test_a_path_that_is_no_path_is_refused_before_any_open(bad):
    with pytest.raises(ValueError):
        ws.open_verified(bad, expect=lambda fp: True)


@win
def test_a_folder_or_a_file_exactly_as_asked(tmp_path):
    f = tmp_path / "f.txt"
    f.write_bytes(b"x")
    with pytest.raises(NotADirectoryError):
        ws.open_verified(str(f), expect=lambda fp: True, directory=True)
    with pytest.raises(IsADirectoryError):
        ws.open_verified(str(tmp_path), expect=lambda fp: True)
    with pytest.raises(FileNotFoundError):
        ws.open_verified(str(tmp_path / "missing"), expect=lambda fp: True)
    with pytest.raises(ValueError):
        ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True, write=True)
    with ws.held(ws.open_verified(str(tmp_path), expect=_at(tmp_path), directory=True)) as h:
        assert ws.info(h)["is_dir"] is True


@win
def test_follow_false_opens_the_link_itself(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "inside.txt").write_bytes(b"x")
    link = tmp_path / "link"
    if not _junction(link, target):
        pytest.skip("mklink /J unavailable")
    with ws.held(ws.open_verified(str(link), expect=lambda fp: True, directory=True, follow=False)) as h:
        assert os.path.normcase(ws.final_path(h)) == os.path.normcase(os.path.join(_real(tmp_path), "link"))
        assert ws.info(h)["is_reparse"] is True
    with ws.held(ws.open_verified(str(link), expect=_at(target), directory=True)) as h:
        assert [e["name"] for e in ws.list_dir(h)] == ["inside.txt"]
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        (entry,) = [e for e in ws.list_dir(h) if e["name"] == "link"]
    assert entry["is_reparse"] and entry["is_dir"] and entry["reparse_tag"] == ws.IO_REPARSE_TAG_MOUNT_POINT


@win
def test_a_listing_through_the_handle_is_the_listing_by_name(tmp_path, monkeypatch):
    base = "\\\\?\\" + str(tmp_path)
    names = [f"{i:04d}-" + "n" * 190 for i in range(1100)] + ["\u00fcn\u00efc\u00f6d\u00e9.txt", "\U0001F600.bin",
                                                               "with space", ".hidden"]
    for i, n in enumerate(names):
        with open(os.path.join(base, n), "wb") as f:
            f.write(b"x" * (i % 7))
    os.mkdir(os.path.join(base, "sub"))
    fills = []
    real_query = ws._query

    def counting(h, cls, buf, size):
        fills.append(cls)
        return real_query(h, cls, buf, size)
    monkeypatch.setattr(ws, "_query", counting)
    with ws.held(ws.open_verified(str(tmp_path), expect=_at(tmp_path), directory=True)) as h:
        got = {e["name"]: e for e in ws.list_dir(h)}
    assert len(fills) > 3 and fills[0] == 11 and set(fills[1:]) == {10}
    with os.scandir(base) as it:
        by_name = {e.name: e for e in it}
    assert set(got) == set(by_name) == set(names) | {"sub"}
    for n, d in by_name.items():
        st = d.stat(follow_symlinks=False)
        e = got[n]
        assert (e["is_dir"], e["size"] if not e["is_dir"] else 0) == (d.is_dir(), st.st_size if not d.is_dir() else 0)
        assert e["attributes"] == st.st_file_attributes
        # st_birthtime_ns is Python 3.12+; before it, Windows gave the creation time as st_ctime (GitHub CI runs 3.11)
        born = getattr(st, "st_birthtime_ns", st.st_ctime_ns)
        assert (e["mtime_ns"], e["atime_ns"], e["ctime_ns"]) == (st.st_mtime_ns, st.st_atime_ns, born)
        assert e["is_reparse"] is False and e["reparse_tag"] == 0


@win
def test_a_limit_stops_the_listing(tmp_path):
    for i in range(30):
        (tmp_path / f"f{i}").write_bytes(b"")
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        assert len(ws.list_dir(h, limit=7)) == 7
        assert len(ws.list_dir(h)) == 30          # restarts from the first entry


@win
def test_an_empty_folder_lists_nothing(tmp_path):
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        assert ws.list_dir(h) == []


def _crafted(entries):
    """A FILE_ID_BOTH_DIR_INFO buffer: (next_offset, name_bytes_length, name_bytes)."""
    out = bytearray()
    for nxt, nlen, name in entries:
        rec = bytearray(ws._DIR.pack(nxt, 0, 0, 0, 0, 0, 0, 0, 0x80, nlen, 0, 0, b"\0" * 24, 1)) + name
        out += rec
    return bytes(out)


@win
@pytest.mark.parametrize("data", [
    _crafted([(0, 70000, b"a\0")]),                     # a name longer than the buffer
    _crafted([(0, 3, b"a\0b")]),                        # an odd name length
    _crafted([(0, 0, b"")]),                            # no name
    _crafted([(65530, 2, b"a\0")]),                     # the next entry past the end
    _crafted([(8, 2, b"a\0")]),                         # the next entry inside this one
    _crafted([(0, 4, "a\\".encode("utf-16-le"))]),      # a separator in a name
    _crafted([(0, 4, "a\0".encode("utf-16-le"))]),      # NUL in a name
])
def test_a_malformed_listing_raises_and_reads_nothing_outside(tmp_path, monkeypatch, data):
    def fake(h, cls, buf, size):
        ctypes.memmove(buf, data, min(len(data), size))
        return 0
    monkeypatch.setattr(ws, "_query", fake)
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        with pytest.raises(OSError, match="malformed"):
            ws.list_dir(h)


@win
def test_create_child_makes_a_new_item_and_never_replaces_one(tmp_path):
    with ws.held(ws.open_verified(str(tmp_path), expect=_at(tmp_path), directory=True)) as parent:
        fd = ws.fd_of(ws.create_child(parent, "new.txt"), readonly=False)
        os.write(fd, b"written through the handle")
        os.close(fd)
        assert (tmp_path / "new.txt").read_bytes() == b"written through the handle"
        with pytest.raises(FileExistsError):
            ws.create_child(parent, "new.txt")
        assert (tmp_path / "new.txt").read_bytes() == b"written through the handle"
        ws.close(ws.create_child(parent, ".part", hidden=True))
        assert os.stat(tmp_path / ".part").st_file_attributes & ws.FILE_ATTRIBUTE_HIDDEN
        with ws.held(ws.create_child(parent, "folder", directory=True)) as d:
            assert ws.info(d)["is_dir"] and (tmp_path / "folder").is_dir()
            ws.close(ws.create_child(d, "deeper.txt"))
        assert (tmp_path / "folder" / "deeper.txt").is_file()
        for bad in ("a:b", "CON", "x.", "..", "a\\b"):
            with pytest.raises(ValueError):
                ws.create_child(parent, bad)


@win
def test_a_child_the_share_put_elsewhere_is_removed_and_refused(tmp_path, monkeypatch):
    real = ws.final_path
    with ws.held(ws.open_verified(str(tmp_path), expect=_at(tmp_path), directory=True)) as parent:
        calls = []

        def elsewhere(h):
            calls.append(h)
            p = real(h)
            return p if h == parent else "\\\\other\\share\\" + os.path.basename(p)
        monkeypatch.setattr(ws, "final_path", elsewhere)
        with pytest.raises(PermissionError, match="another place"):
            ws.create_child(parent, "moved.txt")
        monkeypatch.setattr(ws, "final_path", real)
        assert not (tmp_path / "moved.txt").exists()
        with pytest.raises(PermissionError):
            ws.create_child(parent, "refused.txt", expect=lambda fp: False)
        assert not (tmp_path / "refused.txt").exists()


@win
def test_open_child_opens_what_is_there(tmp_path):
    (tmp_path / "f.txt").write_bytes(b"child")
    (tmp_path / "d").mkdir()
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as parent:
        fd = ws.fd_of(ws.open_child(parent, "F.TXT", expect=_at(tmp_path / "f.txt")))
        assert os.read(fd, 10) == b"child"
        os.close(fd)
        with ws.held(ws.open_child(parent, "d", expect=lambda fp: True, directory=True)) as d:
            assert ws.list_dir(d) == []
        with pytest.raises(NotADirectoryError):
            ws.open_child(parent, "f.txt", expect=lambda fp: True, directory=True)
        with pytest.raises(IsADirectoryError):
            ws.open_child(parent, "d", expect=lambda fp: True)
        with pytest.raises(FileNotFoundError):
            ws.open_child(parent, "missing", expect=lambda fp: True)
        with pytest.raises(PermissionError):
            ws.open_child(parent, "f.txt", expect=lambda fp: False)
        with pytest.raises(ValueError):
            ws.open_child(parent, "..", expect=lambda fp: True)


@win
@pytest.mark.parametrize("target", ["plain.txt", "one\U0001F600.txt", "two\U0001F600\U0001F601.txt", "\u00e9\U0001F600"])
def test_rename_and_delete_through_the_handle(tmp_path, target):
    (tmp_path / "src.txt").write_bytes(b"x")
    with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as parent:
        with ws.held(ws.open_child(parent, "src.txt", expect=lambda fp: True, delete=True)) as h:
            ws.rename(h, os.path.join(str(tmp_path), target))
            assert os.path.basename(ws.final_path(h)) == target
        assert sorted(os.listdir(tmp_path)) == [target]
        (tmp_path / "other").write_bytes(b"y")
        with ws.held(ws.open_child(parent, target, expect=lambda fp: True, delete=True)) as h:
            with pytest.raises(FileExistsError):
                ws.rename(h, str(tmp_path / "other"))             # never replaces
            ws.delete(h)
    assert sorted(os.listdir(tmp_path)) == ["other"]


@win
def test_no_handle_is_left_behind(tmp_path):
    (tmp_path / "f.txt").write_bytes(b"x")
    before = _handles()
    for _ in range(1000):
        with ws.held(ws.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as parent:
            ws.close(ws.open_child(parent, "f.txt", expect=lambda fp: True))
            ws.list_dir(parent)
        try:
            ws.open_verified(str(tmp_path / "f.txt"), expect=lambda fp: False)
        except PermissionError:
            pass
    assert _handles() - before < 20
