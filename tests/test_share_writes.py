r"""Spec 051 hardening of security finding R6-3 (CWE-367), step 3: on Windows every change on a share - a new file or
folder, an upload's partial file and its placing, a rename, a delete, the recycle folder, a copy across volumes, the
location check's write probe - is made through a handle verified to be on the checked server and share
(goose_web.shareio). Local NTFS stands in for the share (shareio.on_share / same_share patched), so the very code
that runs for a share runs here; a share that sends the operation elsewhere changes nothing."""
import os
import stat
import subprocess
import sys

import pytest

from goose_web import files, shareio, uploads, winshare
from tests.test_files import crew, upload
from tests.test_team_profiles import client_for, env, sign_in  # noqa: F401  (env: fixture)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows handles (winshare)")


@pytest.fixture()
def as_share(monkeypatch):
    calls = []
    real = winshare.open_verified

    def counting(path, **kw):
        calls.append(path)
        return real(path, **kw)
    monkeypatch.setattr(shareio, "on_share", lambda p: True)
    monkeypatch.setattr(shareio, "same_share", lambda a, b: True)
    monkeypatch.setattr(winshare, "open_verified", counting)
    return calls


@pytest.fixture()
def elsewhere(monkeypatch):
    """A share that sends every open to another server (a DFS referral): each handle's final path is there."""
    real = winshare.final_path
    monkeypatch.setattr(shareio, "on_share", lambda p: True)
    monkeypatch.setattr(shareio, "same_share", lambda a, b: not str(a).startswith("\\\\other\\"))
    monkeypatch.setattr(winshare, "final_path", lambda h: "\\\\other\\share\\" + os.path.basename(real(h)))


def _hidden(p) -> bool:
    return bool(os.stat(p).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)


def test_creates_go_through_the_folders_verified_handle(tmp_path, as_share):
    fd = shareio.create_excl(tmp_path / "new.bin", hidden=True)
    os.write(fd, b"through the handle")
    os.close(fd)
    assert (tmp_path / "new.bin").read_bytes() == b"through the handle" and _hidden(tmp_path / "new.bin")
    assert as_share == [str(tmp_path)]
    with pytest.raises(FileExistsError):
        shareio.create_excl(tmp_path / "new.bin")
    shareio.mkdir(tmp_path / "d")
    with pytest.raises(FileExistsError):
        shareio.mkdir(tmp_path / "d")
    shareio.makedirs(tmp_path / "d" / "e" / "f" / "g", exist_ok=True)
    assert (tmp_path / "d" / "e" / "f" / "g").is_dir()
    shareio.makedirs(tmp_path / "d" / "e", exist_ok=True)
    with pytest.raises(FileExistsError):
        shareio.makedirs(tmp_path / "d" / "e")
    for bad in ("CON", "x.", "a:b"):
        with pytest.raises(OSError):
            shareio.create_excl(tmp_path / bad)
        assert not os.path.lexists(tmp_path / bad.rstrip("."))


def test_renames_deletes_and_attributes_through_the_items_own_handle(tmp_path, as_share):
    (tmp_path / "a.txt").write_bytes(b"A")
    (tmp_path / "taken.txt").write_bytes(b"T")
    with pytest.raises(FileExistsError):
        shareio.rename(tmp_path / "a.txt", tmp_path / "taken.txt")
    assert shareio.rename(tmp_path / "a.txt", tmp_path / "b.txt", check=lambda st: False) is False
    assert (tmp_path / "a.txt").exists()
    assert shareio.rename(tmp_path / "a.txt", tmp_path / "b \U0001F600\U0001F601.txt") is True
    assert (tmp_path / "b \U0001F600\U0001F601.txt").read_bytes() == b"A" and (tmp_path / "taken.txt").read_bytes() == b"T"
    assert shareio.unlink(tmp_path / "taken.txt", check=lambda st: False) is False and (tmp_path / "taken.txt").exists()
    assert shareio.unlink(tmp_path / "taken.txt") is True and not (tmp_path / "taken.txt").exists()
    shareio.set_hidden(tmp_path / "b \U0001F600\U0001F601.txt", True)
    assert _hidden(tmp_path / "b \U0001F600\U0001F601.txt")
    shareio.set_hidden(tmp_path / "b \U0001F600\U0001F601.txt", False)
    assert not _hidden(tmp_path / "b \U0001F600\U0001F601.txt")
    (tmp_path / "empty").mkdir()
    shareio.set_dir_times(tmp_path / "empty", 10 ** 18, 2 * 10 ** 18)
    assert os.stat(tmp_path / "empty").st_mtime_ns == 2 * 10 ** 18
    shareio.rmdir(tmp_path / "empty")
    assert not (tmp_path / "empty").exists()
    shareio.probe_write(tmp_path, ".goose-web-check-x")
    assert not (tmp_path / ".goose-web-check-x").exists()


def test_a_tree_is_removed_item_by_item_and_a_link_inside_is_never_followed(tmp_path, as_share):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"must survive")
    tree = tmp_path / "tree"
    (tree / "sub" / "deeper").mkdir(parents=True)
    (tree / "sub" / "deeper" / "x.txt").write_bytes(b"x")
    ro = tree / "sub" / "readonly.txt"
    ro.write_bytes(b"r")
    os.chmod(ro, stat.S_IREAD)
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(tree / "link"), str(outside)], capture_output=True).returncode:
        pytest.skip("mklink /J unavailable")
    shareio.remove_tree(tree)
    assert not tree.exists() and (outside / "keep.txt").read_bytes() == b"must survive"
    assert as_share == [str(tree)]                 # one open by name: the rest relative to verified handles


def test_a_copy_across_volumes_onto_a_share_keeps_times_and_read_only(tmp_path, as_share):
    src = tmp_path / "src.txt"
    src.write_bytes(b"copy me")
    os.utime(src, ns=(10 ** 18, 2 * 10 ** 18))
    os.chmod(src, stat.S_IREAD)
    fd = os.open(src, os.O_RDONLY | os.O_BINARY)
    try:
        files._copy_file(fd, os.fstat(fd), str(tmp_path / "dst.txt"))
    finally:
        os.close(fd)
    st = os.stat(tmp_path / "dst.txt")
    assert (tmp_path / "dst.txt").read_bytes() == b"copy me" and st.st_mtime_ns == 2 * 10 ** 18
    assert not st.st_mode & stat.S_IWRITE


def test_a_share_that_sends_a_change_elsewhere_changes_nothing(tmp_path, elsewhere):
    (tmp_path / "a.txt").write_bytes(b"A")
    (tmp_path / "d").mkdir()
    before = sorted(os.listdir(tmp_path))
    for op in (lambda: shareio.create_excl(tmp_path / "n.txt"), lambda: shareio.mkdir(tmp_path / "n"),
               lambda: shareio.makedirs(tmp_path / "n" / "m", exist_ok=True),
               lambda: shareio.rename(tmp_path / "a.txt", tmp_path / "z.txt"), lambda: shareio.unlink(tmp_path / "a.txt"),
               lambda: shareio.rmdir(tmp_path / "d"), lambda: shareio.set_hidden(tmp_path / "a.txt", True),
               lambda: shareio.remove_tree(tmp_path / "d"), lambda: shareio.probe_write(tmp_path, "p")):
        with pytest.raises(winshare.SentElsewhere):
            op()
    assert sorted(os.listdir(tmp_path)) == before and not _hidden(tmp_path / "a.txt")


def test_a_new_item_the_share_puts_elsewhere_is_removed_again(tmp_path, as_share, monkeypatch):
    real = winshare.final_path
    seen = []

    def moved(h):
        p = real(h)
        seen.append(p)
        return "\\\\other\\share\\x\\" + os.path.basename(p) if os.path.basename(p) == "n.txt" else p
    monkeypatch.setattr(winshare, "final_path", moved)
    with pytest.raises(winshare.SentElsewhere):
        shareio.create_excl(tmp_path / "n.txt")
    monkeypatch.setattr(winshare, "final_path", real)
    assert not (tmp_path / "n.txt").exists()


def test_an_upload_delete_and_restore_on_a_share_go_through_handles(env, as_share):
    s, db, pr, c = env
    dee, tid, tf = crew(env, names=("dee",))
    data = os.urandom(200_000)
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        j = upload(tc, h, tf, "big.bin", data, pieces=4)
        assert (tf / "big.bin").read_bytes() == data and not _hidden(tf / "big.bin"), j
        assert not [n for n in os.listdir(tf) if n.startswith(uploads.PARTIAL_PREFIX)]
        r = tc.post("/api/files/delete", json={"paths": [str(tf / "big.bin")]}, headers=h)
        assert r.status_code == 200, r.text
        rid = r.json()["deleted"][0]["id"]
        assert not (tf / "big.bin").exists() and _hidden(tf / files.RECYCLE_DIR)
        r = tc.post("/api/files/restore", json={"id": rid}, headers=h)
        assert r.status_code == 200, r.text
        assert (tf / "big.bin").read_bytes() == data
        r = tc.post("/api/files/mkdir", json={"path": str(tf), "name": "made here"}, headers=h)
        assert r.status_code == 200 and (tf / "made here").is_dir(), r.text
        r = tc.post("/api/files/delete", json={"paths": [str(tf / "made here")]}, headers=h)
        assert r.status_code == 200 and not (tf / "made here").exists(), r.text
    assert any(p.startswith(str(tf)) for p in as_share)          # the share code ran
