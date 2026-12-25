"""uploads.file_ident / same_ident: which file a stored identity is. On Linux it carries the file handle of
name_to_handle_at(2): ext4 and xfs give the inode number of a deleted file to the next new file at once, so a file
deleted and made again under the same name had the old file's volume:file-index (Files showed it as uploaded, an
upload whose partial file was replaced went on and finished, retention could delete a newer file). The handle holds
the inode's generation, which changes when the number is reused. NTFS never reuses a file ID: on Windows the identity
stays volume:file-index, exactly as before.

The files are made in <checkout>/.pytest_tmp_ident, on the file system of the checkout (ext4, NTFS): the system temp
folder, where tmp_path is outside Windows, can be a tmpfs, which does not reuse inode numbers. The oracle is the
kernel, asked with a call of this file's own; on Linux a test that needs a handle is skipped only where the kernel
gives none."""
from __future__ import annotations

import ctypes
import errno
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from goose_web import uploads

LINUX = sys.platform == "linux"
WIN = sys.platform == "win32"
CHECKOUT = Path(__file__).resolve().parent.parent
O_BINARY = getattr(os, "O_BINARY", 0)
AT_FDCWD, AT_EMPTY_PATH = -100, 0x1000


class _FileHandle(ctypes.Structure):          # struct file_handle with MAX_HANDLE_SZ (128) bytes of room
    _fields_ = [("handle_bytes", ctypes.c_uint), ("handle_type", ctypes.c_int), ("f_handle", ctypes.c_ubyte * 128)]


def kernel_handle(at) -> tuple[str, int]:
    """The oracle (Linux): (the handle's bytes as hex, 0) for a path - a final link not followed - or a descriptor;
    ('', errno) when the kernel gives none."""
    try:
        fn = ctypes.CDLL(None, use_errno=True).name_to_handle_at
    except AttributeError:
        return "", errno.ENOSYS
    fn.restype = ctypes.c_int
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(_FileHandle), ctypes.POINTER(ctypes.c_int),
                   ctypes.c_int]
    fh, mount_id = _FileHandle(handle_bytes=128), ctypes.c_int()
    if isinstance(at, int):
        rc = fn(at, b"", ctypes.byref(fh), ctypes.byref(mount_id), AT_EMPTY_PATH)
    else:
        rc = fn(AT_FDCWD, os.fsencode(at), ctypes.byref(fh), ctypes.byref(mount_id), 0)
    if rc != 0:
        return "", ctypes.get_errno()
    return bytes(fh.f_handle[:fh.handle_bytes]).hex(), 0


def expected(st, at) -> str:
    """What the identity must be: volume:file-index; on Linux with the kernel's handle (skipped where there is none)."""
    two = f"{st.st_dev}:{st.st_ino}"
    if not LINUX:
        return two
    handle, err = kernel_handle(at)
    if not handle:
        pytest.skip(f"the kernel gives no file handle here: {os.strerror(err)}")
    return f"{two}:{handle}"


@pytest.fixture
def folder():
    """A new folder in <checkout>/.pytest_tmp_ident; both are removed afterwards (the parent once nothing else is in
    it)."""
    base = CHECKOUT / ".pytest_tmp_ident"
    base.mkdir(exist_ok=True)
    d = Path(tempfile.mkdtemp(dir=base))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)
        try:
            base.rmdir()
        except OSError:      # another run is still using it
            pass


def _open(p: Path) -> int:
    return os.open(p, os.O_RDONLY | O_BINARY)


def test_the_identity_of_a_file_by_path_and_by_descriptor(folder):
    p = folder / "report.pdf"
    p.write_bytes(b"one")
    st = os.lstat(p)
    want = expected(st, str(p))
    assert uploads.file_ident(st, str(p)) == want
    assert uploads.file_ident(st, p) == want                        # a Path is its text
    fd = _open(p)
    try:
        fst = os.fstat(fd)
        assert expected(fst, fd) == want                            # the kernel: one handle both ways
        assert uploads.file_ident(fst, fd) == want                  # the descriptor form: the same identity
        assert uploads.same_ident(want, fst, fd) and uploads.same_ident(want, st, str(p))
    finally:
        os.close(fd)
    two = f"{st.st_dev}:{st.st_ino}"
    if WIN:
        assert want == two                                          # Windows: volume:file-index, exactly as before
    assert want.count(":") == (2 if LINUX else 1)
    assert uploads.file_ident(st) == two                            # without `at`: two parts everywhere


def test_a_file_deleted_and_made_again_under_its_name_is_another_file(folder):
    """The bug: ext4 and xfs usually give the new file the inode number just freed, and volume:file-index alone took
    the new file for the old one."""
    p = folder / "report.pdf"
    p.write_bytes(b"the uploaded file")
    st = os.lstat(p)
    old = expected(st, str(p))
    assert uploads.file_ident(st, str(p)) == old
    os.unlink(p)
    p.write_bytes(b"another file under the same name")
    st2 = os.lstat(p)
    assert expected(st2, str(p)) != old
    assert not uploads.same_ident(old, st2, str(p))                 # by path
    fd = _open(p)
    try:
        assert not uploads.same_ident(old, os.fstat(fd), fd)       # by descriptor
    finally:
        os.close(fd)


def test_an_identity_stored_before_the_handle_still_matches_and_another_handle_does_not(folder):
    p = folder / "notes.txt"
    p.write_bytes(b"n")
    st = os.lstat(p)
    two = f"{st.st_dev}:{st.st_ino}"
    fd = _open(p)
    try:
        for s, at in ((st, str(p)), (os.fstat(fd), fd)):
            assert uploads.same_ident(uploads.file_ident(s, at), s, at)
            assert uploads.same_ident(two, s, at)                   # stored before the handle: still this file
            assert not uploads.same_ident(two + ":00", s, at)       # a handle that is not this file's
            assert not uploads.same_ident(f"{st.st_dev}:{st.st_ino + 1}", s, at)
    finally:
        os.close(fd)


def _fails(*_args):
    return -1


def _raises(*_args):
    raise OSError(errno.EOPNOTSUPP, "Operation not supported")


@pytest.mark.parametrize("fn", [None, _fails, _raises], ids=["no function", "the call fails", "the call raises"])
def test_where_there_is_no_handle_the_identity_is_volume_and_index(folder, monkeypatch, fn):
    p = folder / "f.bin"
    p.write_bytes(b"f")
    st = os.lstat(p)
    two = f"{st.st_dev}:{st.st_ino}"
    if LINUX and kernel_handle(str(p))[0]:
        assert uploads.file_ident(st, str(p)).count(":") == 2      # with the real function the handle is there
    monkeypatch.setattr(sys, "platform", "linux")                  # the Linux code, on every system
    monkeypatch.setattr(uploads, "_NAME_TO_HANDLE", [fn])
    fd = _open(p)
    try:
        assert uploads.file_ident(st, str(p)) == two
        assert uploads.file_ident(os.fstat(fd), fd) == two
        assert uploads.same_ident(two, st, str(p))
    finally:
        os.close(fd)


@pytest.mark.parametrize("n, data, tail", [(4, b"\x01\x02\xab\xcd", ":0102abcd"), (0, b"", ""), (129, b"", "")],
                         ids=["four bytes", "no bytes", "more than MAX_HANDLE_SZ"])
def test_the_handle_is_the_bytes_the_kernel_reports(folder, monkeypatch, n, data, tail):
    """name_to_handle_at is asked for a path (AT_FDCWD, flags 0: a final link is not followed) or a descriptor (an
    empty path, AT_EMPTY_PATH); the identity takes handle_bytes bytes after the 8-byte header, and none when that
    count is 0 or larger than the room given."""
    p = folder / "g.bin"
    p.write_bytes(b"g")
    st = os.lstat(p)
    calls = []

    def fake(dirfd, name, buf, mount_id, flags):
        calls.append((dirfd, name, flags, int.from_bytes(bytes(buf)[:4], sys.byteorder)))
        ctypes.memmove(buf, n.to_bytes(4, sys.byteorder) + (1).to_bytes(4, sys.byteorder) + data, 8 + len(data))
        return 0
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(uploads, "_NAME_TO_HANDLE", [fake])
    fd = _open(p)
    try:
        assert uploads.file_ident(st, str(p)) == f"{st.st_dev}:{st.st_ino}{tail}"
        assert uploads.file_ident(os.fstat(fd), fd) == f"{st.st_dev}:{st.st_ino}{tail}"
    finally:
        os.close(fd)
    assert calls == [(AT_FDCWD, os.fsencode(str(p)), 0, 128), (fd, b"", AT_EMPTY_PATH, 128)]


def test_a_path_with_a_nul_is_never_asked_for(folder, monkeypatch):
    """The kernel would read the path up to the NUL - another file's handle: none is given."""
    p = folder / "a"
    p.write_bytes(b"a")
    if LINUX and kernel_handle(str(p))[0]:
        assert uploads._handle_hex(str(p)) and uploads._handle_hex(str(p) + "\0b") == ""
    calls = []
    monkeypatch.setattr(uploads, "_NAME_TO_HANDLE", [lambda *a: calls.append(a) or -1])
    assert uploads._handle_hex(str(p) + "\0b") == "" and calls == []
