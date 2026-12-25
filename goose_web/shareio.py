"""Changes in a folder - creating, renaming, deleting, hiding - made safe for network shares on Windows (spec 051
hardening of security finding R6-3, CWE-367).

Each function does what its os counterpart does. For a local path, or off Windows, it IS that os call (a share
mounted on Linux is a local path). For a network path on Windows the item - or the folder a new item goes into - is
opened ONCE through a handle verified to be on the server and share of the path that was checked (winshare), and the
change is made through that handle. A DFS referral or a redirect the share's server sends can then no longer take a
create, rename or delete to another place - another server or share that the gateway's account could write to
(a confused deputy): winshare.SentElsewhere (a PermissionError) is raised and nothing is changed. Name rules a new
item on a share must keep (winshare.one_part) raise OSError(EINVAL). Blocking: call in a worker thread.
"""
from __future__ import annotations

import errno
import os
from typing import Any, Callable

from . import policy as pol
from . import security, winshare

MAKEDIRS_MAX = 64


def on_share(p: Any) -> bool:
    """A network path whose changes go through verified handles (Windows)."""
    return os.name == "nt" and security.is_unc_path(os.fspath(p))


def same_share(a: Any, b: Any) -> bool:
    """Two network paths on the same server and share, as written (case-folded) - the rule policy._real_unc keeps."""
    x, y = pol.network_location(os.fspath(a)), pol.network_location(os.fspath(b))
    return bool(x and y) and pol._plain_path(x).split("\\")[2:4] == pol._plain_path(y).split("\\")[2:4]


def _expect(p: Any) -> Callable[[str], bool]:
    return lambda fp: same_share(fp, p)


def _name(p: Any) -> str:
    name = os.path.basename(os.fspath(p))
    try:
        return winshare.one_part(name, new=True)
    except ValueError as e:
        raise OSError(errno.EINVAL, str(e), os.fspath(p)) from None


def _parent(p: Any) -> int:
    """The folder `p` goes into, opened and verified."""
    return winshare.open_verified(os.path.dirname(os.fspath(p)), expect=_expect(p), directory=True)


def mkdir(p: Any) -> None:
    """os.mkdir(p): FileExistsError when anything is there."""
    if not on_share(p):
        os.mkdir(p)
        return
    name = _name(p)
    with winshare.held(_parent(p)) as d:
        winshare.close(winshare.create_child(d, name, directory=True, expect=_expect(p)))


def makedirs(p: Any, exist_ok: bool = False) -> None:
    """os.makedirs(p, exist_ok): on a share every new folder is made inside the verified handle of the one before it
    (at most MAKEDIRS_MAX new ones)."""
    if not on_share(p):
        os.makedirs(p, exist_ok=exist_ok)
        return
    q, parts = os.fspath(p), []
    while True:
        try:
            h = winshare.open_verified(q, expect=_expect(p), directory=True)
            break
        except FileNotFoundError:
            up = os.path.dirname(q)
            if up == q or len(parts) >= MAKEDIRS_MAX:
                raise
            parts.append(q)
            q = up
    if not parts:
        winshare.close(h)
        if not exist_ok:
            raise FileExistsError(errno.EEXIST, "File exists", os.fspath(p))
        return
    try:
        for part in reversed(parts):
            name = _name(part)
            try:
                nh = winshare.create_child(h, name, directory=True, expect=_expect(p))
            except FileExistsError:
                nh = winshare.open_child(h, name, expect=_expect(p), directory=True)
            winshare.close(h)
            h = nh
    finally:
        winshare.close(h)


def create_excl(p: Any, *, hidden: bool = False) -> int:
    """os.open(p, O_WRONLY | O_CREAT | O_EXCL | O_BINARY, 0o600): a NEW file as a file descriptor (FileExistsError
    when anything is there). On a share it is read-write, with delete access, and hidden from the start when
    `hidden` (elsewhere the caller hides it)."""
    if not on_share(p):
        return os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    name = _name(p)
    with winshare.held(_parent(p)) as d:
        return winshare.fd_of(winshare.create_child(d, name, hidden=hidden, expect=_expect(p)), readonly=False)


def open_file(p: Any, *, write: bool = False, share: int = winshare.FILE_SHARE_ALL) -> int:
    """os.open(p, O_RDONLY or O_WRONLY | O_BINARY) of an existing file. On a share a link is opened itself, never
    followed (the caller's fstat then sees it), and `share` can lock others out while it is open."""
    if not on_share(p):
        return os.open(p, (os.O_WRONLY if write else os.O_RDONLY) | getattr(os, "O_BINARY", 0))
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), write=write, follow=False, share=share)
    return winshare.fd_of(h, readonly=not write)


def unlink(p: Any, check: Callable[[os.stat_result], bool] | None = None) -> bool:
    """os.unlink(p) - the item itself (a link, never what it leads to). `check(stat)` - the item's own lstat - may
    refuse it (False: nothing is deleted); True when it was deleted. On a share the stat and the delete are of one
    verified handle (an empty folder would go too - `check` is where a caller wants a plain file)."""
    if not on_share(p):
        if check is not None and not check(os.lstat(p)):
            return False
        os.unlink(p)
        return True
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), directory=None, delete=True, follow=False)
    fd = winshare.fd_of(h)
    try:
        if check is not None and not check(os.fstat(fd)):
            return False
        import msvcrt
        winshare.delete(msvcrt.get_osfhandle(fd))
        return True
    finally:
        os.close(fd)


def rmdir(p: Any) -> None:
    """os.rmdir(p) - an empty folder, or a folder link itself (a junction). On a share through its verified handle."""
    if not on_share(p):
        os.rmdir(p)
        return
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), directory=True, delete=True, follow=False)
    with winshare.held(h):
        winshare.delete(h)


def rename(src: Any, dst: Any, check: Callable[[os.stat_result], bool] | None = None) -> bool:
    """os.rename(src, dst), never replacing anything (FileExistsError); `check(stat)` - the item's own lstat - may
    refuse it (False: nothing is renamed). On a share the item `src` itself (a link too) is opened, verified, checked
    and renamed through one handle; the share's server renames it in place - a rename never leaves its share
    (another share: OSError EXDEV)."""
    if not on_share(src):
        if check is not None and not check(os.lstat(src)):
            return False
        os.rename(src, dst)
        return True
    if not same_share(dst, src):
        raise OSError(errno.EXDEV, "not on the same share", os.fspath(dst))
    _name(dst)
    fd = winshare.fd_of(winshare.open_verified(os.fspath(src), expect=_expect(src), directory=None, delete=True,
                                               follow=False))
    try:
        if check is not None and not check(os.fstat(fd)):
            return False
        import msvcrt
        winshare.rename(msvcrt.get_osfhandle(fd), os.fspath(dst))
        return True
    finally:
        os.close(fd)


def probe_write(folder: Any, name: str) -> None:
    """Can the gateway's account make (and delete) a file in `folder`: a new file `name` is made there and deleted
    again - on a share inside the folder's verified handle and through the new file's own handle, never by name."""
    p = os.path.join(os.fspath(folder), name)
    fd = create_excl(p, hidden=True)
    if not on_share(p):
        os.close(fd)
        os.remove(p)
        return
    try:
        import msvcrt
        winshare.delete(msvcrt.get_osfhandle(fd))
    finally:
        os.close(fd)


def set_dir_times(p: Any, atime_ns: int, mtime_ns: int) -> None:
    """os.utime(p, ns=...) of a folder - on a share through its verified handle."""
    if not on_share(p):
        os.utime(p, ns=(atime_ns, mtime_ns))
        return
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), directory=True, attributes=True)
    with winshare.held(h):
        winshare.set_basic(h, atime_ns=atime_ns, mtime_ns=mtime_ns)


def remove_tree(p: Any, limit: int = 50_000) -> None:
    """Delete the item `p` on a share - a file, a link itself, or a folder with everything in it (links inside are
    removed, never followed) - each item opened relative to its verified folder handle, verified, and deleted
    through its own handle (read-only items too). Raises OSError when something stays."""
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), directory=None, delete=True, follow=False,
                               attributes=True, listable=True)
    with winshare.held(h):
        _remove_held(h, _expect(p), 0, limit)


def _remove_held(h: int, expect: Callable[[str], bool], depth: int, limit: int) -> None:
    inf = winshare.info(h)
    if inf["is_dir"] and not inf["is_reparse"]:
        if depth > 256:
            raise OSError(errno.ELOOP, "the folder tree is too deep to delete")
        done: set[str] = set()       # an item someone else still holds open stays listed (delete pending): once
        while names := [e["name"] for e in winshare.list_dir(h, limit=limit) if e["name"] not in done]:
            if len(done) >= limit:   # loop 2 round 2: a server that keeps listing new names cannot hold this forever
                raise OSError(errno.E2BIG, "the folder keeps holding more entries than can be deleted")
            for name in names:
                ch = winshare.open_child(h, name, expect=expect, directory=None, delete=True, follow=False,
                                         attributes=True, listable=True)
                with winshare.held(ch):
                    _remove_held(ch, expect, depth + 1, limit)
                done.add(name)
    try:
        winshare.delete(h)
    except PermissionError:
        if not inf["attributes"] & winshare.FILE_ATTRIBUTE_READONLY:
            raise
        winshare.set_basic(h, attributes=inf["attributes"] & ~winshare.FILE_ATTRIBUTE_READONLY)
        winshare.delete(h)


def set_hidden(p: Any, hidden: bool) -> None:
    """The hidden attribute of the item `p` (Windows; nothing elsewhere). On a share through its verified handle."""
    if os.name != "nt":
        return
    if not on_share(p):
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetFileAttributesW.restype = ctypes.c_uint32
        k32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        k32.SetFileAttributesW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        attrs = k32.GetFileAttributesW(os.fspath(p))
        if attrs == 0xFFFFFFFF:
            return
        new = (attrs | 0x2) if hidden else (attrs & ~0x2)
        if new != attrs:
            k32.SetFileAttributesW(os.fspath(p), new or 0x80)
        return
    h = winshare.open_verified(os.fspath(p), expect=_expect(p), directory=None, follow=False, attributes=True)
    with winshare.held(h):
        attrs = winshare.info(h)["attributes"]
        new = (attrs | 0x2) if hidden else (attrs & ~0x2)
        if new != attrs:
            winshare.set_basic(h, attributes=new)


def set_times(fd: int, p: Any, atime_ns: int, mtime_ns: int, readonly: bool = False) -> None:
    """os.utime(p, ns=...) (and the read-only flag) of a file the caller holds open as `fd` - on a share through
    that very handle, never by name."""
    if not on_share(p):
        os.utime(p, ns=(atime_ns, mtime_ns))
        if readonly:
            import stat
            os.chmod(p, stat.S_IREAD)
        return
    import msvcrt
    h = msvcrt.get_osfhandle(fd)
    attrs = winshare.info(h)["attributes"]
    winshare.set_basic(h, atime_ns=atime_ns, mtime_ns=mtime_ns,
                       attributes=(attrs | winshare.FILE_ATTRIBUTE_READONLY) if readonly else None)
