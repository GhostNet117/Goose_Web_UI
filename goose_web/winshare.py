"""Handle-based operations on network shares (Windows) - spec 051 hardening of security finding R6-3 (CWE-367).

The share check (policy._real_unc: the path resolved, on the server and share it names) and the operation itself used
to be two opens BY NAME, so a DFS referral or a redirect that the share's server sent for the second open could have
taken the operation to another place than the one that was checked. Here an item is opened ONCE, the open handle is
verified to be where it must be (expect(final_path(handle)): typically on the checked server and share, at the path
the check resolved), and every later step - reading it, listing it, creating, renaming or deleting inside it - acts on
that handle, never on the name again. A child created inside a verified folder is verified as well, and removed
through its own handle when the share put it anywhere else.

Windows only: elsewhere every function that touches a handle raises NotImplementedError (a share mounted on Linux is
a local path; its handling is unchanged). Blocking: call in a worker thread, never on the event loop.
"""
from __future__ import annotations

import contextlib
import os
import string
import struct
import sys
from types import SimpleNamespace
from typing import Any, Callable, Iterator

IS_WINDOWS = sys.platform == "win32"

GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
DELETE, SYNCHRONIZE = 0x00010000, 0x00100000
FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES = 0x0001, 0x0080, 0x0100
FILE_ATTRIBUTE_READONLY = 0x1
FILE_SHARE_ALL = 0x1 | 0x2 | 0x4          # read, write, delete: a team's share is never locked against its own team
FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_DIRECTORY = 0x2, 0x10
FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT = 0x80, 0x400
IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK = 0xA0000003, 0xA000000C

_OPEN_EXISTING = 3
_FLAG_BACKUP_SEMANTICS, _FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
_FILE_OPEN, _FILE_CREATE = 1, 2                                   # NtCreateFile dispositions
_FILE_DIRECTORY_FILE, _FILE_NON_DIRECTORY_FILE = 0x1, 0x40
_FILE_SYNCHRONOUS_IO_NONALERT, _FILE_OPEN_REPARSE_POINT = 0x20, 0x00200000
_OBJ_CASE_INSENSITIVE = 0x40
_STATUS_FILE_IS_A_DIRECTORY, _STATUS_NOT_A_DIRECTORY = 0xC00000BA, 0xC0000103
_FileBasicInfo, _FileStandardInfo, _FileRenameInfo, _FileDispositionInfo = 0, 1, 3, 4
_FileIdBothDirectoryInfo, _FileIdBothDirectoryRestartInfo, _FileDispositionInfoEx = 10, 11, 21
_ERROR_FILE_NOT_FOUND, _ERROR_NO_MORE_FILES = 2, 18

# FILE_ID_BOTH_DIR_INFO up to its FileName (offset 104): NextEntryOffset, FileIndex, CreationTime, LastAccessTime,
# LastWriteTime, ChangeTime, EndOfFile, AllocationSize, FileAttributes, FileNameLength, EaSize (the reparse tag when
# FILE_ATTRIBUTE_REPARSE_POINT is set), ShortNameLength, ShortName, FileId
_DIR = struct.Struct("<IIqqqqqqIIIb1x24s2xQ")
_EPOCH = 116444736000000000                  # 1601-01-01 to 1970-01-01 in 100 ns
_BUF_WORDS = 8192                            # 64 KiB, 8-byte aligned (c_ulonglong)
_NAME_BYTES = 510                            # 255 UTF-16 units: the longest name NTFS and SMB allow
_LIST_SLACK = 4096                           # entries read beyond a limit ('.', '..', names left out) before giving up
_LIST_MAX = 2_000_000                        # entries one unlimited listing reads at most

_DEVICE_NAMES = frozenset({"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
                           *(f"COM{c}" for c in "0123456789\u00b9\u00b2\u00b3"),
                           *(f"LPT{c}" for c in "0123456789\u00b9\u00b2\u00b3")})
_API: Any = None


class SentElsewhere(PermissionError):
    """The open (or the new item) is not where it must be: the share's server sent it to another place - told apart
    from the file system's own access denied (a plain PermissionError)."""


def _api() -> Any:
    global _API
    if _API is None:
        if not IS_WINDOWS:
            raise NotImplementedError("winshare is for Windows; a share mounted elsewhere is a local path")
        import ctypes
        import msvcrt
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        nt = ctypes.WinDLL("ntdll")
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                  wintypes.DWORD, wintypes.HANDLE]
        k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        k.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        k.GetFileInformationByHandleEx.restype = wintypes.BOOL
        k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        k.SetFileInformationByHandle.restype = wintypes.BOOL
        k.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        k.CloseHandle.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]

        class UNICODE_STRING(ctypes.Structure):
            _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]

        class OBJECT_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                        ("ObjectName", ctypes.POINTER(UNICODE_STRING)), ("Attributes", wintypes.ULONG),
                        ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]

        class IO_STATUS_BLOCK(ctypes.Structure):
            _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]

        nt.NtCreateFile.restype = ctypes.c_long
        nt.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(OBJECT_ATTRIBUTES),
                                    ctypes.POINTER(IO_STATUS_BLOCK), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
                                    wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
        nt.RtlNtStatusToDosError.restype = wintypes.ULONG
        nt.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
        nt.NtQueryInformationFile.restype = ctypes.c_long
        nt.NtQueryInformationFile.argtypes = [wintypes.HANDLE, ctypes.POINTER(IO_STATUS_BLOCK), ctypes.c_void_p,
                                              wintypes.ULONG, ctypes.c_int]
        _API = SimpleNamespace(ctypes=ctypes, msvcrt=msvcrt, wintypes=wintypes, k=k, nt=nt,
                               invalid=wintypes.HANDLE(-1).value, UNICODE_STRING=UNICODE_STRING,
                               OBJECT_ATTRIBUTES=OBJECT_ATTRIBUTES, IO_STATUS_BLOCK=IO_STATUS_BLOCK)
    return _API


# ---------------------------------------------------------------------------------------------- pure rules
def plain_final(p: str) -> str:
    """GetFinalPathNameByHandleW's answer in the usual spelling: \\\\?\\UNC\\server\\share -> \\\\server\\share,
    \\\\?\\C:\\ -> C:\\ (an ASCII drive letter only). Any other \\\\?\\ form (a volume GUID, GLOBALROOT, a letter that is
    not ASCII) is returned as it is, so a caller's check for a server and share, or for a folder, fails safe."""
    if p[:8].upper() == "\\\\?\\UNC\\":
        return "\\\\" + p[8:]
    if p[:4] == "\\\\?\\" and len(p) >= 7 and p[4] in string.ascii_letters and p[5:7] == ":\\":
        return p[4:]
    return p


def one_part(name: Any, *, new: bool) -> str:
    """`name` as ONE path part, else ValueError: never empty, '.' or '..', never a separator, NUL or colon (a colon
    names an alternate data stream - ':x' would be a stream of the folder itself), at most 255 UTF-16 units. A NEW
    name also keeps the Win32 rules NtCreateFile does not apply by itself - no trailing dot or space, no control
    character or wildcard, no device name - so everything Goose Web creates stays reachable from Explorer."""
    if not isinstance(name, str) or not name or name in (".", "..") or any(c in name for c in "\\/:\x00"):
        raise ValueError(f"not one name: {name!r}"[:300])
    if len(name.encode("utf-16-le", "surrogatepass")) > _NAME_BYTES:
        raise ValueError("the name is too long")
    if new:
        if name[-1] in ". " or any(ord(c) < 32 or c in '<>"|?*' for c in name):
            raise ValueError(f"not a name Windows can use: {name!r}"[:300])
        if name.split(".", 1)[0].rstrip(" ").upper() in _DEVICE_NAMES:
            raise ValueError(f"a device name: {name!r}")
    return name


def same_place(a: str, b: str) -> bool:
    """Two final paths of the same place (case-folded, a trailing separator ignored)."""
    return os.path.normcase(a.rstrip("\\/")) == os.path.normcase(b.rstrip("\\/"))


def _ns(ft: int) -> int:
    return (ft - _EPOCH) * 100


def _check_path(path: Any) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("not a path")
    return path


def _access(directory: bool | None, write: bool, delete: bool, attributes: bool = False,
            listable: bool = False) -> int:
    """directory None: either kind - no data access, only what is asked for (delete, attributes; `listable`: list a
    folder's entries - the same right as reading a file's data)."""
    if directory is not False and write:
        raise ValueError("a folder is written to through create_child")
    a = FILE_READ_ATTRIBUTES | SYNCHRONIZE
    if directory is True or listable:
        a |= FILE_LIST_DIRECTORY
    elif directory is False:
        a |= GENERIC_READ
    if write:
        a |= GENERIC_WRITE
    if delete:
        a |= DELETE
    if attributes:
        a |= FILE_WRITE_ATTRIBUTES
    return a


# ---------------------------------------------------------------------------------------------- handles
def close(h: int) -> None:
    _api().k.CloseHandle(h)


@contextlib.contextmanager
def held(h: int) -> Iterator[int]:
    """The handle, closed when the block ends."""
    try:
        yield h
    finally:
        close(h)


def fd_of(h: int, readonly: bool = True) -> int:
    """A file descriptor that owns the handle from now on (os.close or the file object closes it); not inherited by
    child processes. On failure the handle is closed."""
    a = _api()
    flags = (os.O_RDONLY if readonly else os.O_RDWR) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
    try:
        return a.msvcrt.open_osfhandle(h, flags)
    except BaseException:
        close(h)
        raise


def final_path(h: int) -> str:
    """Where the open item really is - as the file system, or the share's server, resolved THIS open (plain_final)."""
    a = _api()
    n = 1024
    while True:
        buf = a.ctypes.create_unicode_buffer(n)
        r = a.k.GetFinalPathNameByHandleW(h, buf, n, 0)       # 0: normalised, with a drive letter or UNC
        if not r:
            raise a.ctypes.WinError(a.ctypes.get_last_error())
        if r < n:
            return plain_final(buf.value)
        if r > 70000:
            raise OSError("the path of the open item is too long")
        n = r + 1


_FileNetworkPhysicalNameInformation = 49
_NOT_NETWORK = (0xC000000D, 0xC0000003, 0xC00000BB, 0xC0000010)   # invalid parameter / info class, not supported


def physical_path(h: int) -> str | None:
    """Where the open item PHYSICALLY is on the network (NtQueryInformationFile FileNetworkPhysicalNameInformation):
    for an item reached through a DFS namespace the target's \\\\server\\share\\..., which GetFinalPathNameByHandleW may
    give as the namespace path (security loop 2). None for a local item (the query is not supported there)."""
    a = _api()
    buf = (a.ctypes.c_ulonglong * 8200)()            # 64 KiB + room: the longest name with its 4-byte length
    iosb = a.IO_STATUS_BLOCK()
    status = a.nt.NtQueryInformationFile(h, a.ctypes.byref(iosb), buf, a.ctypes.sizeof(buf),
                                         _FileNetworkPhysicalNameInformation)
    if status < 0:
        if (status & 0xFFFFFFFF) in _NOT_NETWORK:
            return None
        _raise_status(status)
    mv = memoryview(buf).cast("B")
    n = int.from_bytes(mv[:4], "little")
    if n == 0 or n % 2 or 4 + n > min(iosb.Information or 0, a.ctypes.sizeof(buf)):
        raise OSError("malformed physical name")
    return _unc_of_physical(bytes(mv[4:4 + n]).decode("utf-16-le", "surrogatepass"))


_FileRemoteProtocolInformation = 55
_WNNC_NET_SMB, _SMB2_SHARE_CAP_DFS = 0x00020000, 0x8


def share_is_dfs(h: int) -> bool | None:
    """Whether the open item's SMB share is part of a DFS namespace - its server reports SMB2_SHARE_CAP_DFS, so links
    in it may refer to any server (FileRemoteProtocolInformation, ProtocolSpecific.Smb2.Share.Capabilities). None for
    a local item, or when the share's SMB 2/3 details are not given (another protocol, SMB 1)."""
    a = _api()
    buf = (a.ctypes.c_ulonglong * 32)()                          # 256 bytes; the structure is 116 (version 4)
    iosb = a.IO_STATUS_BLOCK()
    status = a.nt.NtQueryInformationFile(h, a.ctypes.byref(iosb), buf, a.ctypes.sizeof(buf),
                                         _FileRemoteProtocolInformation)
    if status < 0:
        if (status & 0xFFFFFFFF) in _NOT_NETWORK:
            return None
        _raise_status(status)
    mv = memoryview(buf).cast("B")
    version, size, protocol = struct.unpack_from("<HHI", mv, 0)
    if protocol != _WNNC_NET_SMB or version < 2 or size < 64 or min(iosb.Information or 0, len(mv)) < 64:
        return None
    return bool(struct.unpack_from("<I", mv, 56)[0] & _SMB2_SHARE_CAP_DFS)   # Smb2.Share.Capabilities


def _unc_of_physical(name: str) -> str:
    """The physical name in the usual spelling: the redirector gives it NT-style with ONE leading backslash
    (\\server\\share\\... as \\192.0.2.150\\share, measured on SMB 3.1.1) - made \\\\server\\share\\...;
    \\\\?\\UNC\\ forms as plain_final."""
    if name.startswith("\\") and not name.startswith("\\\\"):
        return "\\" + name
    return plain_final(name)


def _placed(h: int, where: str, expect: Callable[[str], bool] | None) -> bool:
    """The handle passes `expect` both where it is (`where`, its final path) and - an item on the network - where it
    physically is (physical_path: a DFS referral's target); a network item whose physical place cannot be told
    fails."""
    if expect is not None and expect(where) is not True:
        return False
    if not where.startswith("\\\\"):
        return True
    phys = physical_path(h)
    if not phys or not phys.startswith("\\\\"):
        return False
    if expect is not None:
        return expect(phys) is True
    return [x.lower() for x in phys[2:].split("\\")[:2]] == [x.lower() for x in where[2:].split("\\")[:2]]


def _get(h: int, cls: int, words: int) -> memoryview:
    a = _api()
    buf = (a.ctypes.c_ulonglong * words)()
    if not a.k.GetFileInformationByHandleEx(h, cls, buf, a.ctypes.sizeof(buf)):
        raise a.ctypes.WinError(a.ctypes.get_last_error())
    return memoryview(buf).cast("B")


def info(h: int) -> dict:
    """What the handle is: {is_dir, is_reparse, size, mtime_ns, ctime_ns (creation), atime_ns, attributes, nlink,
    delete_pending} (FileBasicInfo + FileStandardInfo)."""
    ctime, atime, mtime, _change, attrs = struct.unpack_from("<qqqqI", _get(h, _FileBasicInfo, 5))
    _alloc, size, nlink, pending, isdir = struct.unpack_from("<qqIBB", _get(h, _FileStandardInfo, 3))
    return {"is_dir": bool(isdir), "is_reparse": bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT), "size": size,
            "mtime_ns": _ns(mtime), "ctime_ns": _ns(ctime), "atime_ns": _ns(atime), "attributes": attrs,
            "nlink": nlink, "delete_pending": bool(pending)}


def _verified(h: int, expect: Callable[[str], bool] | None, directory: bool | None) -> int:
    """The handle, once it is where `expect` wants it (exactly True) and of the kind asked for (None: either);
    closed otherwise."""
    try:
        if expect is not None and not _placed(h, final_path(h), expect):
            raise SentElsewhere("the share sent this to another place")
        if directory is None:
            return h
        isdir = info(h)["is_dir"]
        if directory and not isdir:
            raise NotADirectoryError("not a folder")
        if isdir and not directory:
            raise IsADirectoryError("a folder")
        return h
    except BaseException:
        close(h)
        raise


def open_verified(path: str, *, expect: Callable[[str], bool], directory: bool | None = False, write: bool = False,
                  delete: bool = False, follow: bool = True, attributes: bool = False,
                  share: int = FILE_SHARE_ALL, listable: bool = False) -> int:
    """Open an existing item ONCE (shared for reading, writing and deleting unless `share` says less, so the team is
    never locked out) and return its handle - only when expect(final_path) is True (else SentElsewhere) and it is a
    folder exactly when `directory` (else NotADirectoryError / IsADirectoryError; None: either kind, opened without
    data access). `follow`=False opens a link itself. `write` adds write access (files only), `delete` delete
    access, `attributes` the right to change attributes and times (set_basic)."""
    a = _api()
    path = _check_path(path)
    flags = _FLAG_BACKUP_SEMANTICS | (0 if follow else _FLAG_OPEN_REPARSE_POINT)   # backup semantics: folders too
    h = a.k.CreateFileW(path, _access(directory, write, delete, attributes, listable), share, None, _OPEN_EXISTING,
                        flags, None)
    if h is None or h == a.invalid:
        raise a.ctypes.WinError(a.ctypes.get_last_error())
    return _verified(h, expect, directory)


def _raise_status(status: int) -> None:
    a = _api()
    code = status & 0xFFFFFFFF
    if code == _STATUS_FILE_IS_A_DIRECTORY:
        raise IsADirectoryError("a folder")
    if code == _STATUS_NOT_A_DIRECTORY:
        raise NotADirectoryError("not a folder")
    raise a.ctypes.WinError(a.nt.RtlNtStatusToDosError(status))


def _nt_open(parent_h: int, name: str, access: int, disposition: int, options: int, attributes: int = 0) -> int:
    """NtCreateFile of `name` RELATIVE to the open folder `parent_h` - on the parent's own connection, never a
    second resolution of the parent's path."""
    a = _api()
    raw = name.encode("utf-16-le", "surrogatepass")
    nbuf = a.ctypes.create_string_buffer(raw, len(raw) + 2)
    us = a.UNICODE_STRING(len(raw), len(raw) + 2, a.ctypes.addressof(nbuf))
    oa = a.OBJECT_ATTRIBUTES(a.ctypes.sizeof(a.OBJECT_ATTRIBUTES), parent_h, a.ctypes.pointer(us),
                             _OBJ_CASE_INSENSITIVE, None, None)
    iosb = a.IO_STATUS_BLOCK()
    out = a.wintypes.HANDLE()
    status = a.nt.NtCreateFile(a.ctypes.byref(out), access, a.ctypes.byref(oa), a.ctypes.byref(iosb), None,
                               attributes, FILE_SHARE_ALL, disposition, options, None, 0)
    if status < 0:
        _raise_status(status)
    return out.value


def open_child(parent_h: int, name: str, *, expect: Callable[[str], bool], directory: bool | None = False,
               write: bool = False, delete: bool = False, follow: bool = True, attributes: bool = False,
               listable: bool = False) -> int:
    """Open the EXISTING item `name` inside the open folder `parent_h` (one name, see one_part) - verified like
    open_verified (directory None: either kind)."""
    name = one_part(name, new=False)
    kind = {True: _FILE_DIRECTORY_FILE, False: _FILE_NON_DIRECTORY_FILE, None: 0}[directory]
    options = _FILE_SYNCHRONOUS_IO_NONALERT | kind | (0 if follow else _FILE_OPEN_REPARSE_POINT)
    h = _nt_open(parent_h, name, _access(directory, write, delete, attributes, listable), _FILE_OPEN, options)
    return _verified(h, expect, directory)


def create_child(parent_h: int, name: str, *, directory: bool = False, hidden: bool = False,
                 expect: Callable[[str], bool] | None = None) -> int:
    """Create the NEW item `name` inside the open folder `parent_h` - never opening or replacing an existing one
    (FileExistsError) - hidden from the start when `hidden` (a partial upload), and return its handle (a file: read,
    write and delete access; a folder: list and delete). The new item must be in the parent itself (its final path's
    folder is the parent's final path) and pass `expect`; otherwise it is removed through its own handle and
    PermissionError is raised: the share sent it to another place."""
    name = one_part(name, new=True)
    parent = final_path(parent_h)
    if directory:
        access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
        options = _FILE_DIRECTORY_FILE | _FILE_SYNCHRONOUS_IO_NONALERT
    else:
        access = GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
        options = _FILE_NON_DIRECTORY_FILE | _FILE_SYNCHRONOUS_IO_NONALERT
    attributes = FILE_ATTRIBUTE_HIDDEN if hidden else FILE_ATTRIBUTE_NORMAL
    h = _nt_open(parent_h, name, access, _FILE_CREATE, options, attributes)
    try:
        where = final_path(h)
        ok = same_place(os.path.dirname(where), parent) and _placed(h, where, expect)
    except BaseException:
        # loop 2 round 2: the new item could not even be checked - it is not left behind
        with contextlib.suppress(OSError):
            delete(h)
        close(h)
        raise
    if not ok:
        with contextlib.suppress(OSError):
            delete(h)         # the refusal stands either way
        close(h)
        raise SentElsewhere("the share sent this to another place; nothing was done")
    return h


def _query(h: int, cls: int, buf: Any, size: int) -> int:
    """One GetFileInformationByHandleEx call: 0, or the Windows error code (a module-level name, so a test can count
    or fake the buffer fills)."""
    a = _api()
    if a.k.GetFileInformationByHandleEx(h, cls, buf, size):
        return 0
    return a.ctypes.get_last_error() or 1


def list_dir(h: int, limit: int | None = None) -> list[dict]:
    """The entries of the open folder `h` ('.' and '..' left out), read through the handle - at most `limit` (the rest
    is not read): {name, is_dir, is_reparse, reparse_tag, size, mtime_ns, ctime_ns (creation), atime_ns, attributes,
    file_id}. A malformed answer (an entry past the buffer, an odd or empty name, a separator or NUL in a name) raises
    OSError - nothing outside the buffer is ever read."""
    a = _api()
    buf = (a.ctypes.c_ulonglong * _BUF_WORDS)()
    size = a.ctypes.sizeof(buf)
    out: list[dict] = []
    cls = _FileIdBothDirectoryRestartInfo
    # loop 2 round 5 (CWE-835): every entry read counts - '.', '..' and names left out too - so a server that never
    # ends a listing cannot keep this (and a delete walking it) going
    read, cap = 0, (limit + _LIST_SLACK) if limit is not None else _LIST_MAX
    while limit is None or len(out) < limit:
        a.ctypes.memset(buf, 0, size)
        err = _query(h, cls, buf, size)
        if err:
            if err == _ERROR_NO_MORE_FILES or (err == _ERROR_FILE_NOT_FOUND and cls == _FileIdBothDirectoryRestartInfo):
                break
            raise a.ctypes.WinError(err)
        cls = _FileIdBothDirectoryInfo
        mv = memoryview(buf).cast("B")
        off = 0
        while True:
            read += 1
            if read > cap:
                raise OSError("the folder listing does not end")
            if off + _DIR.size > size:
                raise OSError("malformed folder listing (an entry past the end)")
            (nxt, _index, ctime, atime, mtime, _change, eof, _alloc, attrs, nlen, ea, _sl, _sn,
             fid) = _DIR.unpack_from(mv, off)
            end = off + _DIR.size + nlen
            if nlen == 0 or nlen % 2 or end > size or (nxt and (nxt < _DIR.size + nlen or off + nxt > size)):
                raise OSError("malformed folder listing")
            name = bytes(mv[off + _DIR.size:end]).decode("utf-16-le", "surrogatepass")
            if name not in (".", "..") and ":" not in name:
                # loop 2 round 3 (CWE-41): a name with a colon is left out - on Windows it is no file name (a stream,
                # or 'X:' a drive that a join would turn the share path into); nothing can address it safely
                if any(c in name for c in "\\/\x00"):
                    raise OSError("malformed folder listing (a separator in a name)")
                reparse = bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
                out.append({"name": name, "is_dir": bool(attrs & FILE_ATTRIBUTE_DIRECTORY), "is_reparse": reparse,
                            "reparse_tag": ea if reparse else 0, "size": eof, "mtime_ns": _ns(mtime),
                            "ctime_ns": _ns(ctime), "atime_ns": _ns(atime), "attributes": attrs, "file_id": fid})
                if limit is not None and len(out) >= limit:
                    break
            if not nxt:
                break
            off += nxt
    return out


def rename(h: int, target: str) -> None:
    """Rename the held item to `target`, a FULL path (SMB takes no relative rename - MS-FSCC: RootDirectory is 0
    on the network), never replacing anything (FileRenameInfo). The name is sized in UTF-16 units."""
    a = _api()
    raw = _check_path(target).encode("utf-16-le", "surrogatepass")

    class _Rename(a.ctypes.Structure):
        _fields_ = [("flags", a.wintypes.DWORD), ("root", a.wintypes.HANDLE), ("length", a.wintypes.DWORD),
                    ("name", a.ctypes.c_byte * (len(raw) + 2))]
    rinfo = _Rename(0, None, len(raw))
    a.ctypes.memmove(a.ctypes.addressof(rinfo) + _Rename.name.offset, raw, len(raw))
    if not a.k.SetFileInformationByHandle(h, _FileRenameInfo, a.ctypes.byref(rinfo), a.ctypes.sizeof(rinfo)):
        raise a.ctypes.WinError(a.ctypes.get_last_error())


def set_basic(h: int, *, attributes: int | None = None, atime_ns: int | None = None,
              mtime_ns: int | None = None) -> None:
    """Change the held item's attributes and/or access and modification times (FileBasicInfo; what is None stays as
    it is). The handle needs the right to change attributes (open_verified attributes=True, or a file of
    create_child)."""
    a = _api()

    def ft(ns: int | None) -> int:
        return 0 if ns is None else ns // 100 + _EPOCH               # 0: not changed
    buf = (a.ctypes.c_ulonglong * 5)()
    struct.pack_into("<qqqqI", memoryview(buf).cast("B"), 0, 0, ft(atime_ns), ft(mtime_ns), 0,
                     0 if attributes is None else (attributes or FILE_ATTRIBUTE_NORMAL))
    if not a.k.SetFileInformationByHandle(h, _FileBasicInfo, buf, a.ctypes.sizeof(buf)):
        raise a.ctypes.WinError(a.ctypes.get_last_error())


def delete(h: int) -> None:
    """Delete the held item (opened with delete access; a read-only file too; a link itself, never what it leads to)."""
    a = _api()
    for flags in (0x13, 0x11):     # FileDispositionInfoEx: DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
        v = a.wintypes.DWORD(flags)
        if a.k.SetFileInformationByHandle(h, _FileDispositionInfoEx, a.ctypes.byref(v), a.ctypes.sizeof(v)):
            return
    one = a.ctypes.c_ubyte(1)      # FileDispositionInfo (older Windows, SMB servers without the Ex class)
    if not a.k.SetFileInformationByHandle(h, _FileDispositionInfo, a.ctypes.byref(one), 1):
        raise a.ctypes.WinError(a.ctypes.get_last_error())
