"""Spec 049 (1.31.0): the Goose half of Admin > Settings > Updates works on Linux too.

- asset name per machine; check() records the release asset (name, size, digest) for this host;
- _extract_goose: SHA-256 must equal the release digest, the archive may only hold a plain `goose` file, and the
  binary must report the expected version;
- config/describe on Linux: the binary's folder (goose.binary) must be writable by the gateway account or the
  root-owned worker (scripts/install.sh) must be installed;
- start(): direct mode (writable folder) replaces the binary and marks workers for restart; worker mode writes
  the request file (VERSION, STAGE, SHA256, BINARY, LOG - never a command) for the fixed root-owned oneshot;
- poll(): finalizes and audits the outcome once the worker's log shows FINISHED / FAILED;
- the worker script and install.sh: fixed root-owned units, validated request, sha256 re-check on a root-owned copy,
  atomic rename, no eval.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

import pytest

from goose_web import gooseupdate as GU
from goose_web import updates as UP
from tests.test_team_profiles import env  # noqa: F401  (fixture)

POSIX = os.name != "nt"
REPO = Path(__file__).resolve().parent.parent
FULL = "a" * 40
SHA_GOOD = "b" * 64


# ------------------------------------------------------------------ helpers: build a release tarball in memory
def _tgz(members: list[tuple[str, bytes, str]], mode: int = 0o755) -> bytes:
    """members: (name, data, kind) with kind 'file' or 'sym'. Returns the .tar.gz bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = data.decode()
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _goose_bytes(version: str = "9.9.9") -> bytes:
    return f"#!/bin/sh\necho \"goose {version}\"\n".encode()


class _R:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


# ------------------------------------------------------------------ asset + check
def test_linux_asset_name_maps_known_machines_only():
    assert GU.linux_asset_name("x86_64") == "goose-x86_64-unknown-linux-gnu.tar.gz"
    assert GU.linux_asset_name("AMD64") == "goose-x86_64-unknown-linux-gnu.tar.gz"
    assert GU.linux_asset_name("aarch64") == "goose-aarch64-unknown-linux-gnu.tar.gz"
    assert GU.linux_asset_name("arm64") == "goose-aarch64-unknown-linux-gnu.tar.gz"
    assert GU.linux_asset_name("riscv64") == ""
    assert GU.linux_asset_name("") == ""


def test_check_records_the_release_asset_for_this_host(env, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GU, "IS_WINDOWS", False)
    monkeypatch.setattr(GU.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    payload = {"tag_name": "v1.65.0", "html_url": "https://github.com/aaif-goose/goose/releases/tag/v1.65.0",
               "published_at": "2026-12-17T00:00:00Z",
               "assets": [{"name": "goose-x86_64-unknown-linux-gnu.tar.gz", "size": 63649249,
                           "digest": "sha256:" + SHA_GOOD,
                           "browser_download_url": "https://github.com/x/y/releases/download/v1.65.0/goose.tar.gz"},
                          {"name": "goose-aarch64-unknown-linux-gnu.tar.gz", "size": 64637701,
                           "digest": "sha256:" + "c" * 64, "browser_download_url": "https://x/a"}]}

    class _Resp:
        status_code = 200

        def json(self):
            return payload

    monkeypatch.setattr("httpx.get", lambda *a, **k: _Resp())
    r = GU.check(s, force=True)
    assert r["latest"]["version"] == "1.65.0" and r["available"] is True
    assert r["asset"]["name"] == "goose-x86_64-unknown-linux-gnu.tar.gz"
    assert r["asset"]["digest"] == SHA_GOOD and r["asset"]["size"] == 63649249
    assert r["asset"]["url"].endswith("goose.tar.gz")


# ------------------------------------------------------------------ _extract_goose
def test_extract_goose_checks_sha256_and_version(tmp_path, monkeypatch):
    tgz = tmp_path / "a.tgz"
    tgz.write_bytes(_tgz([("./goose", _goose_bytes("9.9.9"), "file")]))
    sha = hashlib.sha256(tgz.read_bytes()).hexdigest()
    monkeypatch.setattr(GU.subprocess, "run", lambda *a, **k: _R(stdout="goose 9.9.9\n"))
    out = tmp_path / "out" / "goose"
    assert GU._extract_goose(tgz, out, sha, "9.9.9") == ""
    assert out.is_file()
    if POSIX:
        assert out.stat().st_mode & 0o111
    # wrong digest refused
    assert "SHA-256 mismatch" in GU._extract_goose(tgz, tmp_path / "x", "0" * 64, "9.9.9")
    # missing digest refused
    assert "no SHA-256 digest" in GU._extract_goose(tgz, tmp_path / "x", "", "9.9.9")
    # the binary reports another version: refused
    monkeypatch.setattr(GU.subprocess, "run", lambda *a, **k: _R(stdout="goose 9.9.8\n"))
    assert "not 9.9.9" in GU._extract_goose(tgz, tmp_path / "y", sha, "9.9.9")


def test_extract_goose_refuses_unsafe_or_odd_archives(tmp_path, monkeypatch):
    monkeypatch.setattr(GU.subprocess, "run", lambda *a, **k: _R(stdout="goose 9.9.9\n"))
    for members, want in (
            ([("../goose", _goose_bytes(), "file")], "unsafe entry"),
            ([("./goose", _goose_bytes(), "file"), ("goose", _goose_bytes(), "file")], "more than one"),
            ([("./readme.txt", b"hi", "file")], "no goose binary"),
            ([("./goose", b"../goose", "sym")], "no goose binary"),
    ):
        tgz = tmp_path / "t.tgz"
        tgz.write_bytes(_tgz(members))
        sha = hashlib.sha256(tgz.read_bytes()).hexdigest()
        msg = GU._extract_goose(tgz, tmp_path / "o" / "goose", sha, "9.9.9")
        assert want in msg, (members, msg)
        assert not (tmp_path / "o" / "goose").exists()


@pytest.mark.skipif(not POSIX, reason="runs a real shell script")
def test_extract_goose_really_runs_the_binary_on_posix(tmp_path):
    tgz = tmp_path / "a.tgz"
    tgz.write_bytes(_tgz([("./goose", _goose_bytes("9.9.9"), "file")]))
    sha = hashlib.sha256(tgz.read_bytes()).hexdigest()
    out = tmp_path / "goose"
    assert GU._extract_goose(tgz, out, sha, "9.9.9") == ""
    assert "reports 9.9.9, not 9.9.8" in GU._extract_goose(tgz, tmp_path / "b" / "goose", sha, "9.9.8")


# ------------------------------------------------------------------ config / describe on Linux
def test_linux_describe_needs_worker_or_writable_folder(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GU, "IS_WINDOWS", False)
    monkeypatch.setattr(UP, "IS_WINDOWS", False)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    s.data["goose"] = {**s.data.get("goose", {}), "binary": str(bindir / "goose")}
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    monkeypatch.setattr(GU, "_writable", lambda d: False)
    wc = {"installed": False, "binary": "", "repo": ""}
    monkeypatch.setattr(GU, "linux_worker_config", lambda: dict(wc))
    d = UP.describe(s)
    assert d["goose"]["supported"] is False
    assert "goose-update worker is not installed" in d["goose"]["reason"] and "install.sh" in d["goose"]["reason"]
    assert d["goose"]["programDir"] == str(bindir)
    # the worker is installed and pinned to this binary: supported
    wc.update(installed=True, binary=str(bindir / "goose"), repo="block/goose")
    d = UP.describe(s)
    assert d["goose"]["supported"] is True and d["goose"]["worker"] is True and d["goose"]["reason"] == ""
    assert d["goose"]["programDirWritable"] is True and d["goose"]["script"] == GU.LINUX_WORKER
    assert d["goose"]["repository"] == "block/goose"
    # the worker is installed but pinned to ANOTHER binary path: listed with that reason
    wc["binary"] = str(tmp_path / "elsewhere" / "goose")
    d = UP.describe(s)
    assert d["goose"]["supported"] is False and "pinned to" in d["goose"]["reason"]
    # a writable folder (a user-owned ~/.local/bin/goose): supported without the worker
    monkeypatch.setattr(GU, "_writable", lambda d: True)
    d = UP.describe(s)
    assert d["goose"]["supported"] is True and d["goose"]["reason"] == ""
    # a relative goose.binary: no file to replace, honest reason
    s.data["goose"]["binary"] = "goose"
    monkeypatch.setattr(GU, "_writable", lambda d: False)
    d = UP.describe(s)
    assert d["goose"]["supported"] is False and "not an absolute path" in d["goose"]["reason"]


# ------------------------------------------------------------------ start(): direct mode and worker mode
def _fake_check(version="9.9.9", available=True, current="1.64.0", digest=SHA_GOOD, url="https://x/goose.tgz"):
    return {"latest": {"version": version, "tag": "v" + version, "notes": "", "published": ""},
            "available": available, "current": current, "error": "",
            "asset": {"name": "goose-x86_64-unknown-linux-gnu.tar.gz", "size": 100, "digest": digest, "url": url}}


def _patch_linux(monkeypatch, *, writable: bool, worker: bool, pinned: str = "", repo: str = "block/goose"):
    monkeypatch.setattr(GU, "IS_WINDOWS", False)
    monkeypatch.setattr(GU, "linux_asset_name", lambda machine=None: "goose-x86_64-unknown-linux-gnu.tar.gz")
    monkeypatch.setattr(GU, "_writable", lambda d: writable)
    monkeypatch.setattr(GU, "linux_worker_config", lambda: {"installed": worker, "binary": pinned, "repo": repo})
    monkeypatch.setattr(GU.subprocess, "run", lambda *a, **k: _R(stdout="goose 9.9.9\n"))


def test_linux_start_direct_mode_replaces_the_binary_and_marks_workers(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    bindir = tmp_path / "bin"
    bindir.mkdir()
    binary = bindir / "goose"
    binary.write_text("#!/bin/sh\necho goose 1.64.0\n", encoding="utf-8")
    s.data["goose"] = {"binary": str(binary)}
    _patch_linux(monkeypatch, writable=True, worker=False)
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check())
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    tgz_bytes = _tgz([("./goose", _goose_bytes("9.9.9"), "file")])
    digest = hashlib.sha256(tgz_bytes).hexdigest()
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check(digest=digest))

    def fake_download(url, dest, max_bytes=None):
        dest.write_bytes(tgz_bytes)
        return ""

    monkeypatch.setattr(GU, "_download", fake_download)
    if not POSIX:
        pytest.skip("the version check runs the new binary: POSIX only")
    calls = []
    monkeypatch.setattr(GU, "on_started", lambda force, version: calls.append((force, version)) or 1)
    st = GU.start(s, version="9.9.9", by="admin", force=True)
    assert st["mode"] == "direct" and st["ok"] is True and st["reported"] is True
    assert binary.read_bytes() == _goose_bytes("9.9.9")
    assert calls == [(True, "9.9.9")]
    assert GU.status(s)["state"] == "done"
    assert GU.running(s) is False
    assert not list(Path(s.system_dir).glob("goose_update/stage-*"))    # staging folder removed
    log = Path(st["log"]).read_text(encoding="utf-8")
    assert "SHA-256 matches" in log and "FINISHED 9.9.9" in log


def test_linux_start_refusals_download_and_digest(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    bindir = tmp_path / "bin"
    bindir.mkdir()
    s.data["goose"] = {"binary": str(bindir / "goose")}
    _patch_linux(monkeypatch, writable=True, worker=False)
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    # the page's version is not the newest any more
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check(version="9.9.8"))
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "not the one this page showed" in str(e.value)
    # not newer
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check(available=False))
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "not newer" in str(e.value)
    # no digest on the asset: nothing is downloaded
    seen = []
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check(digest=""))
    monkeypatch.setattr(GU, "_download", lambda *a, **k: seen.append(a) or "")
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "SHA-256 digest" in str(e.value) and seen == []
    # digest mismatch: refused, binary untouched, state not running
    tgz_bytes = _tgz([("./goose", _goose_bytes("9.9.9"), "file")])
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check(digest="e" * 64))
    def _dl_ok(url, dest, max_bytes=None):
        dest.write_bytes(tgz_bytes)
        return ""
    monkeypatch.setattr(GU, "_download", _dl_ok)
    (bindir / "goose").write_text("old", encoding="utf-8")
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "SHA-256 mismatch" in str(e.value)
    assert (bindir / "goose").read_text(encoding="utf-8") == "old"
    assert GU.running(s) is False
    # download error
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check())
    monkeypatch.setattr(GU, "_download", lambda url, dest, max_bytes=None: "GitHub answered 502")
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "GitHub answered 502" in str(e.value)


def test_linux_start_worker_mode_writes_a_minimal_request(env, tmp_path, monkeypatch):
    """Worker mode (root-owned folder): the gateway does NOT download; the root worker does. The request names only
    the version and a log file under <system>/logs/goose-update-*.log - never a path, URL or hash."""
    s, db, pr, c = env
    bindir = tmp_path / "usrbin"
    bindir.mkdir()
    binary = bindir / "goose"
    s.data["goose"] = {"binary": str(binary)}
    _patch_linux(monkeypatch, writable=False, worker=True, pinned=str(binary.resolve()), repo="block/goose")
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check())
    dl = []
    monkeypatch.setattr(GU, "_download", lambda *a, **k: dl.append(a) or "")
    calls = []
    monkeypatch.setattr(GU, "on_started", lambda force, version: calls.append(version) or 0)
    st = GU.start(s, version="9.9.9", by="admin")
    assert st["mode"] == "worker" and st["reported"] is False
    assert dl == []                                          # nothing downloaded by the gateway account
    req = Path(s.system_dir) / GU.LINUX_REQUEST
    lines = dict(x.split("=", 1) for x in req.read_text(encoding="utf-8").splitlines())
    assert lines["VERSION"] == "9.9.9"
    assert lines["LOG"].startswith(str(Path(s.system_dir) / "logs" / "goose-update-"))
    assert set(lines) == {"VERSION", "LOG"}
    assert not list((Path(s.system_dir) / "goose_update").glob("stage-*"))   # nothing staged in worker mode
    assert GU.status(s)["state"] == "running" and GU.running(s) is True
    with pytest.raises(GU.GooseUpdateError):
        GU.start(s, version="9.9.9", by="admin")            # one at a time (still running: no FINISHED yet)
    assert calls == []                                      # not settled yet: workers are marked by poll
    # the worker finishes: FINISHED in the log, binary now reports the new version -> poll finalizes and audits once
    with open(lines["LOG"], "a", encoding="utf-8") as f:
        f.write("[10:00:01] Installed goose 9.9.9 at " + str(binary) + "\n[10:00:01] FINISHED 9.9.9\n")
    monkeypatch.setattr(GU, "_binary_version", lambda b: "9.9.9")
    monkeypatch.setattr(GU, "on_started", lambda force, version: calls.append(version) or 1)
    out = GU.poll(s, db)
    assert out == {"ok": True, "to": "9.9.9", "installed": "9.9.9"}
    assert db.one("SELECT * FROM audit WHERE action='update.goose.done'") is not None
    assert calls == ["9.9.9"]
    assert GU.poll(s, db) is None
    assert GU.status(s)["state"] == "done"
    assert not GU.running(s)


def test_linux_start_worker_pinned_to_another_binary_refuses(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    bindir = tmp_path / "usrbin"
    bindir.mkdir()
    s.data["goose"] = {"binary": str(bindir / "goose")}
    _patch_linux(monkeypatch, writable=False, worker=True, pinned=str(tmp_path / "other" / "goose"))
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    monkeypatch.setattr(GU, "check", lambda settings, force=False: _fake_check())
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin")
    assert "pinned to" in str(e.value)
    assert not (Path(s.system_dir) / GU.LINUX_REQUEST).exists()


def test_linux_poll_audits_a_failure_once(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    bindir = tmp_path / "usrbin"
    bindir.mkdir()
    s.data["goose"] = {"binary": str(bindir / "goose")}
    _patch_linux(monkeypatch, writable=False, worker=True)
    log = Path(s.system_dir) / "logs" / "goose-update-x.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("[10:00:00] Installing goose 9.9.9\n[10:00:00] FAILED: SHA-256 mismatch on the staged file\n",
                   encoding="utf-8")
    GU._write_state(s, {"startedAt": time.time(), "by": "admin", "from": "1.64.0", "to": "9.9.9", "force": False,
                        "log": str(log), "reported": False, "mode": "worker"})
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.64.0")
    out = GU.poll(s, db)
    assert out and out["ok"] is False
    assert db.one("SELECT * FROM audit WHERE action='update.goose.failed'") is not None
    assert GU.status(s)["state"] == "failed"
    assert GU.poll(s, db) is None


# ------------------------------------------------------------------ worker script + install.sh (text checks)
def test_goose_update_worker_is_fixed_root_owned_and_pinned():
    """The root-owned worker: a request can name only a version and a log file; the binary path and repository
    are pinned in the unit; the worker itself asks GitHub, checks the release's digest, and replaces atomically."""
    w = (REPO / "scripts" / "goose-update-worker.sh").read_text(encoding="utf-8")
    inst = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert w.startswith("#!/bin/bash")
    assert "eval " not in w                                             # never runs a command from the request
    assert 'rm -f -- "$REQ"' in w and w.index('rm -f -- "$REQ"') < w.index("VERSION=")  # request removed first
    assert 'VERSION=*) VERSION="${line#VERSION=}" ;;' in w
    assert 'LOG=*)     LOGF="${line#LOG=}" ;;' in w
    # the request cannot name a path, a URL or a hash: unknown keys are ignored and nothing reads them
    assert "STAGE=*)" not in w and "BINARY=*)" not in w and "SHA256=*)" not in w
    assert "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$" in w              # VERSION shape
    assert 'BINARY="${GOOSE_UPDATE_BINARY:-/usr/local/bin/goose}"' in w   # pinned, never from the request
    assert 'REPO="${GOOSE_UPDATE_REPO:-block/goose}"' in w
    assert 'basename -- "$BINARY")" = "goose"' in w                     # only a path ending in /goose
    assert "api.github.com/repos/$REPO/releases/latest" in w and "--proto '=https'" in w
    assert "curl -fsSL --max-time 60 --proto '=https' --proto-redir '=https' -H 'Accept: application/vnd.github+json'" in w
    assert 'url.startswith("https://github.com/")' in w                # the download URL must be on github.com
    assert "sha256sum" in w and 'if [ "$GOT" != "$DIGEST" ]' in w
    assert 'if [ "$TAG" != "v$VERSION" ]' in w
    assert 'if [ "$GOT_SIZE" != "$SIZE" ]' in w
    assert "tar -tvzf" in w and "./goose|goose)" in w                   # archive holds only its goose file (and ./)
    assert 'kind="${entry%% *}"' in w and 'case "$kind" in' in w and '*) fail "the archive holds a special entry' in w
    assert "unexpected directory" in w and 'if [ -L "$TMP/goose" ] || [ ! -f "$TMP/goose" ]' in w
    assert "install -o root -g root -m 0755" in w and "mv -f -- \"$NEW\" \"$BINARY\"" in w
    assert "FINISHED $VERSION" in w and "FAILED:" in w
    assert 'grep -qE' in w and "--version" in w
    # review round 1: the log path comes from the goose-owned folder - the worker takes a BASE NAME only and never
    # appends to / follows a file there; review round 2: the publish is bound to a no-follow directory handle
    # (O_DIRECTORY|O_NOFOLLOW open, unlink + O_CREAT|O_EXCL|O_NOFOLLOW with dir_fd)
    assert '>> "$LOG"' not in w and '> "$LOG"' not in w
    assert 'BASE="$(basename -- "$LOGF"' in w
    assert "^goose-update-[A-Za-z0-9][A-Za-z0-9._-]*\\.log$" in w and '"$BASE" != *".."*' in w
    assert 'LOG_DIR="$SYSTEM_DIR/logs"' in w and "LOG_BASE=" in w
    assert "os.O_DIRECTORY | os.O_NOFOLLOW" in w and "dir_fd=dfd" in w
    assert "os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW" in w
    assert 'os.unlink(name, dir_fd=dfd)' in w and 'os.open(name, flags, 0o644, dir_fd=dfd)' in w
    # review round 3: every ancestor is walked with O_NOFOLLOW|O_DIRECTORY (a symlinked profiles/_system is refused)
    assert 'for part in parts:' in w and 'os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)' in w
    assert 'if d.startswith("/") and ".." not in parts and parts:' in w
    # review round 3 (finding 1): the pinned repo and binary come only from the operator flags / fixed defaults -
    # never from config.yaml (which the service account owns)
    assert 'GOOSE_UPDATE_BINARY="${GOOSE_UPDATE_BINARY_FLAG:-/usr/local/bin/goose}"' in inst
    assert 'GOOSE_UPDATE_REPO="${GOOSE_UPDATE_REPO_FLAG:-block/goose}"' in inst
    gsec = inst[inst.index("goose-update worker\n# Spec 049"):inst.index("say \"Goose update worker:")]
    assert "load_settings" not in gsec and "GOOSE_WEB_CONFIG" not in gsec and '"$PY"' not in gsec
    # root unit pins the path + repo from install.sh; the service runs as root (no User= line)
    assert "goose-update-worker.sh" in inst and "/usr/local/lib/goose-web/goose-update-worker.sh" in inst
    assert "goose-web-goose-update.service" in inst and "goose-web-goose-update.path" in inst
    assert "PathExists=$SYS_DIR_FOR_UNITS/update/goose-request.json" in inst
    svc = inst[inst.index("goose-web-goose-update.service <<EOF"):inst.index("goose-web-goose-update.path <<EOF")]
    assert "User=" not in svc and "ExecStart=$GOOSE_UPDATE_WORKER" in svc
    assert "Environment=GOOSE_UPDATE_BINARY=$GOOSE_UPDATE_BINARY" in svc
    assert "Environment=GOOSE_UPDATE_REPO=$GOOSE_UPDATE_REPO" in svc
    assert "install -m 0755 -o root -g root" in inst
    # review round 4 (new loop), finding 1: a re-run updates the service-user-owned clone AS the service user - root
    # never tells git to trust that clone (its hooks/config would run as root)
    code = "\n".join(x for x in inst.splitlines() if not x.lstrip().startswith("#"))   # commands, not comments
    assert "safe.directory" not in code and "-c safe.directory" not in code
    assert 'git_user() { run_as_user env GIT_TERMINAL_PROMPT=0 git -C "$DIR" "$@"; }' in inst
    assert "git_user fetch --tags --prune origin" in inst and "git_user merge --ff-only '@{u}'" in inst
    # review round 5 (new loop), finding 1: the venv/pip steps run as the service user too - root never executes the
    # service-account-owned interpreter or installs from the service-account-owned tree
    assert 'run_as_user "$PY" -m pip install --require-hashes -r "$DIR/requirements.lock"' in inst
    assert 'run_as_user "$PY" -m pip install --no-deps -e "$DIR"' in inst
    assert 'run_as_user python3 -m venv "$VENV"' in inst
    assert 'chown -R "$USER_NAME:$USER_NAME" "$DIR" || die "chown failed"' in inst
    # no line runs the venv's python as root (every "$PY" line is wrapped in run_as_user / capture run_as_user)
    for line in code.splitlines():
        if '"$PY"' in line and "pip install" in line or ('-m venv' in line and "venv" in line and "$VENV" in line):
            assert "run_as_user" in line, line
    # review round 6 (new loop), finding 1: root-executed files (workers, unit template) are installed only from a
    # root-trusted copy (trusted_copy: the root-owned folder install.sh ran from, else the repo fetched by root),
    # never from the service-account-owned clone at $DIR
    assert "trusted_copy()" in inst and 'TRUSTED_SRC="$TP_ROOT/$name"' in inst
    assert 'if trusted_copy upgrade-worker.sh; then' in inst
    assert 'if trusted_copy goose-update-worker.sh; then' in inst
    assert 'if ! trusted_copy goose-web.service; then' in inst
    assert 'trusted_copy' not in inst.replace("trusted_copy()", "").replace("if trusted_copy ", "").replace('if ! trusted_copy ', "") \
        .replace("# trusted_copy NAME sets TRUSTED_SRC", "").replace("# trusted_copy: ", "")
    assert 'install -m 0755 -o root -g root "$DIR/scripts/' not in inst
    assert 'install -m 0755 -o root -g root "$SCRIPT_DIR/' not in inst
    # review round 7 (new loop): the script refuses to run from anything the service account can write; the accepted
    # file is copied into the root-only temp folder; symlinked components are rejected; the fetched commit is the
    # default-branch tip (the clone's commit only when it is an ancestor of that tip)
    assert "self_is_untrusted()" in inst and "service_can_write()" in inst
    assert 'die "refusing to run: ${BASH_SOURCE[0]} (or a folder above it) is writable by the service account' in inst
    assert 'cp -f -- "$f" "$TP_ROOT/$name"' in inst and "[ -L \"$g\" ] && linked=1" in inst
    assert 'git -C "$TP_ROOT/repo" fetch -q "$REPO_URL" HEAD' in inst
    assert 'git -C "$TP_ROOT/repo" archive --format=tar "$tip" scripts' in inst
    # review round 8 (new loop): nothing about the trusted revision comes from the goose-owned clone
    assert "merge-base" not in inst and 'rev-parse FETCH_HEAD' in inst
    assert 'run_as_user git -C "$DIR" rev-parse HEAD' not in inst


def test_linux_worker_config_reads_the_pinned_unit(tmp_path, monkeypatch):
    unit = tmp_path / "svc"
    unit.write_text("[Service]\nEnvironment=GOOSE_WEB_CONFIG=/x/config.yaml\n"
                    "Environment=GOOSE_UPDATE_BINARY=/usr/local/bin/goose\n"
                    "Environment=GOOSE_UPDATE_REPO=block/goose\nExecStart=/usr/local/lib/goose-web/goose-update-worker.sh\n",
                    encoding="utf-8")
    worker = tmp_path / "w.sh"
    worker.write_text("#!/bin/bash\n", encoding="utf-8")
    monkeypatch.setattr(GU, "LINUX_WORKER", str(worker))
    monkeypatch.setattr(GU, "LINUX_PATH_UNIT", str(tmp_path / "p.path"))
    monkeypatch.setattr(GU, "LINUX_SERVICE_UNIT", str(unit))
    assert GU.linux_worker_config()["installed"] is False            # no .path unit yet
    (tmp_path / "p.path").write_text("[Path]\n", encoding="utf-8")
    if not __import__("os").path.isdir("/run/systemd/system"):
        pytest.skip("systemd is not running here")
    c = GU.linux_worker_config()
    assert c == {"installed": True, "binary": "/usr/local/bin/goose", "repo": "block/goose"}


def test_updates_module_no_longer_has_the_linux_refusal():
    assert not hasattr(UP, "GOOSE_LINUX_REASON")
    src = (REPO / "goose_web" / "updates.py").read_text(encoding="utf-8")
    assert "GOOSE_LINUX_REASON" not in src and "Windows only" not in src
    js = (REPO / "goose_web" / "static" / "js" / "views" / "updates.js").read_text(encoding="utf-8")
    assert "goose.exe when" not in js and "new goose.exe" not in js
    assert "goose-update worker" in js
