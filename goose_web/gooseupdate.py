r"""Update the goose binary from the browser (spec 046 C).

Goose Web runs on a Goose (`goose.exe`, `goose serve` / ACP). Until 1.30 the Updates page only updated Goose Web
itself: an administrator had to remember that the other half of the stack had its own, monthly, path. This module
gives the page the second half, without inventing a second mechanism: it runs the box's own monthly install path -
the same script the scheduled task `\\Claude\\Assistant\\AIBox_GooseInstall` runs (Assistant spec 049) - and reports
what that script says.

Two rules keep it honest:

  * The newest version comes from the same place the monthly run reads (the published `goose` release), never from
    something typed in the browser.
  * The path has a precondition on this box: `C:\Goose` must be writable by the account that installs Goose (the ACL
    fix in Assistant's "Runbook - after a Goose upgrade", P16). When it is not, the page says exactly that and
    starts nothing - a half-run that replaces some files and not others is worse than no run.

Replacing goose.exe under running workers changes the binary a live process already loaded; the workers are drained
or restarted with the gateway, which `force` does immediately and the default does when nothing is running.

Linux (spec 049): the same button works there too. The release asset for this machine
(`goose-<arch>-unknown-linux-gnu.tar.gz`) is checked against the release's own SHA-256 digest (`digest` on the
asset), its `goose` is extracted and run once to confirm it reports the expected version.

  * `goose.binary` in a folder the gateway account can write (for example `~/.local/bin/goose`): the gateway
    downloads, verifies and replaces the binary itself (atomic rename in the same folder).
  * A root-owned folder (the usual `/usr/local/bin/goose`): the fixed, root-owned oneshot
    `goose-web-goose-update.service` (`scripts/goose-update-worker.sh`, started by `goose-web-goose-update.path`
    when the request file `<system_dir>/update/goose-request.json` appears) does the whole install as root. The
    request names only a version and a log file - never a path, a URL or a hash - and the worker's target path
    and repository are pinned in its root-owned unit (written by scripts/install.sh): the worker itself asks
    GitHub for that release's asset, downloads it, checks the SHA-256 against the release's `digest`, extracts
    its one `goose` file, runs it to see the requested version, and renames it over the pinned binary as
    root:root 0755. A request the goose account could forge can therefore only ask root to install the newest
    official release of the pinned repository at the pinned path.

Either way every live worker is then marked for restart (`Worker.restart_pending`), so it picks up the new binary
when its current run ends.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from . import selfupdate

log = logging.getLogger("goose_web")
IS_WINDOWS = os.name == "nt"

SETTING = "goose_update"          # the last run, for the page (state file lives with selfupdate's)
SCRIPT_SETTING = ("goose_update", "script")     # config.yaml: the install path (a box-specific absolute path)
STATE = "goose_update/state.json"
LATEST_SETTING = "goose_update/latest.json"      # last check, cached like selfupdate's
CHECK_TTL = 300.0
VERSION_RE = re.compile(r"goose (\d{1,3}\.\d{1,3}\.\d{1,3})")

DEFAULT_REPO = "block/goose"
# The monthly install path on this box (Assistant spec 049). config.yaml's goose_update.script overrides it; a
# missing script is reported as such, never guessed at.
DEFAULT_SCRIPT = ""      # no universal path: config.yaml's goose_update.script says where this box installs Goose
# Assistant's runbook names this as precondition P16: the installer cannot write the program folder until the ACL is
# fixed once. Checked before anything is started (see the docstring).
GOOSE_DIR = r"C:\Goose"

# Linux (spec 049): the fixed, root-owned upgrader installed by scripts/install.sh; its .path unit starts the
# oneshot when the gateway writes <system_dir>/update/goose-request.json.
LINUX_WORKER = "/usr/local/lib/goose-web/goose-update-worker.sh"
LINUX_PATH_UNIT = "/etc/systemd/system/goose-web-goose-update.path"
LINUX_SERVICE_UNIT = "/etc/systemd/system/goose-web-goose-update.service"
LINUX_REQUEST = "update/goose-request.json"
LINUX_ASSETS = {"x86_64": "goose-x86_64-unknown-linux-gnu.tar.gz", "amd64": "goose-x86_64-unknown-linux-gnu.tar.gz",
                "aarch64": "goose-aarch64-unknown-linux-gnu.tar.gz", "arm64": "goose-aarch64-unknown-linux-gnu.tar.gz"}
MAX_DOWNLOAD = 1_500_000_000       # bytes; the linux-gnu archive is ~64 MB (2026-12)

# Set by the app (Linux): called after a Goose update was started so every live worker is marked for restart and
# picks up the new binary when its current run ends. Returns how many workers were marked.
on_started = None  # type: ignore[var-annotated]

_last: dict[str, Any] = {}


class GooseUpdateError(RuntimeError):
    """An update that cannot be started; the message is for the administrator."""


# ----------------------------------------------------------------------------------------------- what is installed
def installed() -> dict:
    """The running goose binary and its version (Goose Web already knows both)."""
    from . import __main__ as _m   # noqa: F401  (kept for symmetry with selfupdate's imports)
    from .config import load_settings, Settings
    s = load_settings()
    binary = str(s.goose_binary or "")
    return {"binary": binary, "version": _binary_version(binary)}


def _repository(settings) -> str:
    return str(settings.get("goose_update", "repository", DEFAULT_REPO) if hasattr(settings, "get") else DEFAULT_REPO)


def _binary_path(settings) -> str:
    return str(getattr(settings, "goose_binary", "") or "")


def linux_worker_config() -> dict:
    """Linux: what the root-owned goose-update worker is pinned to, read from its world-readable unit
    (scripts/install.sh writes Environment=GOOSE_UPDATE_BINARY= and GOOSE_UPDATE_REPO=). installed=False when the
    worker or its .path unit is missing, or systemd is not running. The pinned values are the only path and
    repository the worker will ever touch; a request cannot change them."""
    out = {"installed": False, "binary": "", "repo": ""}
    if not (os.path.isfile(LINUX_WORKER) and os.path.isfile(LINUX_PATH_UNIT)
            and os.path.isdir("/run/systemd/system")):
        return out
    out["installed"] = True
    try:
        text = Path(LINUX_SERVICE_UNIT).read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Environment=GOOSE_UPDATE_BINARY="):
            out["binary"] = line.split("=", 2)[2].strip()
        elif line.startswith("Environment=GOOSE_UPDATE_REPO="):
            out["repo"] = line.split("=", 2)[2].strip()
    return out


def linux_worker_installed() -> bool:
    """Linux: the root-owned goose-update worker and its .path unit are installed (scripts/install.sh)."""
    return bool(linux_worker_config()["installed"])


def linux_asset_name(machine: str | None = None) -> str:
    """The release asset for this machine's architecture ('' when there is none)."""
    m = (machine if machine is not None else platform.machine() or "").strip().lower()
    return LINUX_ASSETS.get(m, "")


def linux_binary_target(settings) -> str:
    """Linux: the absolute path of the goose binary to replace ('' when goose.binary is not an absolute path)."""
    b = _binary_path(settings)
    if not b or not os.path.isabs(b):
        return ""
    return _same_path(b)


def _same_path(p: str) -> str:
    """A path with symlinks resolved when it exists (the file that actually runs, never the link)."""
    try:
        q = Path(p)
        return str(q.resolve()) if q.exists() else os.path.normpath(p)
    except OSError:
        return os.path.normpath(p)


def config(settings) -> dict:
    """The updater path and whether this installation can run it. Read from config.yaml only (plus, on Linux, the
    pinned values of the root-owned worker unit).

    Windows: the box's own installer script (goose_update.script) and C:\\Goose. Linux (spec 049): the goose binary's
    own folder (goose.binary) - writable by the gateway account (direct install) or else the root-owned worker
    installed by scripts/install.sh, which can only replace the binary path pinned in its unit
    (Environment=GOOSE_UPDATE_BINARY=)."""
    if not IS_WINDOWS:
        target = linux_binary_target(settings)
        d = os.path.dirname(target) if target else ""
        writable = bool(d) and _writable(d)
        wc = linux_worker_config()
        pinned = _same_path(wc["binary"]) if wc["binary"] and os.path.isabs(wc["binary"]) else ""
        usable = bool(wc["installed"] and pinned and target and pinned == target)
        repo = wc["repo"] or _repository(settings)
        return {"script": LINUX_WORKER if wc["installed"] else "", "exists": bool(target) and bool(writable or usable),
                "worker": bool(wc["installed"]), "workerUsable": usable, "workerBinary": pinned,
                "workerRepo": wc["repo"], "programDir": d,
                "programDirWritable": bool(writable or usable), "writable": bool(writable),
                "target": target, "repository": repo}
    repo = _repository(settings)
    script = settings.get(*SCRIPT_SETTING) if hasattr(settings, "get") else None
    script = str(script or DEFAULT_SCRIPT)
    return {"script": script, "exists": bool(script) and Path(script).is_file(),
            "programDir": GOOSE_DIR, "programDirWritable": _writable(GOOSE_DIR), "worker": False,
            "workerUsable": False, "workerBinary": "", "workerRepo": "", "writable": None, "target": "",
            "repository": repo}


def _writable(path: str) -> bool:
    """Can this account create a file in the program folder? The cheapest honest test (P16)."""
    p = Path(path)
    if not p.is_dir():
        return False
    probe = p / f".goose-web-write-test-{os.getpid()}"
    try:
        probe.write_text("x", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        try:
            probe.unlink()
        except OSError:
            pass
        return False


def _binary_version(binary: str) -> str:
    if not binary or not Path(binary).is_file():
        return ""
    try:
        p = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=20,
                           stdin=subprocess.DEVNULL,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        m = VERSION_RE.search((p.stdout or "") + (p.stderr or ""))
        return m.group(1) if m else (p.stdout or "").strip()[:40]
    except (OSError, subprocess.TimeoutExpired):
        return ""


# ----------------------------------------------------------------------------------------------- what is newest
def _latest_path(settings) -> Path:
    return Path(settings.system_dir) / LATEST_SETTING


def read_latest(settings) -> dict:
    try:
        v = json.loads(_latest_path(settings).read_text(encoding="utf-8"))
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_latest(settings, v: dict) -> None:
    p = _latest_path(settings)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(v, indent=1), encoding="utf-8")
    tmp.replace(p)


def check(settings, force: bool = False) -> dict:
    """The newest published goose release. One API call; cached CHECK_TTL. An offline box reports the last answer
    with `stale: true` instead of pretending there is nothing newer."""
    now = time.time()
    prev = read_latest(settings)
    if not force and prev.get("at") and now - float(prev["at"]) < CHECK_TTL:
        return {**prev, "stale": False}
    repo = str(settings.get("goose_update", "repository", DEFAULT_REPO) or DEFAULT_REPO)
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    out: dict[str, Any] = {"at": now, "repository": repo, "latest": None, "available": False, "error": ""}
    try:
        import httpx
        r = httpx.get(url, timeout=20.0, headers={"Accept": "application/vnd.github+json"},
                      follow_redirects=True, trust_env=False)
        if r.status_code != 200:
            out["error"] = f"GitHub answered {r.status_code}"
        else:
            j = r.json() or {}
            tag = str(j.get("tag_name") or "").lstrip("v")
            if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", tag):
                out["error"] = "The newest release has no plain version tag"
            else:
                out["latest"] = {"version": tag, "tag": j.get("tag_name"), "notes": j.get("html_url") or "",
                                 "published": j.get("published_at") or ""}
                if not IS_WINDOWS:
                    # the release asset for this host: its own digest is the SHA-256 the download is checked against
                    want = linux_asset_name()
                    a = next((x for x in (j.get("assets") or []) if isinstance(x, dict) and x.get("name") == want), None)
                    if a:
                        dg = str(a.get("digest") or "")
                        out["asset"] = {"name": want, "size": int(a.get("size") or 0),
                                        "digest": dg[7:].lower() if dg.lower().startswith("sha256:") else "",
                                        "url": str(a.get("browser_download_url") or "")}
                cur = _binary_version(str(settings.goose_binary or ""))
                out["current"] = cur
                out["available"] = bool(cur and selfupdate.parse_version(tag)
                                        and selfupdate.parse_version(cur)
                                        and selfupdate.parse_version(tag) > selfupdate.parse_version(cur))
    except Exception as e:
        out["error"] = f"{e.__class__.__name__}: {str(e)[:160]}"
    if out["error"] and prev.get("latest"):
        return {**prev, "stale": True, "error": out["error"]}
    _write_latest(settings, out)
    return {**out, "stale": False}


# ----------------------------------------------------------------------------------------------- state
def _state_path(settings) -> Path:
    return Path(settings.system_dir) / STATE


def read_state(settings) -> dict:
    try:
        v = json.loads(_state_path(settings).read_text(encoding="utf-8"))
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(settings, st: dict) -> None:
    p = _state_path(settings)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(st, indent=1), encoding="utf-8")
    tmp.replace(p)


def _log_text(st: dict) -> str:
    lp = Path(str(st.get("log") or "")) if st.get("log") else None
    if lp is None or not lp.is_file():
        return ""
    try:
        return lp.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def _log_ended(text: str) -> bool:
    """The installer or worker wrote its last line: `FINISHED ...` or a `FAILED:` line."""
    return bool(re.search(r"(?m)^.*\bFINISHED\b", text)) or "FAILED:" in text


def running(settings) -> bool:
    st = read_state(settings)
    if not st.get("startedAt") or st.get("reported"):
        return False
    return not _log_ended(_log_text(st))     # finished, not yet reported: no longer running


def status(settings) -> dict:
    st = read_state(settings)
    if not st:
        return {"state": "idle"}
    lines: list[str] = []
    lp = Path(str(st.get("log") or ""))
    if st.get("log") and lp.is_file():
        try:
            lines = [x.rstrip()[:400] for x in lp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                     if x.strip()][-40:]
        except OSError:
            lines = []
    if st.get("reported"):
        state = "done" if st.get("ok") else "failed"
    elif st.get("startedAt"):
        state = "running" if not st.get("launchError") else "failed"
    else:
        state = "failed"
    return {"state": state, "from": st.get("from"), "to": st.get("to"), "force": bool(st.get("force")),
            "startedAt": st.get("startedAt"), "by": st.get("by"), "lines": lines,
            "result": st.get("result") or st.get("launchError") or "", "log": st.get("log") or ""}


# ----------------------------------------------------------------------------------------------- start
def command_line(settings, *, version: str, log_path: Path, force: bool = False) -> list[str]:
    """Exactly what start() runs (Windows): the box's own installer, pinned to the version that was checked."""
    line = [selfupdate.powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", config(settings)["script"], "-Version", version]
    if force:
        line.append("-Force")
    return line + ["-Log", str(log_path)]


# ----------------------------------------------------------------------------------------------- Linux install
def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: Path, max_bytes: int = MAX_DOWNLOAD) -> str:
    """Stream `url` into `dest`; '' on success, else the reason. No environment proxy (trust_env=False)."""
    try:
        import httpx
        with httpx.stream("GET", url, timeout=httpx.Timeout(600.0, connect=20.0), follow_redirects=True,
                          trust_env=False, headers={"Accept": "application/octet-stream"}) as r:
            if r.status_code != 200:
                return f"GitHub answered {r.status_code}"
            n = 0
            with open(dest, "wb") as f:
                for chunk in r.iter_bytes(1024 * 1024):
                    n += len(chunk)
                    if n > max_bytes:
                        return "the download is larger than expected"
                    f.write(chunk)
        return ""
    except Exception as e:
        return f"{e.__class__.__name__}: {str(e)[:160]}"


def _extract_goose(tgz: Path, out: Path, digest: str, want_version: str) -> str:
    """Check `tgz` against the release's SHA-256 `digest`, extract its one `goose` file to `out`, make it
    executable and confirm it reports `want_version`. '' on success, else the reason (nothing is installed)."""
    import posixpath
    import tarfile
    if not digest or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return "the release asset has no SHA-256 digest"
    got = _sha256_file(tgz)
    if got != digest:
        return f"SHA-256 mismatch: the release says {digest[:16]}..., the download is {got[:16]}..."
    try:
        with tarfile.open(tgz, "r:gz") as tf:
            found = []
            for m in tf.getmembers():
                name = m.name[2:] if m.name.startswith("./") else m.name
                norm = posixpath.normpath(name)
                if norm.startswith("/") or ".." in norm.split("/"):
                    return f"the archive has an unsafe entry ({m.name!r})"
                if not m.isfile():
                    continue
                if norm == "goose":
                    found.append(m)
            if len(found) != 1:
                return ("the archive holds no goose binary" if not found
                        else "the archive holds more than one goose file")
            src = tf.extractfile(found[0])
            if src is None:
                return "the archive's goose file cannot be read"
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, "wb") as f:
                shutil.copyfileobj(src, f)
        os.chmod(out, 0o755)
    except (tarfile.TarError, OSError) as e:
        return f"the archive could not be read ({e.__class__.__name__}: {str(e)[:120]})"
    try:
        p = subprocess.run([str(out), "--version"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"the new binary could not be run ({e.__class__.__name__})"
    m = VERSION_RE.search((p.stdout or "") + (p.stderr or ""))
    if not m or m.group(1) != want_version:
        return (f"the new binary reports {m.group(1) if m else 'no version'}, not {want_version}")
    return ""


def _log_line(log_path: Path, text: str) -> None:
    try:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%H:%M:%S')}] {text}\n")
    except OSError:
        pass


def _linux_request(settings, *, version: str, log_path: Path) -> Path:
    """Write the request file the fixed, root-owned goose-update worker reads (key=value lines, atomic rename).
    Only a version and a log file under <system_dir>/logs/goose-update-*.log: the worker's binary path and
    repository are pinned in its root-owned unit, never taken from here."""
    req = Path(settings.system_dir) / LINUX_REQUEST
    req.parent.mkdir(parents=True, exist_ok=True)
    tmp = req.with_name(req.name + f".{os.getpid()}.tmp")
    body = f"VERSION={version}\nLOG={log_path}\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, body.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, req)
    return req


def _after_settled(st: dict) -> None:
    """A Goose update finished: mark the live workers for restart (they load the new binary when they next start)."""
    if not st.get("ok"):
        return
    cb = on_started
    if cb is not None:
        try:
            cb(bool(st.get("force")), str(st.get("to") or ""))
        except Exception:   # the restart is a convenience; never fail the outcome
            log.exception("goose update: marking workers for restart")


def _linux_start(settings, cfg: dict, res: dict, *, version: str, by: str, force: bool) -> dict:
    """Linux start. Direct mode (the gateway account can write the binary's folder): download, verify and replace
    the binary here. Worker mode (root-owned folder): write the request file; the fixed root-owned worker
    downloads, verifies against the release digest and replaces its pinned binary itself."""
    target = cfg["target"]
    logs = Path(settings.system_dir) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    log_path = logs / f"goose-update-{stamp}.log"
    from_value = res.get("current") or _binary_version(_binary_path(settings))
    st: dict[str, Any] = {"startedAt": time.time(), "by": by, "from": from_value, "to": version,
                          "force": bool(force), "log": str(log_path), "reported": False, "mode": ""}
    asset = res.get("asset") or {}
    if not linux_asset_name():
        # pre-flight for both modes (the root worker refuses the same way on its own uname -m)
        raise GooseUpdateError(f"There is no published Linux build for this machine's processor "
                               f"({platform.machine() or 'unknown'}); only x86_64 and aarch64 are published.")
    if not asset.get("url") or not asset.get("digest"):
        raise GooseUpdateError(f"The newest release ({version}) has no {linux_asset_name()} asset with a SHA-256 "
                               "digest, so nothing was started.")
    if not cfg.get("writable"):
        # Root-owned target: the pinned root worker does the whole install (request: version + log only)
        _linux_request(settings, version=version, log_path=log_path)
        st["mode"] = "worker"
        st["target"] = target
        _write_state(settings, st)
        log.info("goose update: %s requested goose %s -> %s at %s%s, log %s", by, from_value, version, target,
                 " FORCED" if force else "", log_path)
        return st
    stage_root = Path(settings.system_dir) / "goose_update"
    stage_root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(stage_root, 0o700)
    except OSError:
        pass
    stage = stage_root / f"stage-{stamp}-{os.getpid()}"
    stage.mkdir(parents=True, exist_ok=True)
    dl = stage / asset["name"]
    newbin = stage / "goose"

    def cleanup() -> None:
        shutil.rmtree(stage, ignore_errors=True)

    _log_line(log_path, f"Downloading goose {version} ({asset['name']})")
    err = _download(str(asset["url"]), dl)
    if err:
        cleanup()
        _log_line(log_path, f"FAILED: {err}")
        raise GooseUpdateError("The download failed: " + err)
    err = _extract_goose(dl, newbin, str(asset["digest"]), version)
    try:
        dl.unlink()
    except OSError:
        pass
    if err:
        cleanup()
        _log_line(log_path, f"FAILED: {err}")
        raise GooseUpdateError("The download was refused: " + err)
    _log_line(log_path, f"Verified goose {version}: SHA-256 matches the release, the binary reports {version}")
    # The gateway account owns the binary's folder (for example ~/.local/bin/goose): replace it here, atomically
    tp = Path(target)
    tmp = tp.with_name(f".{tp.name}.new-{os.getpid()}")
    try:
        shutil.copyfile(newbin, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, tp)
    except OSError as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        cleanup()
        _log_line(log_path, f"FAILED: could not replace {target} ({e})")
        raise GooseUpdateError(f"The new goose binary could not replace {target}: {e}. Nothing was changed.")
    cleanup()
    _log_line(log_path, f"Installed goose {version} at {target}")
    _log_line(log_path, f"FINISHED {version}")
    st.update({"mode": "direct", "reported": True, "ok": True, "installed": version,
               "result": f"Installed goose {version}"})
    _write_state(settings, st)
    _after_settled(st)
    log.info("goose update: %s installed goose %s -> %s at %s%s, log %s", by, from_value, version, target,
             " FORCED" if force else "", log_path)
    return st


def start(settings, *, version: str, by: str, launch=None, force: bool = False) -> dict:
    """Start the goose update to `version` - only the newest release, newer than what runs, as a fresh check sees
    it now. Returns the recorded state. `launch` (tests) replaces subprocess.run for the Windows launcher."""
    version = str(version or "").strip()
    if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", version):
        raise GooseUpdateError("Choose a release from the list.")
    cfg = config(settings)
    if not IS_WINDOWS:
        if not cfg["target"]:
            raise GooseUpdateError("goose.binary in config.yaml is not an absolute path, so there is no binary file "
                                   "this page could replace. Set goose.binary to the full path of the goose binary.")
        if not cfg["programDirWritable"]:
            if cfg["worker"] and cfg["workerBinary"] and cfg["workerBinary"] != cfg["target"]:
                raise GooseUpdateError(
                    f"The root-owned goose-update worker is pinned to {cfg['workerBinary']}, but goose.binary is "
                    f"{cfg['target']}. Run scripts/install.sh again on this host (it rewrites the worker's unit for "
                    "the current goose.binary), or set goose.binary to the pinned path. Nothing was started.")
            raise GooseUpdateError(
                f"{cfg['programDir']} is not writable by the gateway's account and the root-owned goose-update "
                "worker is not installed (or pinned to another path), so the binary cannot be replaced. Run "
                "scripts/install.sh on this host (it installs /usr/local/lib/goose-web/goose-update-worker.sh and its "
                "units), or put goose.binary in a folder this account owns. Nothing was started.")
        res = check(settings, force=True)
        if res.get("error") and not res.get("latest"):
            raise GooseUpdateError(res["error"])
        latest = res.get("latest") or {}
        if latest.get("version") != version:
            raise GooseUpdateError("The newest release is not the one this page showed any more; check again.")
        if not res.get("available"):
            raise GooseUpdateError(f"The newest release ({version}) is not newer than the installed "
                                  f"{res.get('current') or _binary_version(_binary_path(settings))}.")
        if running(settings):
            raise GooseUpdateError("A Goose update is already running; its progress is shown below.")
        return _linux_start(settings, cfg, res, version=version, by=by, force=force)
    if not cfg["exists"]:
        raise GooseUpdateError(
            ("The goose installer was not found (" + cfg["script"] + "). ") if cfg["script"] else
            "No goose installer is configured. "
        ) + "Set goose_update.script in config.yaml to the script that installs goose.exe on this box, or update "
        "Goose the way this box installs it."
    if not cfg["programDirWritable"]:
        raise GooseUpdateError(
            f"{cfg['programDir']} is not writable by the gateway's account, so goose.exe cannot be replaced. Fix its "
            "permissions once (Assistant's runbook 'after a Goose upgrade', precondition P16), then try again. "
            "Nothing was started.")
    res = check(settings, force=True)
    if res.get("error") and not res.get("latest"):
        raise GooseUpdateError(res["error"])
    latest = res.get("latest") or {}
    if latest.get("version") != version:
        raise GooseUpdateError("The newest release is not the one this page showed any more; check again.")
    if not res.get("available"):
        raise GooseUpdateError(f"The newest release ({version}) is not newer than the installed "
                              f"{res.get('current') or _binary_version(str(settings.goose_binary or ''))}.")
    if running(settings):
        raise GooseUpdateError("A Goose update is already running; its progress is shown below.")
    logs = Path(settings.system_dir) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"goose-update-{time.strftime('%Y%m%d-%H%M%S')}.log"
    st = {"startedAt": time.time(), "by": by, "from": _binary_version(str(settings.goose_binary or "")),
          "to": version, "force": bool(force), "log": str(log_path), "reported": False}
    _write_state(settings, st)
    cmd = command_line(settings, version=version, log_path=log_path, force=force)
    run = launch or (lambda c: subprocess.run(c, cwd=str(Path(cfg["script"]).parent), capture_output=True,
                                              text=True, timeout=selfupdate.LAUNCH_TIMEOUT,
                                              stdin=subprocess.DEVNULL,
                                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)))
    try:
        p = run(cmd)
        rc, out = getattr(p, "returncode", 0), (getattr(p, "stdout", "") or "") + (getattr(p, "stderr", "") or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        rc, out = 1, f"{e.__class__.__name__}"
    if rc:
        st["launchError"] = (out or f"exit {rc}").strip().splitlines()[0][:300] if out.strip() else f"exit {rc}"
        _write_state(settings, {**st, "startedAt": 0})
        raise GooseUpdateError("The goose update could not be started: " + st["launchError"])
    log.info("goose update: %s started goose %s -> %s%s, log %s", by, st["from"], version,
             " FORCED" if force else "", log_path)
    return st


def finish(settings, require_end: bool = False) -> dict | None:
    """Called by the gateway at start: a run whose log shows the new version is marked done (and audited once by
    report_outcome). The installer / Linux worker writes `<log> FINISHED <version>` as its last line.
    require_end: only finalize once the log shows the run ended (FINISHED or FAILED:) - used while the page polls."""
    st = read_state(settings)
    if not st or st.get("reported") or not st.get("startedAt"):
        return None
    lp = Path(str(st.get("log") or ""))
    if not lp.is_file():
        return None
    text = lp.read_text(encoding="utf-8-sig", errors="replace")
    done = bool(re.search(r"(?m)^.*\bFINISHED\b", text))
    if require_end and not _log_ended(text):
        return None
    new = _binary_version(str(settings.goose_binary or ""))
    ok = done and (new == st.get("to") or not new)
    last = (text.strip().splitlines() or [""])[-1][:300]
    st2 = {**st, "reported": True, "ok": ok, "result": last, "installed": new}
    _write_state(settings, st2)
    if ok and not st.get("notified"):
        _write_state(settings, {**st2, "notified": True})
        _after_settled(st2)
    return {"ok": ok, "to": st.get("to"), "installed": new}


def report_outcome(settings, db) -> dict | None:
    """At gateway start: audit a finished goose update once (update.goose.done / update.goose.failed)."""
    st = read_state(settings)
    if not st or st.get("reported") or not st.get("startedAt"):
        return None
    done = finish(settings)
    if not done:
        return None
    db.audit("update.goose.done" if done["ok"] else "update.goose.failed", target=str(st.get("to") or ""),
             detail={"from": st.get("from"), "to": st.get("to"), "by": st.get("by"), "force": bool(st.get("force")),
                     "installed": done.get("installed")}, ok=bool(done["ok"]))
    return done


def poll(settings, db) -> dict | None:
    """While the page polls (Linux worker mode the gateway is not restarted for a Goose update): finalize and audit a
    run the moment its log shows it ended. None while it still runs or when nothing new ended."""
    st = read_state(settings)
    if not st or st.get("reported") or not st.get("startedAt"):
        return None
    if not _log_ended(_log_text(st)):
        return None
    done = finish(settings, require_end=True)
    if not done:
        return None
    db.audit("update.goose.done" if done["ok"] else "update.goose.failed", target=str(st.get("to") or ""),
             detail={"from": st.get("from"), "to": st.get("to"), "by": st.get("by"), "force": bool(st.get("force")),
                     "installed": done.get("installed")}, ok=bool(done["ok"]))
    return done
