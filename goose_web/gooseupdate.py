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
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from . import selfupdate

log = logging.getLogger("goose_web")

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


def config(settings) -> dict:
    """The installer path and whether this installation can run it. Read from config.yaml only."""
    script = settings.get(*SCRIPT_SETTING) if hasattr(settings, "get") else None
    script = str(script or DEFAULT_SCRIPT)
    return {"script": script, "exists": bool(script) and Path(script).is_file(),
            "programDir": GOOSE_DIR, "programDirWritable": _writable(GOOSE_DIR),
            "repository": str(settings.get("goose_update", "repository", DEFAULT_REPO)
                              if hasattr(settings, "get") else DEFAULT_REPO)}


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


def running(settings) -> bool:
    st = read_state(settings)
    return bool(st.get("startedAt")) and not st.get("reported")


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
    """Exactly what start() runs: the box's own installer, pinned to the version that was checked."""
    line = [selfupdate.powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", config(settings)["script"], "-Version", version]
    if force:
        line.append("-Force")
    return line + ["-Log", str(log_path)]


def start(settings, *, version: str, by: str, launch=None, force: bool = False) -> dict:
    """Start the goose install of `version` - only the newest release, newer than what runs, as a fresh check sees
    it now. Returns the recorded state. `launch` (tests) replaces subprocess.run for the launcher."""
    version = str(version or "").strip()
    if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", version):
        raise GooseUpdateError("Choose a release from the list.")
    cfg = config(settings)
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


def finish(settings) -> dict | None:
    """Called by the gateway at start: a run whose log shows the new version is marked done (and audited once by
    report_outcome). The installer writes `<log> FINISHED <version>` as its last line."""
    st = read_state(settings)
    if not st or st.get("reported") or not st.get("startedAt"):
        return None
    lp = Path(str(st.get("log") or ""))
    if not lp.is_file():
        return None
    text = lp.read_text(encoding="utf-8-sig", errors="replace")
    done = bool(re.search(r"(?m)^.*\bFINISHED\b", text))
    new = _binary_version(str(settings.goose_binary or ""))
    ok = done and (new == st.get("to") or not new)
    _write_state(settings, {**st, "reported": True, "ok": ok, "result": (text.strip().splitlines() or [""])[-1][:300],
                            "installed": new})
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
