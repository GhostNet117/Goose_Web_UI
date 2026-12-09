"""Update Goose Web from the browser (spec 044).

The upgrade itself is scripts/upgrade.ps1, unchanged: it refuses or waits while anything runs, backs up the database
and config.yaml, restricts the install folder, checks out the code with git, installs the hash-locked dependencies,
the Prompt Guard model and the MXC executor when missing, runs `goose-web check`, drains, restarts the gateway's task
and waits for /healthz - and with -Detached it re-launches itself outside the gateway's process tree, so the restart
does not end it. This module only finds the newest release and starts that script:

  * releases are the `v<major>.<minor>.<patch>` tags of the repository in config.yaml (`update.repository`); the
    install folder must be a git clone whose `origin` is that repository - nothing typed in the browser changes where
    code comes from;
  * the check is `git ls-remote --tags origin`: read only, nothing is written to the clone;
  * only a release NEWER than the running version is offered (no downgrade from the browser);
  * the update is started with the exact commit the check found (`-Ref <commit>`), so a tag moved in between cannot
    swap the code, and it waits up to `update.wait_hours` for nothing to run instead of interrupting chats;
  * the caller (api.py) re-authenticates the administrator first and audits every step.

Trust: the code comes from the configured repository over git, exactly as `git pull` / upgrade.ps1 would get it.
`update.require_signed_tags: true` additionally requires `git verify-tag` to pass (signed tags only)."""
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

from . import __version__

log = logging.getLogger("goose_web")

DEFAULT_REPOSITORY = "GhostNet117/Goose_Web_UI"
TAG_RE = re.compile(r"^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
LOG_LINE_RE = re.compile(r"^\[\d\d:\d\d:\d\d\] ")
CHECK_TTL = 60.0              # seconds a check result is reused
GIT_TIMEOUT = 60
LAUNCH_TIMEOUT = 120          # upgrade.ps1 -Detached returns once it has re-launched itself
MAX_FAILED_REAUTH = 5         # wrong passwords per administrator within REAUTH_WINDOW before the start is refused
REAUTH_WINDOW = 900.0
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_last_check: dict[str, Any] = {}
_failed: dict[str, list[float]] = {}


class UpdateError(RuntimeError):
    """An update that cannot be started; the message is for the administrator."""


# ---------------------------------------------------------------------------------------------------- helpers
def install_dir() -> Path:
    """The folder that holds goose_web/ and scripts/upgrade.ps1 (the clone the gateway runs from)."""
    return Path(__file__).resolve().parent.parent


def parse_version(v: Any) -> tuple[int, int, int] | None:
    m = re.match(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:$|[^\d])", str(v or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def repo_slug(url: Any) -> str:
    """`owner/name` (lower case) of a repository URL or slug: https://host/owner/name(.git), git@host:owner/name(.git),
    ssh://git@host/owner/name, a local path ending in owner\\name(.git), or owner/name itself. '' when it has no such
    two parts."""
    u = str(url or "").strip().rstrip("/\\")
    if u.lower().endswith(".git"):
        u = u[:-4]
    parts = [p for p in re.split(r"[/:\\]", u) if p]
    if len(parts) < 2:
        return ""
    return f"{parts[-2]}/{parts[-1]}".lower()


def redact_url(url: str) -> str:
    """A remote URL without credentials (https://user:token@host/... -> https://***@host/...)."""
    return re.sub(r"(://)[^/@\s]+@", r"\1***@", str(url or ""))


def enabled(settings) -> bool:
    v = settings.get("update", "enabled", True)
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


def wait_hours(settings) -> float:
    try:
        return max(0.0, min(72.0, float(settings.get("update", "wait_hours", 12))))
    except (TypeError, ValueError):
        return 12.0


def repository(settings) -> str:
    return str(settings.get("update", "repository", DEFAULT_REPOSITORY) or "").strip()


def _git(args: list[str], cwd: Path, timeout: float = GIT_TIMEOUT) -> tuple[int, str, str]:
    git = shutil.which("git")
    if not git:
        return 127, "", "git was not found on this computer"
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"                       # never wait for a password prompt
    env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(k, None)
    try:
        p = subprocess.run([git, "-C", str(cwd), *args], capture_output=True, text=True, timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"git did not answer within {int(timeout)} s"
    except OSError as e:
        return 126, "", f"git could not be started: {e.__class__.__name__}"


def _first_line(text: str) -> str:
    line = next((x.strip() for x in str(text or "").splitlines() if x.strip()), "")
    return redact_url(line)[:300]


def elevated() -> bool:
    """True when this process runs with an administrator token (upgrade.ps1 refuses to run elevated)."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------------- describe / check
def describe(settings) -> dict:
    """Can this installation update itself from the browser, and from where? Cheap; no network."""
    d = install_dir()
    repo = repository(settings)
    out: dict[str, Any] = {"supported": False, "reason": "", "repository": repo, "origin": "", "installDir": str(d),
                           "current": __version__, "waitHours": wait_hours(settings), "enabled": enabled(settings)}

    def no(reason: str) -> dict:
        out["reason"] = reason
        return out
    if not out["enabled"]:
        return no("Updating from the browser is switched off (update.enabled: false in config.yaml).")
    if os.name != "nt":
        return no("Updating from the browser is available on Windows only.")
    if not repo_slug(repo):
        return no("update.repository in config.yaml is not owner/name of a repository.")
    if not (d / ".git").exists():
        return no("This installation is not a git clone of the project (its files were copied or deployed some other "
                  "way), so it cannot update itself. Update it the way it was installed.")
    if not (d / "scripts" / "upgrade.ps1").is_file():
        return no("scripts\\upgrade.ps1 is missing from the install folder.")
    rc, o, e = _git(["remote", "get-url", "origin"], d, timeout=15)
    if rc:
        return no("The install folder has no git remote named origin (" + (_first_line(e) or f"git exit {rc}") + ").")
    origin = o.strip()
    out["origin"] = redact_url(origin)
    if repo_slug(origin) != repo_slug(repo):
        return no(f"The clone's origin ({repo_slug(origin) or out['origin']}) is not the configured repository "
                  f"({repo}). Updates come only from update.repository.")
    if elevated():
        return no("The gateway runs elevated, and upgrade.ps1 refuses to run elevated (files created elevated break "
                  "Goose Web). Run scripts\\upgrade.ps1 from a normal PowerShell instead.")
    out["supported"] = True
    return out


def parse_ls_remote(text: str) -> dict[str, str]:
    """{tag: commit} of the release tags in `git ls-remote --tags` output; an annotated tag's peeled commit (^{})
    wins over the tag object's id."""
    tags: dict[str, str] = {}
    peeled: dict[str, str] = {}
    for line in str(text or "").splitlines():
        parts = line.strip().split("\t")
        if len(parts) != 2 or not SHA_RE.fullmatch(parts[0]) or not parts[1].startswith("refs/tags/"):
            continue
        name = parts[1][len("refs/tags/"):]
        if name.endswith("^{}"):
            name = name[:-3]
            if TAG_RE.fullmatch(name):
                peeled[name] = parts[0]
        elif TAG_RE.fullmatch(name):
            tags[name] = parts[0]
    return {t: peeled.get(t, sha) for t, sha in tags.items()}


def newest(tags: dict[str, str]) -> tuple[str, str] | None:
    best = None
    for t, sha in tags.items():
        v = parse_version(t)
        if v and (best is None or v > best[0]):
            best = (v, t, sha)
    return (best[1], best[2]) if best else None


def notes_url(repo: str, tag: str) -> str:
    slug = repo_slug(repo)
    return f"https://github.com/{slug}/blob/{tag}/CHANGELOG.md" if slug else ""


def check(settings, force: bool = False) -> dict:
    """The newest release and whether it is newer than this one. Cached for CHECK_TTL seconds unless `force`."""
    desc = describe(settings)
    if not desc["supported"]:
        return {**desc, "checked": False, "available": False, "latest": None, "error": "", "at": time.time()}
    hit = _last_check.get("result")
    if hit and not force and time.time() - hit["at"] < CHECK_TTL and hit.get("installDir") == desc["installDir"]:
        return hit
    rc, o, e = _git(["ls-remote", "--tags", "origin"], Path(desc["installDir"]))
    res: dict[str, Any] = {**desc, "at": time.time(), "checked": rc == 0, "available": False, "latest": None,
                           "error": ""}
    if rc:
        res["error"] = "The repository could not be asked (" + (_first_line(e) or f"git exit {rc}") + ")."
    else:
        best = newest(parse_ls_remote(o))
        if best:
            tag, sha = best
            v = parse_version(tag)
            res["latest"] = {"tag": tag, "version": ".".join(str(x) for x in v), "commit": sha,
                             "notes": notes_url(desc["repository"], tag)}
            cur = parse_version(__version__)
            res["available"] = bool(cur and v and v > cur)
    _last_check["result"] = res
    return res


def last_check() -> dict | None:
    return _last_check.get("result")


# ---------------------------------------------------------------------------------------------------- state / status
def state_path(settings) -> Path:
    return Path(settings.system_dir) / "update" / "state.json"


def read_state(settings) -> dict:
    try:
        v = json.loads(state_path(settings).read_text(encoding="utf-8"))
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(settings, st: dict) -> None:
    p = state_path(settings)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(st, indent=1), encoding="utf-8")
    tmp.replace(p)


def status(settings) -> dict:
    """The last update started from the browser: idle | starting | running | done | failed | unknown, with the
    upgrade log's own progress lines ([HH:MM:SS] ..., last 40) and its result line."""
    st = read_state(settings)
    if not st:
        return {"state": "idle"}
    lines: list[str] = []
    lp = Path(str(st.get("log") or ""))
    if st.get("log") and lp.is_file():
        try:
            raw = lp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            lines = [x.rstrip()[:400] for x in raw if LOG_LINE_RE.match(x)][-40:]
        except OSError:
            lines = []
    result = next((x for x in reversed(lines) if "] Upgraded " in x or "] FAILED: " in x), "")
    age = time.time() - float(st.get("startedAt") or 0)
    if "] FAILED: " in result:
        state = "failed"
    elif "] Upgraded " in result:
        state = "done"
    elif not lines:
        state = "starting" if age < 600 else "unknown"
    elif age < (float(st.get("waitHours") or 12) + 2) * 3600:
        state = "running"
    else:
        state = "unknown"
    return {**{k: st.get(k) for k in ("startedAt", "by", "from", "to", "tag", "commit", "log")}, "state": state,
            "lines": lines, "result": result.split("] ", 1)[-1] if result else ""}


def running(settings) -> bool:
    return status(settings)["state"] in ("starting", "running")


def powershell_exe() -> str:
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    p = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(p)   # an absolute path: never a powershell.exe found on PATH


def command_line(settings, *, commit: str, log_path: Path) -> list[str]:
    """Exactly what start() runs: the installed upgrade.ps1 with the checked commit."""
    return [powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
            str(install_dir() / "scripts" / "upgrade.ps1"), "-Ref", commit, "-Detached",
            "-WaitHours", f"{wait_hours(settings):g}", "-Log", str(log_path)]


# ---------------------------------------------------------------------------------------------------- re-auth limit
def reauth_allowed(username: str) -> bool:
    now = time.time()
    q = [t for t in _failed.get(str(username).lower(), []) if now - t < REAUTH_WINDOW]
    _failed[str(username).lower()] = q
    return len(q) < MAX_FAILED_REAUTH


def note_failed_reauth(username: str) -> None:
    _failed.setdefault(str(username).lower(), []).append(time.time())


# ---------------------------------------------------------------------------------------------------- start
def start(settings, *, tag: str, commit: str, by: str, launch=None) -> dict:
    """Start the upgrade to `tag` at `commit` - only the newest release, newer than this one, as a fresh check sees
    it now. Returns the recorded state. `launch` (tests) replaces subprocess.run for the launcher."""
    tag, commit = str(tag or "").strip(), str(commit or "").strip().lower()
    if not TAG_RE.fullmatch(tag) or not SHA_RE.fullmatch(commit):
        raise UpdateError("Choose a release from the list (a version tag and its commit).")
    res = check(settings, force=True)
    if not res["supported"]:
        raise UpdateError(res["reason"])
    if not res["checked"]:
        raise UpdateError(res["error"] or "The repository could not be asked.")
    latest = res.get("latest")
    if not res["available"] or not latest:
        raise UpdateError(f"No release newer than {__version__} is available.")
    if latest["tag"] != tag or latest["commit"] != commit:
        raise UpdateError("The newest release is not the one this page showed any more; check for updates again.")
    if running(settings):
        raise UpdateError("An update is already running; its progress is shown below.")
    d = install_dir()
    if settings.get("update", "require_signed_tags", False) is True:
        rc, _o, e = _git(["fetch", "--no-tags", "origin", f"refs/tags/{tag}:refs/tags/{tag}"], d, timeout=300)
        if rc:
            raise UpdateError("The release tag could not be fetched to check its signature (" + _first_line(e) + ").")
        rc, _o, e = _git(["verify-tag", tag], d, timeout=30)
        if rc:
            raise UpdateError(f"The release tag {tag} has no valid signature (update.require_signed_tags is on): "
                              + (_first_line(e) or f"git exit {rc}"))
    logs = Path(settings.system_dir) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"update-{time.strftime('%Y%m%d-%H%M%S')}.log"
    st = {"startedAt": time.time(), "by": by, "from": __version__, "to": latest["version"], "tag": tag,
          "commit": commit, "log": str(log_path), "waitHours": wait_hours(settings), "reported": False}
    _write_state(settings, st)
    cmd = command_line(settings, commit=commit, log_path=log_path)
    run = launch or (lambda c: subprocess.run(c, cwd=str(d), capture_output=True, text=True, timeout=LAUNCH_TIMEOUT,
                                              stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW))
    try:
        p = run(cmd)
        rc, out = getattr(p, "returncode", 0), (getattr(p, "stdout", "") or "") + (getattr(p, "stderr", "") or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        rc, out = 1, f"{e.__class__.__name__}"
    if rc:
        st["launchError"] = _first_line(out) or f"exit {rc}"
        _write_state(settings, {**st, "startedAt": 0})   # not running
        raise UpdateError("The upgrade could not be started: " + st["launchError"])
    log.info("update: %s started the upgrade %s -> %s (%s %s), log %s", by, __version__, latest["version"], tag,
             commit[:12], log_path)
    return st


def report_outcome(settings, db) -> dict | None:
    """At gateway start: a browser update that has finished since is audited once (update.done / update.failed)."""
    st = read_state(settings)
    if not st or st.get("reported"):
        return None
    s = status(settings)
    if s["state"] not in ("done", "failed"):
        return None
    try:
        db.audit("update.done" if s["state"] == "done" else "update.failed", target=str(st.get("tag") or ""),
                 detail={"from": st.get("from"), "to": st.get("to"), "by": st.get("by"), "result": s["result"][:300],
                         "running": __version__}, ok=s["state"] == "done")
    finally:
        _write_state(settings, {**st, "reported": True})
    return s
