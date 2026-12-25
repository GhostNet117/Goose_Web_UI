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
IS_WINDOWS = os.name == "nt"      # which upgrade script: scripts/upgrade.ps1 or scripts/upgrade.sh (spec 048)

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


def host(settings) -> str:
    """update.host: the host the repository must be on (default github.com); "*" = any host or a local path."""
    return str(settings.get("update", "host", "github.com") or "").strip().lower()


# URL schemes whose host is where git really connects (fourth review N3): every other scheme - file, http, git, ftp
# and remote helpers (`foo://` makes git start git-remote-foo) - names no host Goose Web trusts
HOST_SCHEMES = frozenset({"https", "ssh", "git+ssh", "ssh+git"})


# Fifth review (V1, V2, V5): ~/.ssh/config is not modelled beyond a strict, plain subset. Options that can neither
# send the connection to another host nor start a program; anything else - Match, Include, proxies, LocalCommand,
# KnownHostsCommand, CanonicalizeHostname, IgnoreUnknown, ... - makes the origin name no host.
SSH_PLAIN_KEYWORDS = frozenset({
    "host", "hostname", "user", "port", "identityfile", "identitiesonly", "identityagent", "addkeystoagent",
    "certificatefile", "preferredauthentications", "pubkeyauthentication", "passwordauthentication",
    "kbdinteractiveauthentication", "serveraliveinterval", "serveralivecountmax", "tcpkeepalive", "connecttimeout",
    "connectionattempts", "compression", "loglevel", "batchmode", "addressfamily", "hashknownhosts", "checkhostip",
    "visualhostkey", "forwardagent"})


def _ssh_pattern(host: str, pat: str) -> bool:
    """OpenSSH's match_pattern: `*` and `?` are the only wildcards, compared exactly (case-sensitively)."""
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pat)
    return re.fullmatch(rx, host) is not None


def _ssh_resolve(alias: str) -> str | None:
    """The host OpenSSH connects to for `alias` by the current user's ~/.ssh/config - or None, and the caller names
    no host, whenever the file is not plain enough to be sure (fifth review: stop modelling ssh). Plain means: ASCII
    only, LF or CRLF line ends, no quote of either kind, no `#` except a whole-line comment, every keyword in
    SSH_PLAIN_KEYWORDS, Host patterns of letters, digits, `.`, `_`, `-`, `*`, `?` with an optional leading `!`, a
    HostName of letters, digits, `.`, `_`, `-` and the tokens %h and %%, no backslash on a Host or HostName line, and
    an all-lower-case alias (ssh compares the patterns with the alias as the URL spells it). Lines before the first
    Host line apply to every host and the first HostName that applies wins, as in ssh. The system-wide ssh_config
    files (writable by administrators only) are not read."""
    if not re.fullmatch(r"[a-z0-9._-]+", alias):
        return None
    try:
        data = (Path.home() / ".ssh" / "config").read_bytes()
    except FileNotFoundError:
        return alias
    except OSError:
        return None
    applies, hostname = True, None
    for raw in data.decode("latin-1").split("\n"):          # one character per byte; only ASCII passes below
        line = raw[:-1] if raw.endswith("\r") else raw
        if re.search(r"[^\x20-\x7e\t]", line):
            return None      # a byte-order mark, any non-ASCII byte, form feed, a lone CR, NUL, other controls
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z]+)(?:[ \t]*=[ \t]*|[ \t]+)(.+)", line)
        if not m or re.search(r"[\"'#]", line):
            return None
        key, val = m.group(1).lower(), m.group(2).strip(" \t")
        if key not in SSH_PLAIN_KEYWORDS:
            return None
        if key == "host":
            pats = val.split()
            if any(not re.fullmatch(r"!?[A-Za-z0-9._*?-]+", p) for p in pats):
                return None
            applies = any(_ssh_pattern(alias, p) for p in pats if not p.startswith("!")) and \
                not any(_ssh_pattern(alias, p[1:]) for p in pats if p.startswith("!"))
        elif key == "hostname":
            if not re.fullmatch(r"[A-Za-z0-9._%-]+", val) or re.search(r"%(?![h%])", val.replace("%%", "")):
                return None
            if applies and hostname is None:                              # ssh keeps the first value it obtains
                hostname = re.sub(r"%([h%])", lambda t: alias if t.group(1) == "h" else "%", val).lower()
    return hostname or alias


def origin_host(url: str) -> str:
    """The host of a git remote URL; '' = names no host Goose Web trusts (a local or UNC path, a scheme other than
    https / ssh, a URL with characters git reads differently, an ssh alias whose ~/.ssh/config is not plain enough to
    be sure: _ssh_resolve). An scp-like `user@alias:owner/name` or an `ssh://user@alias/...` gives the HostName the
    plain ~/.ssh/config maps the alias to. A configuration check, not a boundary against someone who can write the
    gateway account's files (they can change Goose Web's code directly)."""
    u = str(url or "").strip()
    # fifth review (V3): git percent-decodes ssh:// URLs (`ssh://evil.example%2f@github.com/...` reaches evil.example)
    if re.search(r"[#?%\s]", u) or "::" in u or ("://" in u and "\\" in u):
        # re-review 2026-12-08 (R6): `https://evil.example#@github.com/...` (or `?`) connects to evil.example while a
        # naive parser reads github.com - a URL with such characters names no host Goose Web trusts. Third review
        # (F4): `<helper>::<address>` makes git start the program git-remote-<helper>, whatever host it names.
        return ""
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://(?:[^@/]+@)?([^/:]+)", u)
    if m:
        scheme, h = m.group(1), m.group(2)
        if scheme not in HOST_SCHEMES:      # fifth review (V4): compared exactly - git starts git-remote-SSH for SSH://
            return ""
        # third review (F4): ssh:// goes through ~/.ssh/config like the scp-like form below
        return h.lower() if scheme == "https" else (_ssh_resolve(h) or "")
    m = re.match(r"^(?:[^@/\\:]+@)?([^/\\:]+):(?![\\/])", u)
    if m and not re.match(r"^[a-z]:[\\/]", u, re.I):   # not a drive letter (C:\...)
        return _ssh_resolve(m.group(1)) or ""
    return ""


def _git_exe() -> str:
    """git.exe from an ABSOLUTE folder on PATH (never the working directory, never a .cmd/.bat wrapper), else the
    standard Git for Windows location; '' if none (independent review 2026-12-08, A12)."""
    for d in str(os.environ.get("PATH") or "").split(os.pathsep):
        d = d.strip().strip('"')
        # re-review (R9): before Python 3.13 os.path.isabs accepts a rooted `\dir` (relative to the current drive)
        if not d or not os.path.isabs(d) or (IS_WINDOWS and not re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", d)):
            continue
        p = Path(d) / ("git.exe" if IS_WINDOWS else "git")
        if p.is_file():
            return str(p)
    for p in (Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "cmd" / "git.exe",):
        # Windows only: elsewhere r"C:\Program Files" is a RELATIVE path - a git.exe in the working directory (A12)
        if IS_WINDOWS and p.is_file():
            return str(p)
    # POSIX last resort (no absolute PATH folder holds git; with PATH unset shutil.which reads os.confstr CS_PATH):
    # shutil.which also searches RELATIVE PATH entries (`.`, `work`, an empty one) - the working directory. Its
    # answer is absolute exactly when it came from an absolute folder, so any other answer is never used (A12).
    w = "" if IS_WINDOWS else (shutil.which("git") or "")
    return w if os.path.isabs(w) else ""


def _git(args: list[str], cwd: Path, timeout: float = GIT_TIMEOUT) -> tuple[int, str, str]:
    git = _git_exe()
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
    """True when this process runs elevated: an administrator token on Windows (upgrade.ps1 refuses to run elevated);
    root on Linux (the gateway refuses to run as root, and upgrade.sh's git/pip would create root-owned files in the
    clone and the venv)."""
    if not IS_WINDOWS:
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def upgrade_script() -> Path:
    """The upgrade script of this install: scripts/upgrade.ps1 on Windows, scripts/upgrade.sh on Linux."""
    return install_dir() / "scripts" / ("upgrade.ps1" if IS_WINDOWS else "upgrade.sh")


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
    if not repo_slug(repo):
        return no("update.repository in config.yaml is not owner/name of a repository.")
    if not (d / ".git").exists():
        return no("This installation is not a git clone of the project (its files were copied or deployed some other "
                  "way), so it cannot update itself. Update it the way it was installed.")
    script = upgrade_script()
    if not script.is_file():
        return no(f"{script.relative_to(d)} is missing from the install folder.")
    if not IS_WINDOWS and not shutil.which("bash"):
        return no("bash was not found: the Linux upgrade script (scripts/upgrade.sh) runs under bash.")
    rc, o, e = _git(["remote", "get-url", "origin"], d, timeout=15)
    if rc:
        return no("The install folder has no git remote named origin (" + (_first_line(e) or f"git exit {rc}") + ").")
    origin = o.strip()
    out["origin"] = redact_url(origin)
    if repo_slug(origin) != repo_slug(repo):
        return no(f"The clone's origin ({repo_slug(origin) or out['origin']}) is not the configured repository "
                  f"({repo}). Updates come only from update.repository.")
    want_host, got_host = host(settings), origin_host(origin)
    if want_host != "*" and got_host != want_host:
        # independent review 2026-12-08 (A7): the same owner/name on another host, a local or a UNC path is not the
        # configured repository
        return no(f"The clone's origin is on {got_host or 'a local or network path'}, not on {want_host} "
                  "(update.host). Updates come only from update.repository on update.host.")
    if elevated():
        if IS_WINDOWS:
            return no("The gateway runs elevated, and upgrade.ps1 refuses to run elevated (files created elevated "
                      "break Goose Web). Run scripts\\upgrade.ps1 from a normal PowerShell instead.")
        return no("The gateway runs as root, and the update must not (it would leave root-owned files in the install "
                  "folder and the venv). Run Goose Web as its own unprivileged account (scripts/install.sh does).")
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


def bash_exe() -> str:
    """The bash that runs scripts/upgrade.sh (Linux): an absolute system path, never one found in the working folder."""
    for p in ("/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which("bash") or "/bin/bash"


def command_line(settings, *, commit: str, log_path: Path, force: bool = False) -> list[str]:
    """Exactly what start() runs: the installed upgrade script with the checked commit - scripts/upgrade.ps1 under
    PowerShell on Windows, scripts/upgrade.sh under bash on Linux (spec 048).

    Spec 046 C2: `force` adds -Force, so the upgrade restarts the gateway without waiting for idle (the
    administrator was told which chats that interrupts). Without it the upgrade waits up to `update.wait_hours`."""
    if not IS_WINDOWS:
        line = [bash_exe(), str(install_dir() / "scripts" / "upgrade.sh"), "-Ref", commit, "-Detached"]
        if force:
            line.append("-Force")
        return line + ["-WaitHours", f"{wait_hours(settings):g}", "-Log", str(log_path)]
    line = [powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
            str(install_dir() / "scripts" / "upgrade.ps1"), "-Ref", commit, "-Detached"]
    if force:
        line.append("-Force")
    return line + ["-WaitHours", f"{wait_hours(settings):g}", "-Log", str(log_path)]


# ---------------------------------------------------------------------------------------------------- re-auth limit
def reauth_allowed(username: str) -> bool:
    now = time.time()
    q = [t for t in _failed.get(str(username).lower(), []) if now - t < REAUTH_WINDOW]
    _failed[str(username).lower()] = q
    return len(q) < MAX_FAILED_REAUTH


def note_failed_reauth(username: str) -> None:
    _failed.setdefault(str(username).lower(), []).append(time.time())


# ---------------------------------------------------------------------------------------------------- start
def start(settings, *, tag: str, commit: str, by: str, launch=None, force: bool = False) -> dict:
    """Start the upgrade to `tag` at `commit` - only the newest release, newer than this one, as a fresh check sees
    it now. `force` (spec 046 C2) does not wait for idle. Returns the recorded state. `launch` (tests) replaces
    subprocess.run for the launcher."""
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
        rc, _o, e = _git(["verify-tag", f"refs/tags/{tag}"], d, timeout=30)   # the tag ref, never a branch of that name
        if rc:
            raise UpdateError(f"The release tag {tag} has no valid signature (update.require_signed_tags is on): "
                              + (_first_line(e) or f"git exit {rc}"))
        # independent review 2026-12-08 (A3): the signature must be bound to what is installed - the signed tag
        # object's own name is this tag, and it points at exactly the commit the check found (a remote that lies about
        # the peeled commit, or a newer ref name on an old signed tag, is refused)
        rc, body, _e = _git(["cat-file", "tag", f"refs/tags/{tag}"], d, timeout=30)
        named = re.search(r"(?m)^tag (\S+)$", body or "") if rc == 0 else None
        rc2, peeled, _e2 = _git(["rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"], d, timeout=30)
        if not named or named.group(1) != tag:
            raise UpdateError(f"The signed tag object is not named {tag} (it says "
                              f"{named.group(1) if named else 'nothing'}); nothing was started.")
        if rc2 or peeled.strip().lower() != commit:
            raise UpdateError(f"The signed tag {tag} points at {peeled.strip()[:12] or '?'}, not at the commit the "
                              f"check found ({commit[:12]}); nothing was started.")
    logs = Path(settings.system_dir) / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_path = logs / f"update-{time.strftime('%Y%m%d-%H%M%S')}.log"
    st = {"startedAt": time.time(), "by": by, "from": __version__, "to": latest["version"], "tag": tag,
          "commit": commit, "log": str(log_path), "waitHours": wait_hours(settings), "reported": False,
          "force": bool(force)}
    _write_state(settings, st)
    cmd = command_line(settings, commit=commit, log_path=log_path, force=force)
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
    log.info("update: %s started the upgrade %s -> %s (%s %s)%s, log %s", by, __version__, latest["version"], tag,
             commit[:12], " FORCED (running chats are interrupted)" if force else "", log_path)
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
