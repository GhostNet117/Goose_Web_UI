"""Settings: defaults < config.yaml < environment (GOOSE_WEB__SECTION__KEY=value)."""
from __future__ import annotations

import copy
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import yaml

IS_WINDOWS = sys.platform == "win32"


def _default_profiles_root() -> str:
    if IS_WINDOWS:
        return r"C:\Goose_Web_Profiles"
    return os.environ.get("GOOSE_WEB_PROFILES", "/var/lib/goose-web/profiles")


def _find_goose() -> str:
    found = shutil.which("goose")
    if found:
        return found
    candidates = []
    if IS_WINDOWS:
        # Standard install locations only; a Goose installed anywhere else (e.g. C:\AI\Goose) is set with goose.binary.
        candidates += [os.path.expandvars(r"%LOCALAPPDATA%\Programs\Goose\resources\bin\goose.exe"),
                       os.path.expandvars(r"%ProgramFiles%\Goose\resources\bin\goose.exe"),
                       os.path.expandvars(r"%USERPROFILE%\.local\bin\goose.exe")]
    else:
        candidates += ["/usr/local/bin/goose", os.path.expanduser("~/.local/bin/goose")]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return "goose"


IS_LINUX = sys.platform.startswith("linux")


def sandbox_on(settings: "Settings") -> bool:
    """sandbox.enabled: true / false (also yes/no, on/off, 1/0), or "auto" (default, also when not set) = on for
    Windows and Linux (spec 048), where the sandbox exists (MXC: wxc-exec.exe on Windows, lxc-exec + bubblewrap on
    Linux). macOS has no backend: auto is off there.

    MX-7 (security review 2026-11-12): any other value (a typo such as "ture") counts as ON and is reported by
    sandbox_config_problems, so members' workers refuse to start (fail closed) instead of running unsandboxed."""
    v = _sandbox_enabled_value(settings)
    if v == "auto":
        return IS_WINDOWS or IS_LINUX
    return v in ("on", "invalid")


SANDBOX_ENABLED_ON = ("1", "true", "yes", "on")
SANDBOX_ENABLED_OFF = ("0", "false", "no", "off")


def _sandbox_enabled_value(settings: "Settings") -> str:
    """'auto' | 'on' | 'off' | 'invalid' for sandbox.enabled (not set / null / "" = auto, the default)."""
    v = settings.get("sandbox", "enabled", "auto")
    if v is None:
        return "auto"
    if isinstance(v, bool):
        return "on" if v else "off"
    if isinstance(v, int) and v in (0, 1):
        return "on" if v else "off"
    s = str(v).strip().lower()
    if s in ("", "auto"):
        return "auto"
    if s in SANDBOX_ENABLED_ON:
        return "on"
    if s in SANDBOX_ENABLED_OFF:
        return "off"
    return "invalid"


SANDBOX_BACKENDS = ("mxc", "appcontainer")
SANDBOX_FALLBACKS = ("none", "appcontainer")


def sandbox_backend(settings: "Settings") -> str:
    """sandbox.backend (spec 025): "mxc" (default, Microsoft Execution Containers) or "appcontainer" (spec 012).
    Anything else is "invalid": sandboxed workers then refuse to start (fail closed), never run unsandboxed."""
    v = str(settings.get("sandbox", "backend") or "mxc").strip().lower()
    return v if v in SANDBOX_BACKENDS else "invalid"


def sandbox_fallback(settings: "Settings") -> str:
    """sandbox.fallback (spec 025): "none" (default: MXC unavailable = fail closed) or "appcontainer"."""
    v = str(settings.get("sandbox", "fallback") or "none").strip().lower()
    return v if v in SANDBOX_FALLBACKS else "invalid"


def sandbox_desktop(settings: "Settings") -> str:
    """sandbox.desktop: "private" (default: where somebody is signed in to the gateway's account, members' agents
    are started on a desktop of the gateway's own, without that account's screen and clipboard) or "shared" (on
    the desktop of that account, as before 1.23.0). Anything else is "invalid" and counts as private."""
    v = str(settings.get("sandbox", "desktop") or "private").strip().lower()
    return v if v in ("private", "shared") else "invalid"


def sandbox_config_problems(settings: "Settings") -> list[str]:
    """Configuration errors of the sandbox section; each one makes sandboxed workers fail closed."""
    out = []
    if sandbox_desktop(settings) == "invalid":
        out.append(f"sandbox.desktop is {settings.get('sandbox', 'desktop')!r}; use one of: private, shared")
    if _sandbox_enabled_value(settings) == "invalid":
        out.append(f"sandbox.enabled is {settings.get('sandbox', 'enabled')!r}; use one of: auto, true, false "
                   "(members' agents do not start until it is fixed)")
    if sandbox_backend(settings) == "invalid":
        out.append(f"sandbox.backend is {settings.get('sandbox', 'backend')!r}; use one of: "
                   + ", ".join(SANDBOX_BACKENDS))
    elif not IS_WINDOWS and sandbox_backend(settings) == "appcontainer":
        out.append("sandbox.backend is 'appcontainer', which needs Windows; on Linux use 'mxc' (the bubblewrap "
                   "backend of the same MXC executor)")
    if sandbox_fallback(settings) == "invalid":
        out.append(f"sandbox.fallback is {settings.get('sandbox', 'fallback')!r}; use one of: "
                   + ", ".join(SANDBOX_FALLBACKS))
    elif not IS_WINDOWS and sandbox_fallback(settings) == "appcontainer":
        out.append("sandbox.fallback is 'appcontainer', which needs Windows; on Linux use 'none' (MXC unavailable "
                   "= members' agents do not start, fail closed)")
    net = str(settings.get("sandbox", "network") or "internet").strip().lower()
    if net not in ("none", "internet", "internet+lan"):
        out.append(f"sandbox.network is {net!r}; use one of: none, internet, internet+lan")
    for key, lo, hi in (("proxy_max_connections", 1, 4096), ("proxy_idle_seconds", 10, 86400)):
        try:
            n = int(settings.get("sandbox", key))
            if not lo <= n <= hi:
                raise ValueError
        except (TypeError, ValueError):
            out.append(f"sandbox.{key} is {settings.get('sandbox', key)!r}; use a number from {lo} to {hi}")
    return out


def extension_start_seconds(settings: "Settings") -> tuple[int, str]:
    """(seconds, problem) for the stdio start-up guard (FIX member-stdio-start-hang). 0 = off. A value that is not
    a whole number from 0 to 3600 is reported (`check`) and the default, 120, is used: a wrong value must not keep
    members' agents from starting."""
    raw = settings.get("sandbox", "extension_start_seconds")
    if raw is None or raw == "":
        return 120, ""
    try:
        if isinstance(raw, bool):
            raise ValueError
        n = int(raw)
        if float(raw) != n or not 0 <= n <= 3600:
            raise ValueError
        return n, ""
    except (TypeError, ValueError):
        return 120, (f"sandbox.extension_start_seconds is {raw!r}; use a whole number of seconds from 0 to 3600 "
                     "(0 = no start-up guard) - 120 is used")


def _whole_knob(settings: "Settings", section: str, key: str, default: int, lo: int, hi: int,
                hint: str = "") -> tuple[int, str]:
    """(value, problem) of a whole-number setting. A value that is not a whole number from lo to hi is reported
    (`check`) and the default is used."""
    raw = settings.get(section, key)
    if raw is None or raw == "":
        return default, ""
    try:
        if isinstance(raw, bool):
            raise ValueError
        n = int(raw)
        if float(raw) != n or not lo <= n <= hi:
            raise ValueError
        return n, ""
    except (TypeError, ValueError):
        return default, f"{section}.{key} is {raw!r}; use a whole number from {lo} to {hi}{hint} - {default} is used"


def session_unload(settings: "Settings") -> tuple[int, int, list[str]]:
    """FIX idle-sessions-keep-mcp-servers: (goose.session_unload_minutes, goose.max_loaded_sessions, problems).
    0 minutes = Goose Web never unloads a chat; 0 = no limit on the chats loaded per worker."""
    minutes, p1 = _whole_knob(settings, "goose", "session_unload_minutes", 30, 0, 10080, " (0 = never)")
    most, p2 = _whole_knob(settings, "goose", "max_loaded_sessions", 12, 0, 1000, " (0 = no limit)")
    return minutes, most, [p for p in (p1, p2) if p]


def orphan_reaper(settings: "Settings") -> tuple[bool, int, list[str]]:
    """FIX idle-sessions-keep-mcp-servers: (goose.orphan_reaper on, goose.orphan_grace_seconds, problems). Only
    `false` (or no, off, 0) turns the reaper off."""
    raw = settings.get("goose", "orphan_reaper")
    on = raw.strip().lower() not in ("false", "no", "off", "0") if isinstance(raw, str) else raw is None or bool(raw)
    grace, p = _whole_knob(settings, "goose", "orphan_grace_seconds", 120, 30, 86400)
    return on, grace, [p] if p else []


def python_socketpair_on(settings: "Settings") -> bool:
    """FIX mxc-asyncio-socketpair (1.26.2): sandbox.python_socketpair, default on. Only `false` (or no, off, 0)
    turns it off; anything else keeps it on (it gives members' Python programs nothing they could not do anyway)."""
    raw = settings.get("sandbox", "python_socketpair")
    if isinstance(raw, str):
        return raw.strip().lower() not in ("false", "no", "off", "0")
    return raw is None or bool(raw)


def sandbox_relay_problems(settings: "Settings") -> list[str]:
    """`sandbox.relays` entries that are left out (AC-6). Not among sandbox_config_problems: a relay that is not
    there can only mean less access, so members' agents still start; `check`, `sandbox status` and the gateway log
    name the entry."""
    relays = settings.get("sandbox", "relays") or []
    if not isinstance(relays, (list, tuple)):
        return [f"sandbox.relays is {relays!r}; use a list of host:port entries (no service is relayed)"]
    from .relay import target_problem
    out = []
    for t in relays:
        why = target_problem(t) if t else ""
        if why:
            out.append(f"sandbox.relays entry {t!r} is left out: {why}; use host:port, for example 127.0.0.1:4000")
    return out


def default_native_goose_root() -> str:
    """Where Goose keeps its profile when GOOSE_PATH_ROOT is not set (config/ and data/ live below it)."""
    if IS_WINDOWS:
        return os.path.join(os.environ.get("APPDATA", os.path.expanduser(r"~\AppData\Roaming")), "Block", "goose")
    return os.path.expanduser("~/.config/goose")


DEFAULTS: dict[str, Any] = {
    "server": {
        "host": "127.0.0.1",
        "port": 8710,
        "public_url": "",                 # e.g. https://goose.example.org (used for Origin checks + OIDC redirect)
        "trusted_proxies": ["127.0.0.1", "::1"],
        "allowed_origins": [],            # extra Origins allowed for the WebSocket (public_url is always allowed)
        # Host header allow-list (DNS-rebinding guard). Always allowed: the host name of public_url, localhost,
        # 127.0.0.1, ::1 and the bind address (server.host unless 0.0.0.0 / ::). Add other names users type
        # in the address bar here (no ports, no wildcards). Other Host values get "400 invalid host".
        "allowed_hosts": [],
        "max_upload_mb": 25,              # spec 039: 1..5120 (above counts as 5120); Admin > Settings overrides it
        "allow_elevated": False,          # Windows: refuse to run with an admin token (ownership guarantee)
        # normal | inherit. Task Scheduler starts a task below normal (CPU, I/O, memory) unless the task says
        # otherwise; a gateway left like that is starved whenever the computer is busy. normal = the gateway raises
        # what is below normal to normal at start (never higher). inherit = leave it as it was started.
        "priority": "normal",
        # HTTPS (tls.py, spec 015): auto | self-signed | files | off. auto = self-signed unless public_url is set
        # (then a reverse proxy terminates TLS). Admin > System > HTTPS overrides this. Applies at the next start.
        "tls": "auto",
        "tls_cert_file": "",              # mode files: PEM certificate (chain) and key, e.g. from a company CA
        "tls_key_file": "",
        "tls_names": [],                  # extra names/addresses for the self-signed certificate
    },
    # Logs (spec 015): every log Goose Web writes stays under max_disk_percent of the disk volume (logjanitor.py).
    "logs": {
        "max_disk_percent": 0.5,
        "check_minutes": 30,
        "activity": True,                 # user activity log, <system_dir>/logs/activity.jsonl (activity.py)
        "activity_file_mb": 20,
        "activity_files": 10,
        "gateway_file_mb": 10,
        "gateway_files": 5,
        "include_native_goose_logs": False,   # also trim the native profile's Goose logs (shared with Desktop)
        "audit_days": 365,                # audit table in the database
        "audit_max_rows": 500000,
    },
    # Spec 040: chats (and the files uploaded to them) are deleted after this many days without use; 0 = keep
    # forever; 1..3650. Admin > Settings overrides it (retention.py).
    "retention": {
        "chat_days": 180,
    },
    # Spec 041: what is deleted on the Files page waits this many days in the recycle folder of its location
    # (<location>\.goose-web-recycle) before it is removed for good; 1..365 (files.py).
    "files": {
        "recycle_days": 30,
    },
    "paths": {
        "profiles_root": _default_profiles_root(),
        "system_dir": "",                 # default: <profiles_root>/_system
    },
    "goose": {
        "binary": "",                     # default: auto-detect
        "idle_minutes": 30,               # stop a profile's worker after this long without clients or runs
        "start_timeout_seconds": 45,
        "session_load_timeout_seconds": 180,   # a chat Goose has not opened by then fails with -32000 (0 = wait forever)
        "native_scheduler": "auto",       # auto | on | off  (auto = off while Goose Desktop runs on the same profile)
        "extra_env": {},
        "default_workdir_native": "",     # admin native profile: default folder for new chats (default: home)
        # FIX idle-sessions-keep-mcp-servers: Goose keeps a chat's agent - with all of the profile's stdio MCP
        # servers - until the chat is closed. Close (unload) chats idle this long; 0 = never (unload.py)
        "session_unload_minutes": 30,
        "max_loaded_sessions": 12,        # per worker; beyond it the least recently used idle chats go at once; 0 = no limit
        "orphan_reaper": True,            # Windows: end MCP server processes Goose released but did not end (reaper.py)
        "orphan_grace_seconds": 120,      # ... once they have been cut off from the worker's goose for this long
    },
    # Windows: run every isolated non-admin user's worker in a sandbox of its own (spec 012, spec 025).
    "sandbox": {
        "enabled": "auto",                # auto = on for Windows and Linux, off elsewhere; true | false
        # mxc = Microsoft Execution Containers (mxc.py, spec 025, default) | appcontainer = Goose Web's own
        # AppContainer backend (sandbox.py, spec 012)
        "backend": "mxc",
        # MXC unavailable (not installed, altered, Windows too old, probe failed): none = members' agents do not
        # start (fail closed) | appcontainer = they start in the AppContainer backend (logged and audited)
        "fallback": "none",
        "network": "internet",            # none | internet | internet+lan (loopback is never reachable)
        # Where somebody is signed in to the gateway's account: private = members' agents start on a desktop of the
        # gateway's own (no view of that account's screen or clipboard) | shared = on that account's desktop
        "desktop": "private",
        "read_dirs": [],                  # extra program folders the workers may read and run (Python, node, uv, git)
        # FIX member-stdio-start-hang (1.26.1): a team's stdio extensions start through Goose Web's start-up guard
        # (stdio_guard.py, on the members' Python from read_dirs); the server gets this many seconds to answer
        # initialize. 0 = no guard.
        "extension_start_seconds": 120,
        # FIX mxc-asyncio-socketpair (1.26.2): Python programs in an MXC member's sandbox get socket.socketpair() -
        # asyncio's wake-up channel, otherwise a loopback connection the sandbox may not make - through the member's
        # egress proxy (Goose Web's sitecustomize.py in <profile>/.goose-web/python, first on PYTHONPATH). false = off
        "python_socketpair": True,
        # local services sandboxed workers may reach, e.g. ["127.0.0.1:4000"]: AppContainer through relay.py, MXC
        # through the member's egress proxy (egress.py)
        "relays": [],
        "mxc_dir": "",                    # default: <install folder>/vendor/mxc (goose-web sandbox install-mxc)
        "proxy_max_connections": 64,      # MXC egress proxy: concurrent connections per member
        "proxy_idle_seconds": 900,        # MXC egress proxy: a connection without traffic this long is closed
    },
    # Host tools (hosttools.py, spec 035): servers the gateway runs for sandboxed (MXC) members, outside their sandbox,
    # lent to the teams that have them, tool by tool. Defined only here, never from the web page:
    #   servers: {<name>: {from_extension: <your Goose extension> | command: [program, args...],
    #                      tools: [<tools members may use>], env: {NAME: value}, timeout: 300, description: ...}}
    "host_tools": {
        "idle_minutes": 10,               # a member's host-tool process stops after this long without a call
        "max_calls_per_minute": 60,       # per member and host tool (a definition may set its own)
        "max_concurrent": 4,              # calls at once, per member and host tool
        "servers": {},
    },
    # Prompt guard (guard.py, spec 018): the local Prompt Guard 2 22M classifier. Teams switch the guard on in
    # Admin > Teams; these are the classifier's knobs. Nothing loads while no team (and not the admins) uses it.
    "guard": {
        "threshold": 0.5,                 # block when the malicious probability is at least this
        "min_chars": 16,                  # shorter text is not classified (rules still apply)
        "window_tokens": 128,             # tokens per window (the model reads at most 512; shorter is much cheaper)
        "window_overlap": 16,             # tokens shared by consecutive windows
        "max_windows": 48,                # windows scored per text (all of them); more = not inspected
        "max_input_chars": 16000,         # longer text is not classified: guarded prompts refused, tool calls asked
        "timeout_ms": 10000,              # slower than this = unavailable: allowed (fail open) and audited
        "rules_timeout_ms": 1500,         # rule matching deadline (child process); slower = blocked (fail closed)
        "rule_matchers": 2,               # matcher processes, kept warm (more = more concurrent checks)
        "load_timeout_s": 60,
        "threads": 4,                     # ONNX Runtime threads for one inference (capped at the CPU count)
        "cache_size": 2048,               # scores remembered by content hash
        "warm_up": True,                  # load the model at start-up when some guard is on
        "model_dir": "",                  # default: <system_dir>/models/prompt-guard-2-22m
        "model_url": "",                  # override of the pinned package URL (https)
        "model_sha256": "",               # its SHA-256 (required with model_url)
        # Classification endpoint (classifyapi.py, spec 026): Goose's own prompt injection detection asks it, for
        # every profile (Goose Web chats, Goose Desktop, the goose CLI, scheduled recipes). Loopback only, its own
        # port, one token per profile. 0 = no endpoint (Goose-native detection then uses patterns only).
        "classifier_port": 8711,
        # Goose-native security also for the administrator's own (native) Goose profile, the one Goose Desktop, the
        # CLI and scheduled recipes share. false = Goose Web never changes that profile; members' profiles are still
        # managed. The test suite sets it to false, so a gateway started by a test never touches a real Goose profile.
        "native_profile": True,
        "classifier_timeout_ms": 4000,    # answer within this or 503 (Goose waits 5 s and does not retry)
        "classifier_max_pieces": 4,       # a text longer than max_input_chars is scored in this many pieces; a text
                                          # that needs more is refused (413), never reported safe
        "classifier_max_body_kb": 256,    # larger request bodies are refused (413)
        "classifier_rate_per_minute": 600,   # requests per profile per minute (429 beyond)
        # Spec 043: pin Goose's master switch (SECURITY_PROMPT_ENABLED_OVERRIDE=true) in the Windows user environment
        # of the gateway's account, so Goose Desktop, the CLI and scheduled tasks cannot be switched off by an edit
        # of config.yaml. false = never touch the user environment. The test suite sets it to false.
        "native_env": True,
        # Spec 043: re-check the administrator's Goose profile (settings, the pin, Code Mode) this often; a change
        # made outside Admin > Prompt guard is put back. Cheap when nothing changed (Goose is not started). 0 = only
        # at start and when the settings change.
        "native_check_minutes": 5,
        # Spec 043: a guarded chat's tool result is scored in at most this many pieces of max_input_chars (only for
        # guards with "Check tool results" on); the rest of a longer result is not inspected (audited).
        "result_max_pieces": 4,
    },
    # Spec 044: Admin > Settings > Updates. Releases are the v<major>.<minor>.<patch> tags of `repository`; the
    # install's git origin must be that repository. The update itself is scripts/upgrade.ps1, started detached.
    "update": {
        "enabled": True,
        "repository": "GhostNet117/Goose_Web_UI",   # owner/name of the repository releases come from
        "host": "github.com",             # the host it must be on ("*" = any host or a local path: mirrors, tests)
        "wait_hours": 12,                 # the upgrade waits this long for nothing to run in Goose Web, then gives up
        "require_signed_tags": False,     # true = the release tag must pass `git verify-tag` (signed tags only)
    },
    # Spec 046: the model gateway - the one loopback endpoint a sandboxed member reaches its external models through.
    # Off by default: an existing installation changes in no way. `routes` is the whole allow-list and names a
    # credential id (never a value); see CONFIGURATION.md.
    "modelgw": {
        "enabled": False,
        "port": 0,                        # 0 = OS-assigned; a fixed port is derived into sandbox.relays either way
        "upstream_timeout_s": 900,        # how long one upstream call may take (10 to 3600)
        "rate_per_minute": 240,           # per member, before 429 (10 to 100000)
        "max_connections": 256,
        "routes": [],
    },
    # Spec 046 C: updating the goose binary from Admin > Settings > Updates. `script` is this box's own installer;
    # none is configured by default (the page then says so and starts nothing).
    "goose_update": {
        "script": "",
        "repository": "block/goose",      # owner/name the newest release is read from
    },
    # Running elsewhere (spec 020, elsewhere.py): administrators see, read-only, the native profile's sessions that
    # Goose Desktop, the goose CLI or a scheduled job are writing. The native sessions.db is only read (read-only
    # connection), only when it changed, and only while an administrator has Goose Web open.
    "elsewhere": {
        "enabled": True,
        "poll_seconds": 20,               # how often the database's size/time is checked (min 5)
        "active_minutes": 5,              # a prompt / tool result without the model's answer this long = not running
        "stale_minutes": 30,              # a tool call without any write for this long = not running any more
        "done_hours": 24,                 # Done: sessions finished elsewhere while nobody watched, looked back this far
        "max_items": 40,                  # entries (groups) in the list
    },
    "auth": {
        "session_hours": 8,               # how long a sign-in lasts; 8 is also the most (spec 032)
        "remember_hours": 24,             # "Keep me signed in" lasts this long; 0 = no checkbox; 24 is the most (spec 037)
        "idle_minutes": 0,                # end a sign-in no browser has used for this long; 0 = off (5 to 480)
        "lockout_threshold": 8,
        "lockout_minutes": 15,
        "min_password_length": 12,        # never below 12 (strong-password floor, security.PASSWORD_MIN_LENGTH)
        # Block a client address after this many consecutive failed sign-ins within the window (0 = off).
        "ip_block_threshold": 10,
        "ip_block_window_days": 30,
        "ip_block_days": 30,              # how long a block lasts; 0 = until an administrator unblocks it
        "ip_block_exempt": [],            # addresses/networks never blocked (trusted proxies always are)
    },
    "notify": {
        # Personal notification webhooks may only reach public internet addresses: loopback, private (RFC 1918,
        # ULA), link-local, CGNAT, reserved, multicast and unspecified targets are refused (SSRF guard).
        # Set true only if users really need internal targets such as a self-hosted ntfy on the LAN.
        "allow_private_targets": False,
    },
    "host_tasks": {
        "enabled": True,
        "path_filter": "\\*",             # Task Scheduler folder filter; \Microsoft\* is always excluded
    },
}


def _deep_merge(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _coerce(value: str) -> Any:
    low = value.strip().lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    try:
        return int(value)
    except ValueError:
        pass
    if value.startswith("[") or value.startswith("{"):
        try:
            return yaml.safe_load(value)
        except yaml.YAMLError:
            return value
    return value


class Settings:
    def __init__(self, data: dict, source: str | None):
        self.data = data
        self.source = source
        # review 2026-11-12, D-6: what load_settings met that no setting answers to (a mistyped name is otherwise
        # a setting that silently keeps its default), and what the environment set over the file
        self.unknown: list[str] = []
        self.overrides: list[str] = []

    def get(self, section: str, key: str, default: Any = None) -> Any:
        return self.data.get(section, {}).get(key, default)

    @property
    def profiles_root(self) -> Path:
        return Path(self.get("paths", "profiles_root"))

    @property
    def system_dir(self) -> Path:
        sd = self.get("paths", "system_dir")
        return Path(sd) if sd else self.profiles_root / "_system"

    @property
    def goose_binary(self) -> str:
        return self.get("goose", "binary") or _find_goose()

    @property
    def public_url(self) -> str:
        return (self.get("server", "public_url") or "").rstrip("/")


class ConfigError(SystemExit):
    """A configuration file that was asked for explicitly is missing (A-10). A SystemExit, so the command line
    stops with the message and exit code 1 and no caller can quietly carry on with another configuration."""

    def __init__(self, message: str):
        super().__init__(f"goose-web: {message}")
        self.message = message


def config_path_candidates(explicit: str | None) -> list[Path]:
    """The configuration file to read, as a one-element list (empty = built-in defaults only).

    An explicit --config path, or else GOOSE_WEB_CONFIG, is the only candidate when given: it must exist, it is
    never replaced by another file (a typo must not make the gateway open the production configuration).
    Only when neither is given is the default <profiles_root>/_system/config.yaml used, if it exists."""
    if explicit:
        return [Path(explicit)]
    if os.environ.get("GOOSE_WEB_CONFIG"):
        return [Path(os.environ["GOOSE_WEB_CONFIG"])]
    return [Path(_default_profiles_root()) / "_system" / "config.yaml"]


def load_settings(explicit: str | None = None) -> Settings:
    data = copy.deepcopy(DEFAULTS)
    source = None
    unknown: list[str] = []
    overrides: list[str] = []
    for p in config_path_candidates(explicit):
        if not p.is_file():
            if explicit:
                raise ConfigError(f"config file not found: {p} (--config). Check the path; Goose Web does not "
                                  "fall back to another configuration.")
            if os.environ.get("GOOSE_WEB_CONFIG"):
                raise ConfigError(f"config file not found: {p} (GOOSE_WEB_CONFIG). Check the path; Goose Web "
                                  "does not fall back to another configuration.")
            continue
        with open(p, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        unknown += unknown_settings(raw)
        data = _deep_merge(data, raw)
        source = str(p)
    for k, v in sorted(os.environ.items()):
        if not k.startswith("GOOSE_WEB__"):
            continue
        parts = k[len("GOOSE_WEB__"):].lower().split("__")
        if len(parts) == 2:
            data.setdefault(parts[0], {})[parts[1]] = _coerce(v)
            overrides.append(f"{parts[0]}.{parts[1]} ({k})")
            if parts[1] not in (DEFAULTS.get(parts[0]) or {}):
                unknown.append(f"{parts[0]}.{parts[1]} (environment variable {k})")
        else:
            unknown.append(f"environment variable {k} (ignored: the name must be GOOSE_WEB__SECTION__KEY)")
    s = Settings(data, source)
    s.unknown, s.overrides = unknown, overrides
    return s


# Settings that existed once: named with the reason when a configuration file still has them.
REMOVED_SETTINGS = {
    ("auth", "remember_days"): "removed in 1.25.0; \"keep me signed in\" now lasts auth.remember_hours, 24 hours at "
                               "most (0 = off) - use that setting instead",
}


def unknown_settings(raw: Any) -> list[str]:
    """The names in a configuration file that no setting answers to: "section" or "section.key"."""
    if not isinstance(raw, dict):
        return ["(the file is not a mapping of sections)"]
    out = []
    for sec, val in raw.items():
        if sec not in DEFAULTS:
            out.append(str(sec))
        elif isinstance(val, dict):
            out += [f"{sec}.{k}" + (f" ({REMOVED_SETTINGS[(sec, k)]})" if (sec, k) in REMOVED_SETTINGS else "")
                    for k in val if k not in DEFAULTS[sec]]
        elif val is not None:
            out.append(f"{sec} (must be a section with settings below it)")
    return out
