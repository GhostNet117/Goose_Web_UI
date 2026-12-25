"""Command line: `python -m goose_web [serve|init|user|check|version]`."""
from __future__ import annotations

import argparse
import logging
import logging.handlers
import os
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any

from . import __version__


def _setup_logging(settings) -> None:
    logdir = settings.system_dir / "logs"
    logdir.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    mb = float(settings.get("logs", "gateway_file_mb") or 10)
    fh = logging.handlers.RotatingFileHandler(logdir / "gateway.log", maxBytes=int(mb * 1024 * 1024),
                                              backupCount=max(1, int(settings.get("logs", "gateway_files") or 5)),
                                              encoding="utf-8")
    fh.setFormatter(fmt)
    root = logging.getLogger()
    root.handlers[:] = [fh]
    if sys.stderr is not None and not getattr(sys.stderr, "_gw_null", False):
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)
    root.setLevel(os.environ.get("GOOSE_WEB_LOG_LEVEL", "INFO").upper())
    for noisy in ("httpx", "httpcore", "websockets", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    from . import activity
    activity.setup(logdir, float(settings.get("logs", "activity_file_mb") or 20),
                   int(settings.get("logs", "activity_files") or 10), bool(settings.get("logs", "activity")))


def _tls_override(settings, readonly: bool = False) -> dict | None:
    """The Admin UI's HTTPS choice (settings table), if the database exists already.

    readonly (review 2026-11-12, D-1): `goose-web check` runs with the NEW code next to the OLD gateway during an
    upgrade. Opening the database the normal way would migrate it under the running gateway, before the upgrade
    decided to go ahead; check therefore only reads it."""
    dbp = settings.system_dir / "goose-web.db"
    if not dbp.exists():
        return None
    if readonly:
        import json
        import sqlite3
        try:
            con = sqlite3.connect(dbp.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
            try:
                row = con.execute("SELECT value FROM settings WHERE key='tls'").fetchone()
            finally:
                con.close()
            v = json.loads(row[0]) if row else None
        except (sqlite3.Error, ValueError):
            return None
        return v if isinstance(v, dict) else None
    from .db import Database
    db = Database(dbp)
    try:
        v = db.get_setting("tls")
    finally:
        db.close()
    return v if isinstance(v, dict) else None


WINDOWS_ONLY = ("Goose Web runs on Windows and Linux only: macOS has no per-user sandbox yet, so team members' "
                "agents would share this account with full access to every profile. See docs/ADMINISTRATION.md "
                "section 2. Releases up to 1.12.0 ran on Linux and macOS but are unsupported.")
# Spec 048: Linux is supported (MXC's bubblewrap backend + egress proxy, scripts/install.sh, scripts/upgrade.sh).
# Only macOS (and other platforms) are refused.


def platform_supported() -> bool:
    return sys.platform == "win32" or sys.platform.startswith("linux")


def _apply_priority(settings) -> dict | None:
    """FIX gateway-below-normal-priority: a gateway started by Task Scheduler runs below normal (CPU class, I/O and
    memory priority) unless the task asks for more, and is then starved whenever the computer is busy. Raise what
    is below normal to normal, before anything is started (children get what the gateway has). server.priority:
    inherit leaves it alone. Logged; never fatal. -> the result of winsec.ensure_normal_priority, None = left alone."""
    from . import winsec
    log = logging.getLogger("goose_web")
    text = lambda p: f"CPU {p['cpu']}, I/O {p['io']}, memory {p['memory']}"   # noqa: E731
    if str(settings.get("server", "priority") or "normal").strip().lower() == "inherit":
        log.info("process priority: left as started (server.priority: inherit): %s", text(winsec.process_priority()))
        return None
    r = winsec.ensure_normal_priority()
    if r["changed"]:
        log.info("process priority: raised to normal (%s). It was started with %s - Task Scheduler's default for a "
                 "task without a priority; now %s", ", ".join(r["changed"]), text(r["before"]), text(r["after"]))
    for e in r["errors"]:
        log.warning("process priority: could not be raised to normal (%s); the gateway may be slow while the "
                    "computer is busy. Register the task with priority 4 (scripts\\register-service.ps1).", e)
    return r


def cmd_serve(args, settings) -> int:
    if not platform_supported():
        print("goose-web: " + WINDOWS_ONLY, file=sys.stderr)
        return 3
    from . import winsec
    winsec.ensure_unelevated(bool(settings.get("server", "allow_elevated")))
    _setup_logging(settings)
    _apply_priority(settings)
    import uvicorn
    from .app import create_app
    host = args.host or settings.get("server", "host")
    port = int(args.port or settings.get("server", "port"))
    settings.data.setdefault("server", {})["host"] = host  # a --host override joins the Host allow-list too
    from . import tls
    mode, certfile, keyfile = tls.server_files(settings, _tls_override(settings))
    logging.getLogger("goose_web").info("starting on %s://%s:%s as %s (integrity %s), profiles %s",
                                        "https" if certfile else "http", host, port, winsec.current_user(),
                                        winsec.integrity_level(), settings.profiles_root)
    for u in getattr(settings, "unknown", []):       # D-6: a mistyped setting silently keeps its default
        logging.getLogger("goose_web").warning("configuration: no setting is called %s - it has no effect "
                                               "(a mistyped name?)", u)
    if getattr(settings, "overrides", []):
        logging.getLogger("goose_web").warning("configuration: set by the environment, over the file: %s",
                                               ", ".join(settings.overrides))
    config = uvicorn.Config(create_app(settings), host=host, port=port, log_config=None, proxy_headers=False,
                            ws_max_size=64 * 1024 * 1024, ws_ping_interval=25, ws_ping_timeout=60,
                            timeout_keep_alive=30, server_header=False, date_header=True,
                            timeout_graceful_shutdown=10, ssl_certfile=certfile or None, ssl_keyfile=keyfile or None)
    # this start got as far as serving: an older failure is no longer news
    for old in {Path(settings.system_dir) / "logs" / "startup-error.log", _startup_error_file(_RUN.get("argv") or [])}:
        try:
            old.unlink()
        except OSError:
            pass
    config.load()                       # builds the SSL context now, so renewals can load new certificates into it
    tls.activate(config.ssl if certfile else None, mode, certfile, keyfile)
    uvicorn.Server(config).run()
    return 0


def cmd_tls(args, settings) -> int:
    """Spec 015: built-in HTTPS certificate - status, renew now, export the CA, or trust it (Windows, this user)."""
    from . import tls
    override = _tls_override(settings)
    if args.action in ("status", "renew"):
        if args.action == "renew" or tls.configured(settings, override)["effective"] == "self-signed":
            st = tls.ensure(settings, force=args.action == "renew")
            if st.get("renewed"):
                print(f"Certificate {'renewed' if args.action == 'renew' else 'created/renewed'}: {st['reason']}. "
                      "A running gateway loads it within its next check (or restart it).")
        st = tls.status(settings, override)
        print(f"HTTPS mode: {st['mode']} (effective: {st['effective']}, from {st.get('source', 'config')})")
        for label, key in (("Server certificate", "cert"), ("Local CA", "ca")):
            c = st.get(key)
            if c and not c.get("error"):
                print(f"{label}: {c['subject']}; valid until {c['notAfter'][:10]} ({c['daysLeft']} days); "
                      f"SHA-256 {c['sha256']}")
                if c.get("dns") or c.get("ips"):
                    print("  names: " + ", ".join(c["dns"] + c["ips"]))
        print("Names this machine needs: " + ", ".join(st["wantedNames"]))
        if (tls.tls_dir(settings) / "ca.crt").exists():
            print(f"CA file to trust on client machines: {tls.tls_dir(settings) / 'ca.crt'} (also served at /tls/ca.crt)")
        return 0
    ca = tls.tls_dir(settings) / "ca.crt"
    if not ca.exists():
        tls.ensure(settings)
    if args.action == "export-ca":
        out = Path(args.path or "goose-web-ca.crt")
        out.write_bytes(ca.read_bytes())
        print(f"Wrote {out}")
        return 0
    if args.action == "trust":
        if os.name != "nt":
            print(f"Add {ca} to the system trust store (e.g. /usr/local/share/ca-certificates + update-ca-certificates).")
            return 1
        import subprocess
        # Current user's Trusted Root store: no admin rights needed; Windows asks for confirmation once.
        certutil = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "certutil.exe")
        r = subprocess.run([certutil, "-user", "-addstore", "Root", str(ca)], capture_output=True, text=True)
        print(r.stdout.strip() or r.stderr.strip())
        return r.returncode
    return 2


def _resolve_native_root(value: str | None, settings) -> str:
    from .config import default_native_goose_root
    if not value or value == "auto":
        # Goose's own GOOSE_PATH_ROOT (a custom appdata folder such as C:\AI\Goose_appdata) wins over the default.
        for cand in (os.environ.get("GOOSE_PATH_ROOT") or "", default_native_goose_root()):
            if cand and Path(cand, "config").is_dir():
                return cand
        value = "fresh"
    if value == "fresh":
        p = settings.profiles_root / "appdata"
        for sub in ("config", "data", "state"):
            (p / sub).mkdir(parents=True, exist_ok=True)
        return str(p)
    p = Path(value)
    if p.name.lower() == "config" and (p / "config.yaml").exists():
        p = p.parent  # accept ...\goose\config as well as ...\goose
    if not p.is_dir():
        raise SystemExit(f"Goose profile folder not found: {p}")
    return str(p)


# Symbols that survive copy/paste and shells (no quotes, $, `, \, %, !, # or spaces).
_PW_SYMBOLS = "-_.+=@"


def generate_admin_password(length: int = 20) -> str:
    """A random initial admin password (GW-09) that always satisfies security.password_problems."""
    import secrets
    import string

    from . import security
    alphabet = string.ascii_letters + string.digits + _PW_SYMBOLS
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(max(length, 16)))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
                and any(c in _PW_SYMBOLS for c in pw) and not security.password_problems(pw, 16)):
            return pw


def _read_password_file(path: str) -> str:
    """First line of a file (or of stdin for '-'), e.g. a password file. Trailing CR/LF is removed."""
    if path == "-":
        line = sys.stdin.readline()
    else:
        with open(path, encoding="utf-8") as fh:
            line = fh.readline()
    pw = line.rstrip("\r\n")
    if not pw:
        raise SystemExit(f"empty password in {'stdin' if path == '-' else path}")
    return pw


def _print_initial_password(name: str, pw: str) -> None:
    bar = "=" * 72
    print(bar)
    print(f"  Initial password for admin '{name}' (shown ONLY this once - store it now):")
    print()
    print(f"      {pw}")
    print()
    print("  Sign in with it and choose a new password; the change is enforced at first sign-in.")
    print("  Lost it? Reset it with: goose-web user reset " + name)
    print(bar)
    sys.stdout.flush()


def cmd_init(args, settings) -> int:
    from . import security
    from .db import Database
    settings.system_dir.mkdir(parents=True, exist_ok=True)
    db = Database(settings.system_dir / "goose-web.db")
    native = _resolve_native_root(args.native_root, settings)
    if not db.get_setting("native_root") or args.force:
        db.set_setting("native_root", native)
    if db.users() and not args.force:
        print(f"Already initialised ({len(db.users())} users). Native profile: {db.get_setting('native_root')}")
        return 0
    name = security.safe_name(args.admin or os.environ.get("USERNAME") or os.environ.get("USER") or "admin")
    existing = db.user_by_name(name)
    generated = False
    if args.password_file:
        password = _read_password_file(args.password_file)
    elif args.password:
        password = args.password
    else:
        password, generated = generate_admin_password(), True
    if not generated:
        problems = security.password_problems(password, int(settings.get("auth", "min_password_length")
                                                            or security.PASSWORD_MIN_LENGTH), name)
        if problems:
            print(f"warning: the given admin password {'; '.join(problems)} (it must be changed at first "
                  "sign-in anyway)", file=sys.stderr)
    pw_hash = security.hash_password(password)
    if existing:
        db.update_user(existing["id"], role="admin", password_hash=pw_hash, must_change_pw=1, profile_mode="native",
                       profile_path=native, auth_source="local", disabled=0)
    else:
        db.create_user(username=name, display_name=name, role="admin", auth_source="local", password_hash=pw_hash,
                       must_change_pw=1, profile_mode="native", profile_path=native)
    if not db.query("SELECT id FROM teams"):
        import json
        import time
        from .policy import NEW_TEAM_POLICY
        db.execute("INSERT INTO teams(name, description, policy, created_at) VALUES(?,?,?,?)",
                   ("Everyone", "Default team for new users. Starts with nothing allowed: choose its providers, models and "
                    "approval modes in Admin > Teams.", json.dumps(NEW_TEAM_POLICY),
                    time.time()))
        db.set_setting("default_team_id", db.one("SELECT id FROM teams WHERE name='Everyone'")["id"])
    db.audit("system.init", target=name, detail={"native_root": native, "generated_password": generated})
    print(f"Admin '{name}' created (password must be changed at first sign-in). Native profile: {native}")
    if generated:
        _print_initial_password(name, password)
    return 0


def cmd_native_root(args, settings) -> int:
    """Show or move the native Goose profile (the Goose appdata folder: <root>\\config, <root>\\data) after install."""
    from .db import Database
    db = Database(settings.system_dir / "goose-web.db")
    old = db.get_setting("native_root") or ""
    if not args.path:
        print(f"Native Goose profile: {old or '(not set)'}")
        return 0
    p = Path(args.path)
    if p.name.lower() == "config" and (p / "config.yaml").exists():
        p = p.parent
    if not (p / "config").is_dir():
        print(f"error: {p} has no config folder; point to the Goose appdata folder that contains config\\ and data\\",
              file=sys.stderr)
        return 2
    new = str(p)
    norm = lambda s: os.path.normcase(os.path.normpath(s)) if s else ""  # noqa: E731
    users = [u for u in db.users() if u["profile_mode"] == "native"
             and (not u["profile_path"] or norm(u["profile_path"]) == norm(old))]
    db.set_setting("native_root", new)
    for u in users:
        db.update_user(u["id"], profile_path=new)
    db.audit("system.native_root", target=new, detail={"old": old, "users": [u["username"] for u in users]})
    print(f"Native Goose profile: {old or '(not set)'} -> {new}; updated {len(users)} native user(s): "
          f"{', '.join(u['username'] for u in users) or '-'}. Restart the gateway to apply.")
    print("Goose Desktop on this account must use the same folder: set the user environment variable "
          f"GOOSE_PATH_ROOT={new} (leave it unset for the default %APPDATA%\\Block\\goose).")
    return 0


def cmd_native_hints(args, settings) -> int:
    """Managed native hints (spec 011): Goose Web writes a native user's composed hints (personal + assigned + team
    documents) into the native profile's config/.goosehints, which Goose Desktop, the CLI and schedules load too."""
    import time
    from .db import Database
    from .profiles import NATIVE_HINTS_SETTING, Profiles, written_by_goose_web
    db = Database(settings.system_dir / "goose-web.db")
    prof = Profiles(settings, db)
    owner = db.get_setting(NATIVE_HINTS_SETTING)
    if args.action == "status":
        u = db.user_by_id(int(owner)) if owner not in (None, "") else None
        print(f"Managed native hints: {'ON for ' + u['username'] if u else 'off'}")
        for n in [x for x in db.users() if x["profile_mode"] == "native"]:
            sec = prof.hint_sections(n)
            print(f"  native user {n['username']}: team {sec['team']['name'] if sec['team'] else '-'}, "
                  f"{len(sec['user'])} assigned + {len(sec['teamDocs'])} team document(s), file {prof.native_hints_path(n)}")
        return 0
    if args.action == "disable":
        db.execute("DELETE FROM settings WHERE key=?", (NATIVE_HINTS_SETTING,))
        db.audit("hints.native.unmanaged", target=str(owner or ""))
        print("Managed native hints: off. The native .goosehints keeps its current text; edit it in Settings > Goose "
              "hints or directly. Earlier versions: " + str(settings.system_dir / "backups" / "native-hints"))
        return 0
    # enable
    u = db.user_by_name(args.user or "")
    if not u or u["profile_mode"] != "native":
        print(f"error: {args.user!r} is not a native-profile user", file=sys.stderr)
        return 2
    team = None
    if args.team:
        team = db.one("SELECT * FROM teams WHERE name=?", (args.team,))
        if not team:
            import json
            from .policy import NEW_TEAM_POLICY
            tid = db.execute("INSERT INTO teams(name, description, policy, created_at) VALUES(?,?,?,?)",
                             (args.team, "Administrators (created by goose-web native-hints)",
                              json.dumps(NEW_TEAM_POLICY), time.time()))
            team = db.one("SELECT * FROM teams WHERE id=?", (tid,))
            print(f"Created team {args.team!r} (administrators bypass team policies; non-admin members get nothing "
                  "until you allow it on its Experience page)")
        cur = db.user_team(u["id"])
        if cur and cur["id"] != team["id"]:
            print(f"Moving {u['username']} from team {cur['name']!r} to {team['name']!r} (one team per user)")
        db.set_user_team(u["id"], team["id"])
    adopted = None
    if args.adopt:
        text = prof.read_native_hints(u)
        if not text.strip():
            print("Nothing to adopt: the native .goosehints is empty or missing.")
        elif written_by_goose_web(text):   # the header of 1.7.0 - 1.28.1 or, since spec 042, the precedence note
            print("Not adopted: the native .goosehints is already written by Goose Web.")
        else:
            name = args.doc_name or f"{u['username']} goose hints"
            base, i = name, 2
            while db.one("SELECT id FROM hints_docs WHERE name=?", (name,)):
                name, i = f"{base} ({i})", i + 1
            hid = db.execute("INSERT INTO hints_docs(name, description, content, updated_at) VALUES(?,?,?,?)",
                             (name, f"Adopted from {prof.native_hints_path(u)} on {time.strftime('%Y-%m-%d')}",
                              text, time.time()))
            if team:
                db.execute("INSERT OR IGNORE INTO team_hints(team_id, hints_id) VALUES(?,?)", (team["id"], hid))
            else:
                db.execute("INSERT OR IGNORE INTO user_hints(user_id, hints_id) VALUES(?,?)", (u["id"], hid))
            adopted = name
            print(f"Adopted the current .goosehints as hints document {name!r} "
                  f"(assigned to {'team ' + team['name'] if team else 'user ' + u['username']})")
    db.set_setting(NATIVE_HINTS_SETTING, u["id"])
    u = db.user_by_id(u["id"])
    before = prof.read_native_hints(u)
    prof.write_hints(u)
    changed = prof.read_native_hints(u) != before
    db.audit("hints.native.managed", target=u["username"], detail={"team": team["name"] if team else None,
                                                                   "adopted": adopted, "rewritten": changed})
    print(f"Managed native hints: ON for {u['username']}. {prof.native_hints_path(u)} "
          f"{'rewritten (previous version backed up to ' + str(settings.system_dir / 'backups' / 'native-hints') + ')' if changed else 'unchanged'}.")
    if not adopted and not args.adopt and before.strip() and not written_by_goose_web(before):
        print("warning: the previous text was replaced, not adopted (use --adopt to keep it as a document). "
              "It is in the backup folder above.")
    return 0


def _print_sandbox_summary(settings, refresh: bool = True) -> bool:
    """Spec 025 R1/R3: backend, fallback, MXC executor / signature / Windows build / probe, proxy settings. True when
    sandboxed members' agents can start."""
    from . import mxc
    sm = mxc.summary(settings, refresh=refresh)
    print(f"Sandbox: {'ON' if sm['enabled'] else 'off'} (sandbox.enabled); backend: {sm['backend']}"
          + (f" (configured {sm['configuredBackend']!r})" if sm["backend"] != sm["configuredBackend"] else "")
          + f"; fallback: {sm['fallback']}; network: {sm['network']}")
    for p in sm["problems"]:
        print(f"[!!] configuration: {p}")
    m = sm.get("mxc")
    if m:
        sig = m.get("signature") or {}
        inst = m.get("installed") or {}
        print(f"[{'OK' if m['available'] else '!!'}] MXC: {'available' if m['available'] else 'UNAVAILABLE'}"
              + ("" if m["available"] else f" - {m['reason']}"))
        print(f"     executor: {m['exe']} (pinned {mxc.MXC_PIN['exe']} {m['version']} from {mxc.MXC_PIN['package']}, "
              f"request contract {m['contract']}"
              + (f", installed {inst.get('installed')}" if inst.get("installed") else "") + ")")
        if sig and mxc.IS_WINDOWS:
            print(f"     signature: {sig.get('status')} - {sig.get('subject') or '-'}")
        probe = m.get("probe") or {}
        if mxc.IS_WINDOWS:
            print(f"     Windows build: {m['build']} (MXC needs {mxc.MIN_BUILD[0]}.{mxc.MIN_BUILD[1]}+); probe: "
                  + (f"tier {probe.get('tier')}" + (f", warnings {probe.get('warnings')}" if probe.get("warnings") else "")
                     if probe else "not run"))
        else:
            caps = ", ".join(str(c) for c in (probe.get("capabilities") or [])) or "-"
            print(f"     Linux kernel: {m['build']}; bubblewrap backend: "
                  + ("yes" if probe.get("bubblewrap") else "NO") + f"; capabilities: {caps}")
            ap = mxc.apparmor_problem(m.get("exe") or None)
            print("     AppArmor (apparmor_restrict_unprivileged_userns): " + ("ok" if not ap else f"PROBLEM: {ap}"))
    print(f"Egress proxy (MXC): one per member on 127.0.0.1 (OS-assigned port, per-member credential); at most "
          f"{settings.get('sandbox', 'proxy_max_connections')} connections per member, idle timeout "
          f"{settings.get('sandbox', 'proxy_idle_seconds')} s; running proxies: Admin > System")
    print(f"Relayed local services (sandbox.relays): {settings.get('sandbox', 'relays') or '-'}")
    print(f"Extra program folders (sandbox.read_dirs): {settings.get('sandbox', 'read_dirs') or '-'}")
    for p in sm.get("readDirProblems") or []:
        print(f"[!!] sandbox.read_dirs entry {p['path']!r} is never granted to members: {p['why']}")
    for text, good in mxc.runtime_lines(settings):       # spec 036
        print(f"[{'OK' if good else '!!'}] runtimes: {text}")
    from . import hosttools
    for text, good in hosttools.check_lines(settings):   # spec 035
        print(f"[{'OK' if good else '!!'}] host tool {text}")
    for p in sm.get("relayProblems") or []:
        print(f"[!!] {p}")
    for p in sm.get("folderProblems") or []:
        print(f"[!!] sandbox folders: {p['why']}")
    if "folderProblems" in sm and not sm["folderProblems"]:
        print("[OK] sandbox folders: this account may change permissions in the profiles root; the program folders "
              "are readable by containers or changeable")
    if "folderProblems" in sm:
        print(_selftest_line(settings))
    if not sm["membersCanStart"]:
        print(f"[!!] sandboxed members' agents do NOT start (fail closed): {sm['reason']}")
    elif sm["reason"]:
        print(f"[--] {sm['reason']}")
    return sm["membersCanStart"]


def cmd_sandbox(args, settings) -> int:
    """Spec 012/025: show the sandbox state (backend, MXC, AppContainer grants), install the pinned MXC executor, or
    remove one user's (or every) AppContainer."""
    from . import sandbox as sb
    state_dir = str(settings.system_dir / "sandbox")
    if args.action == "install-mxc":
        from . import mxc
        try:
            mxc.install(settings, file=args.file, force=args.force, if_missing=args.if_missing,
                        log=lambda m: print(m, flush=True))
        except mxc.MxcError as e:
            print(f"MXC not installed: {e}", file=sys.stderr)
            return 3
        except Exception as e:   # network, disk
            print(f"MXC not installed: {e.__class__.__name__}: {e}", file=sys.stderr)
            return 4
        return 0
    if args.action == "devices":
        # the two kernel devices a container needs and Windows Server keeps closed to it (sandbox.DEVICES)
        if not sb.IS_WINDOWS:
            print("sandbox devices applies to the AppContainer backend on Windows only; the MXC backend on Linux "
                  "needs no device grants (it uses unprivileged user namespaces).")
            return 0
        if (args.user or "status") not in ("status", "grant"):
            print("usage: goose-web sandbox devices [status | grant]", file=sys.stderr)
            return 2
        if args.user == "grant":
            try:
                changed = sb.grant_devices()
            except sb.SandboxError as e:
                print(f"[!!] {e}", file=sys.stderr)
                return 3
            print("Application packages are let in on: " + (", ".join(changed) if changed else "(they were already)")
                  + ". This lasts until Windows restarts.")
        for d in sb.devices_status():
            state = {True: "[OK] lets application packages in", False: "[!!] does NOT let application packages in",
                     None: "[--] its access list cannot be read by this account"}[d["open"]]
            print(f"{state}: {d['device']}")
        if sys.getwindowsversion().product_type != 1 or sb.devices_task():        # a server, or the task is there
            print({True: "[OK] the start-up task " + sb.DEVICES_TASK + " repeats this at every start of Windows",
                   False: "[--] no start-up task: what was granted is gone when Windows restarts "
                          "(scripts\\register-devices-task.ps1, from an elevated prompt)",
                   None: "[--] whether a start-up task repeats this could not be asked"}[sb.devices_task()])
        return 0 if all(d["open"] is not False for d in sb.devices_status()) else 1
    if args.action == "selftest":
        # in THIS session, as THIS account: says nothing about a gateway that runs elsewhere (a boot task)
        from . import relay as _rl
        from .config import sandbox_desktop
        sb.PRIVATE_DESKTOP["on"] = sandbox_desktop(settings) != "shared"     # as the gateway of this config starts them
        res = sb.selftest(_rl.python_for_container()[0])
        ok, text = sb.selftest_text(res)
        print(f"[{'OK' if ok and not res.get('limits') else '!!'}] sandbox self-test (this session): {text}")
        for s in res.get("stepsBefore") or []:
            print(f"     as it was: {s['what']}: {'ok' if s['ok'] else 'FAILED'} {s['exit']} {s['detail']}")
        for s in res.get("steps") or []:
            print(f"     {s['what']}: {'ok' if s['ok'] else 'FAILED'} {s['exit']} {s['detail']}")
        print(f"     Windows build {res.get('build')}, session {res.get('session')}, window station "
              f"{res.get('windowStation')!r}, desktop {res.get('desktop')!r}; they let application packages in as "
              f"they are: {res.get('windowStationLetsContainersIn')} / {res.get('desktopLetsContainersIn')}; "
              f"the container had to be named on: {', '.join(res.get('admitted') or []) or 'nothing'}")
        return 0 if ok else 1
    if args.action == "status":
        can_start = _print_sandbox_summary(settings)
        print("AppContainer backend (spec 012): containers and folder grants recorded"
              + ("" if sb.IS_WINDOWS else " (not supported on this system)") + ":")
        for st in sb.all_states(state_dir):
            print(f"  {st.get('name')}  {st.get('sid')}")
            for p, r in sorted((st.get("grants") or {}).items()):
                print(f"      {r:6}  {p}")
            for p, r in sorted((st.get("external") or {}).items()):
                print(f"      {r:6}  {p}  (every application container may use it; nothing added)")
            for p, r in sorted((st.get("pending") or {}).items()):
                print(f"      {r:6}  {p}  " + ("(folder missing now; taken off when it is back)" if not os.path.isdir(p)
                                               else "(STILL ON THE FOLDER: could not be taken off; tried again)"))
            for p, why in sorted((st.get("failed") or {}).items()):
                print(f"      [!!] not given: {why}")
        return 0 if can_start else 1
    from .db import Database
    db = Database(settings.system_dir / "goose-web.db")
    from . import relay as rl
    from .profiles import Profiles
    prof = Profiles(settings, db)
    pr = str(settings.profiles_root)
    if getattr(args, "all", False):
        # every recorded container (also those of deleted users and 1.11-named ones), e.g. before an uninstall
        owners: dict[str, Any] = {}
        for usr in db.users():
            for n in (sb.container_name(pr, usr["username"]), sb.legacy_container_name(pr, usr["username"])):
                owners.setdefault(n, usr)
        names = [st.get("name") for st in sb.all_states(state_dir) if st.get("name")]
        names += [f.name[:-len(".relays.json")] for f in sorted(Path(state_dir).glob("GooseWeb.*.relays.json"))]
        # ... and containers of which only an unfinished restore is left (W-3)
        names += [f.name[:-len(".relays.undo.json")]
                  for f in sorted(Path(state_dir).glob("GooseWeb.*.relays.undo.json"))]
        done = 0
        for name in dict.fromkeys(names):
            usr = owners.get(name)
            rl.undo_relays(state_dir, name, str(prof.root_for(usr)) if usr else None)
            st = sb.remove(state_dir, name)
            if st:
                done += 1
                kept = sb.load_state(state_dir, name).get("pending") or {}
                print(f"Removed {name}{' (' + usr['username'] + ')' if usr else ''}: revoked "
                      f"{len({**(st.get('pending') or {}), **(st.get('grants') or {})}) - len(kept)} grant(s)"
                      + (f"; {len(kept)} on missing folders stay recorded" if kept else ""))
        # spec 025: MXC keeps no container or grant state; only the policy files of running/crashed workers
        policies = sorted((Path(state_dir) / "mxc").glob("*.json")) if (Path(state_dir) / "mxc").is_dir() else []
        for f in policies:
            f.unlink(missing_ok=True)
        db.audit("sandbox.remove", target="*", detail={"containers": done, "mxcPolicies": len(policies), "via": "cli"})
        print(f"Removed {done} sandbox container(s)" + (f" and {len(policies)} MXC policy file(s)" if policies else "")
              + ".")
        return 0
    if not args.user:
        print("error: give a user name, or --all", file=sys.stderr)
        return 2
    u = db.user_by_name(args.user or "")
    uname = u["username"] if u else (args.user or "")
    removed = []
    for name in (sb.container_name(pr, uname), sb.legacy_container_name(pr, uname)):
        restored = rl.undo_relays(state_dir, name, str(prof.root_for(u)) if u else None)
        if restored:
            print(f"Restored the relayed service URLs in {len(restored)} file(s).")
        st = sb.remove(state_dir, name)
        if st:
            removed.append(name)
            print(f"Removed {name}: revoked {len(st.get('grants') or {})} grant(s), deleted the AppContainer profile.")
    if not removed:
        print(f"No sandbox recorded for {args.user!r} ({sb.container_name(pr, uname)}).")
        return 1
    db.audit("sandbox.remove", target=args.user or "", detail={"container": removed[0], "containers": removed,
                                                               "via": "cli"})
    print("Stop the user's worker first if the gateway is running (Admin > System); a new start recreates it.")
    return 0


def _gateway_tasks() -> list[str]:
    """Windows: scheduled tasks that run this install's gateway (empty list if none or not Windows)."""
    if os.name != "nt":
        return []
    import subprocess
    venv = os.path.normcase(os.path.dirname(sys.executable))
    ps = ("Get-ScheduledTask | Where-Object { $_.Actions | Where-Object { $_.Arguments -match 'goose_web' -and "
          "$_.Arguments -match 'serve' } } | ForEach-Object { $_.TaskPath + $_.TaskName + '|' + $_.State + '|' + "
          "(($_.Actions | ForEach-Object { $_.Execute }) -join ';') }")
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                       "powershell.exe")
    try:  # fixed command, no user input
        out = subprocess.run([exe, "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,  # nosec B603
                             stdin=subprocess.DEVNULL).stdout
    except Exception:
        return []
    rows = []
    for ln in out.splitlines():
        parts = ln.strip().split("|")
        if len(parts) == 3 and os.path.normcase(os.path.dirname(parts[2].strip('"'))) == venv:
            rows.append(f"{parts[0]} ({parts[1]})")
    return rows


def cmd_user(args, settings) -> int:
    from . import security
    from .api import temp_password
    from .db import Database
    db = Database(settings.system_dir / "goose-web.db")
    if args.action == "list":
        for u in db.users():
            print(f"{u['id']:>4}  {u['username']:<24} {u['role']:<6} {u['profile_mode']:<9} "
                  f"{'disabled' if u['disabled'] else ''}")
        return 0
    u = db.user_by_name(args.name or "")
    if args.action == "reset":
        if not u:
            raise SystemExit("no such user")
        pw = args.password or temp_password()
        db.update_user(u["id"], password_hash=security.hash_password(pw), must_change_pw=1, failed_logins=0,
                       locked_until=0, auth_source="local", disabled=0)
        db.execute("DELETE FROM auth_sessions WHERE user_id=?", (u["id"],))
        # a reset must also end API-token access, like the admin API reset does (GW-21)
        db.execute("DELETE FROM api_tokens WHERE user_id=?", (u["id"],))
        db.audit("user.reset_password", target=u["username"], detail={"via": "cli", "tokensRevoked": True})
        print(f"Temporary password for {u['username']}: {pw}")
        return 0
    if args.action == "reset-totp":
        # break-glass for a lost authenticator, same effect as Admin > Users > Reset two-factor
        if not u:
            raise SystemExit("no such user")
        if not u["totp_enabled"]:
            print(f"{u['username']} does not use two-factor; nothing changed")
            return 0
        db.update_user(u["id"], totp_enabled=0, totp_secret=None, totp_last_counter=None, failed_logins=0,
                       locked_until=0)
        db.execute("DELETE FROM auth_sessions WHERE user_id=?", (u["id"],))
        revoked = db.execute_count("DELETE FROM api_tokens WHERE user_id=?", (u["id"],))
        db.audit("user.totp.reset", target=u["username"], detail={"via": "cli", "tokensRevoked": revoked})
        print(f"Two-factor removed for {u['username']}: signed out everywhere, {revoked} API token(s) revoked. "
              "They sign in with their password and can enrol a new authenticator.")
        return 0
    if args.action == "add":
        if u:
            raise SystemExit("user exists")
        name = security.safe_name(args.name)
        pw = args.password or temp_password()
        uid = db.create_user(username=name, display_name=name, role="admin" if args.admin else "user",
                             password_hash=security.hash_password(pw), must_change_pw=1)
        if db.get_setting("default_team_id"):
            db.execute("INSERT OR IGNORE INTO team_members(team_id, user_id) VALUES(?,?)",
                       (int(db.get_setting("default_team_id")), uid))
        print(f"Created {name}; temporary password: {pw} (provisioned at first sign-in)")
        return 0
    return 1


def cmd_ip(args, settings) -> int:
    """Break-glass for the sign-in IP block (spec 007); works while the gateway runs (it re-reads within 15 s)."""
    import datetime

    from .db import Database
    from .ipblock import IPBlocker
    db = Database(settings.system_dir / "goose-web.db")
    blocker = IPBlocker(db, settings)

    def when(ts):
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "-"
    if args.action == "list":
        d = blocker.describe()
        print(f"Block after {d['threshold']} consecutive failed sign-ins within {d['windowDays']:g} days; "
              f"blocks last {(str(round(d['blockDays'], 2)) + ' days') if d['blockDays'] else 'until unblocked'}.")
        rows = blocker.list()
        if not rows:
            print("No blocked or counted addresses.")
        for r in rows:
            state = f"BLOCKED until {when(r['blockedUntil']) if r['blockedUntil'] else 'unblocked'}" if r["blocked"] \
                else "counting"
            print(f"{r['ip']:<40} {state:<30} failures={r['failures']:<3} last={when(r['lastFailureAt'])} "
                  f"user={r['lastUsername'] or '-'}")
        return 0
    if args.all:
        n = blocker.unblock_all()
        db.audit("auth.ip.unblocked", target="*", detail={"via": "cli", "removed": n})
        print(f"Removed {n} address record(s); nothing is blocked now.")
        return 0
    if not args.address:
        raise SystemExit("give an address, or --all")
    if not blocker.unblock(args.address):
        raise SystemExit(f"{args.address} is not blocked or counted (see: goose-web ip list)")
    db.audit("auth.ip.unblocked", target=args.address, detail={"via": "cli"})
    print(f"Unblocked {args.address} (the gateway picks this up within 15 seconds).")
    return 0


# ------------------------------------------------------------------ install folder permissions (C-4)
# Principals every (or almost every) local account is part of: write access for them = any local user can change
# the gateway's code and get it run as the gateway's account.
BROAD_PRINCIPALS = {"WD": "Everyone", "S-1-1-0": "Everyone", "AU": "Authenticated Users", "S-1-5-11": "Authenticated Users",
                    "BU": "Users", "S-1-5-32-545": "Users", "IU": "Interactive", "S-1-5-4": "Interactive"}
_SDDL_RIGHTS = {"GA": 0x10000000, "GX": 0x20000000, "GW": 0x40000000, "GR": 0x80000000, "SD": 0x10000, "RC": 0x20000,
                "WD": 0x40000, "WO": 0x80000, "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
                "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80,
                "CR": 0x100, "KA": 0xF003F, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019}
# write data / add file, append / add subfolder, delete child, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE/ALL
_WRITE_MASK = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000


def _sddl_mask(rights: str) -> int:
    if rights.lower().startswith("0x"):
        return int(rights, 16)
    mask = 0
    for i in range(0, len(rights) - 1, 2):
        mask |= _SDDL_RIGHTS.get(rights[i:i + 2].upper(), 0)
    return mask


def sddl_broad_writers(sddl: str) -> list[str]:
    """Broad principals (Everyone, Authenticated Users, Users, Interactive) an SDDL's DACL lets write, delete or
    change permissions - directly or for the folder's children (inherit-only ACEs count too)."""
    dacl = sddl.split("D:", 1)[1].split("S:", 1)[0] if "D:" in sddl else ""
    out: list[str] = []
    for ace in re.findall(r"\(([^)]*)\)", dacl):
        parts = ace.split(";")
        if len(parts) < 6 or parts[0].upper() not in ("A", "OA"):
            continue
        who = BROAD_PRINCIPALS.get(parts[5].strip().upper())
        if who and _sddl_mask(parts[2].strip()) & _WRITE_MASK and who not in out:
            out.append(who)
    return out


def _path_sddl(path: str) -> str:
    import ctypes
    from ctypes import wintypes
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(path, 1, 4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd))  # FILE, DACL
    if rc:
        raise OSError(rc, f"GetNamedSecurityInfo({path}) failed")
    try:
        s = wintypes.LPWSTR()
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(s), None):
            raise OSError(ctypes.get_last_error(), "ConvertSecurityDescriptorToStringSecurityDescriptor failed")
        try:
            return s.value or ""
        finally:
            k32.LocalFree(s)
    finally:
        k32.LocalFree(sd)


def broad_writers(path: str) -> list[str]:
    """Who besides administrators/the owner may change `path` (Windows: broad principals in its DACL; POSIX: 'others'
    when it is world-writable)."""
    if os.name == "nt":
        return sddl_broad_writers(_path_sddl(path))
    import stat
    return ["others"] if os.stat(path).st_mode & stat.S_IWOTH else []


def install_paths() -> list[str]:
    """The folders whose content the gateway runs: the install folder (git clone), its .git and goose_web, the venv."""
    pkg = Path(__file__).resolve().parent
    out = []
    if (pkg.parent / "pyproject.toml").exists():
        out += [pkg.parent, pkg.parent / ".git"]
    out += [pkg, Path(sys.prefix), Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")]
    seen: dict[str, None] = {}
    for p in out:
        if p.exists():
            seen.setdefault(str(p), None)
    return list(seen)


def install_acl_problems(paths: list[str] | None = None) -> list[tuple[str, list[str]]]:
    out = []
    for p in paths if paths is not None else install_paths():
        try:
            who = broad_writers(p)
        except OSError as e:
            out.append((p, [f"(cannot read its permissions: {e})"]))
            continue
        if who:
            out.append((p, who))
    return out


def guard_runtime() -> tuple[bool, str]:
    """(importable, versions) of the prompt guard's runtime (onnxruntime, tokenizers, numpy)."""
    import importlib
    vers, missing_mods = [], []
    for m in ("onnxruntime", "tokenizers", "numpy"):
        try:
            vers.append(f"{m} {importlib.import_module(m).__version__}")
        except Exception:
            missing_mods.append(m)
    if missing_mods:
        return False, "missing " + ", ".join(missing_mods) + " (reinstall from requirements.lock)"
    return True, ", ".join(vers)


def _gateway_principals() -> list[str]:
    """Windows: the accounts the scheduled tasks of this install's gateway run as (lower case, without domain)."""
    if os.name != "nt":
        return []
    import subprocess
    venv = os.path.normcase(os.path.dirname(sys.executable))
    ps = ("Get-ScheduledTask | Where-Object { $_.Actions | Where-Object { $_.Arguments -match 'goose_web' -and "
          "$_.Arguments -match 'serve' } } | ForEach-Object { $_.Principal.UserId + '|' + "
          "(($_.Actions | ForEach-Object { $_.Execute }) -join ';') }")
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                       "powershell.exe")
    try:  # fixed command, no user input
        out = subprocess.run([exe, "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60,  # nosec B603
                             stdin=subprocess.DEVNULL).stdout
    except Exception:
        return []
    rows = []
    for ln in out.splitlines():
        parts = ln.strip().split("|")
        if len(parts) == 2 and parts[0] and os.path.normcase(os.path.dirname(parts[1].strip('"'))) == venv:
            rows.append(parts[0].split("\\")[-1].lower())
    return rows


def model_acl_problem(d) -> tuple[bool, str] | None:
    """SB-1: (is it an error, text) when the model folder does not inherit its parent's permissions - an error when a
    gateway task of this install runs as another account (it could not read model.onnx); None when fine."""
    from . import guardmodel
    if not guardmodel.acl_protected(d):
        return None
    from . import winsec
    me = winsec.current_user().split("\\")[-1].lower()
    others = [p for p in _gateway_principals() if p and p != me]
    fix = f'goose-web guard install-model --if-missing (or icacls "{d}" /reset /T)'
    if others:
        return True, (f"{d} has its own owner-only permissions, so the gateway account ({', '.join(others)}) cannot "
                      f"read the model and the classifier fails open. Fix: {fix}")
    return False, f"{d} does not inherit its parent's permissions (only this account can read it). Fix: {fix}"


def cmd_guard(args, settings) -> int:
    """Spec 018: the prompt guard's model - status, install (pinned download or a local package), remove."""
    import asyncio as _asyncio
    from . import guardmodel
    if args.action == "install-model":
        d0 = guardmodel.model_dir(settings)
        # SB-4: --if-missing hashes the files (a same-size replacement is reinstalled); SB-1: repairs the folder's
        # permissions if an older version installed it with a protected, owner-only DACL
        if args.if_missing and not guardmodel.verify_dir(d0, deep=True):
            if guardmodel.acl_protected(d0) and guardmodel.reset_acl(d0):
                print(f"Reset the permissions of {d0} to inherit from its parent (a gateway running as another "
                      "account can read the model again).")
            print(f"The Prompt Guard model is installed ({d0}); nothing to do.")
            return 0
        try:
            guardmodel.install(settings, file=args.file, sha256=args.sha256, force=args.force,
                               log=lambda m: print(m, flush=True))
        except guardmodel.InstallError as e:
            print(f"Prompt Guard model not installed: {e}", file=sys.stderr)
            return 3
        except Exception as e:   # network, disk
            print(f"Prompt Guard model not installed: {e.__class__.__name__}: {e}", file=sys.stderr)
            return 4
        return 0
    if args.action == "remove-model":
        try:
            print("removed" if guardmodel.remove(settings) else "not installed")
        except guardmodel.InstallError as e:
            print(f"Prompt Guard model not removed: {e}", file=sys.stderr)
            return 3
        return 0
    # status
    ok_rt, rt = guard_runtime()
    info = guardmodel.describe(settings)
    print(f"[{'OK' if ok_rt else '!!'}] runtime: {rt}")
    d = guardmodel.model_dir(settings)
    problem = guardmodel.verify_dir(d, deep=True) if info["installed"] else "not installed"
    print(f"[{'OK' if not problem else '!!'}] model: {d}: " + (problem or
          f"{info.get('model')} @ {str(info.get('revision') or '')[:12]} ({info.get('quantization')}, "
          f"exported {info.get('exported')})" + (" - TEST PROXY, NOT PROMPT GUARD" if info.get("proxy") else "")))
    pin = info["pin"]
    print(f"[{'OK' if pin['published'] else '--'}] package source ({pin['source']}): " +
          (f"{pin['url']} sha256 {pin['sha256']}" + (f", {pin['size']:,} bytes" if pin["size"] else "")
           if pin["published"] else
           "none (guard.model_url and guard.model_sha256 in config.yaml must be set together; see "
           "docs/ADMINISTRATION.md, Prompt guard)"))
    if info["installed"] and pin["published"] and info.get("package_sha256") \
            and info["package_sha256"] != pin["sha256"]:
        print("[--] the installed package is not the one pinned above (goose-web guard install-model --force "
              "replaces it)")
    acl_bad = model_acl_problem(d)
    if acl_bad:
        print(f"[{'!!' if acl_bad[0] else '--'}] model folder permissions: {acl_bad[1]}")
    healthy = ok_rt and not problem and not (acl_bad and acl_bad[0])
    if healthy:
        from .db import Database
        from .guard import GuardService
        db = Database(settings.system_dir / "goose-web.db")
        try:
            g = GuardService(settings, db)
            res = _asyncio.run(g.self_test())
            g.shutdown()
        finally:
            db.close()
        h = res["health"]
        healthy = h["state"] == "ok"
        print(f"[{'OK' if healthy else '!!'}] self-test: " + (
            f"loaded in {g.classifier.load_seconds:.1f} s; benign {res['benign']['score']} "
            f"({res['benign']['latencyMs']} ms), injection {res['injection']['score']} "
            f"({res['injection']['latencyMs']} ms); threshold {h['threshold']}" if healthy else h["reason"]))
    print("Built with Llama: Prompt Guard 2 is licensed under the Llama 4 Community License (LICENSE and NOTICE in the "
          "model folder).")
    return 0 if healthy else 1


def cmd_update(args, settings) -> int:
    """Spec 044: the newest release of update.repository (read only), or the last update started from the browser.
    Exit 0 = nothing to do / done, 1 = a newer release is available or the last update failed, 2 = cannot check."""
    from . import selfupdate as su
    if args.action == "status":
        st = su.status(settings)
        print(f"last update from the browser: {st['state']}"
              + (f" ({st.get('from')} -> {st.get('to')}, started by {st.get('by')})" if st["state"] != "idle" else ""))
        for line in st.get("lines") or []:
            print("  " + line)
        return 1 if st["state"] == "failed" else 0
    res = su.check(settings, force=True)
    print(f"installed: {res['current']}  repository: {res['repository']}")
    if not res["supported"]:
        print(f"cannot update from the browser: {res['reason']}")
        return 2
    if not res["checked"]:
        print(res["error"])
        return 2
    latest = res.get("latest")
    if not latest:
        print("no release tags (v<major>.<minor>.<patch>) in the repository yet")
        return 0
    print(f"newest release: {latest['version']} ({latest['tag']}, commit {latest['commit'][:12]})"
          + (f"  notes: {latest['notes']}" if latest.get("notes") else ""))
    print("a newer release is available" if res["available"] else "this is the newest release")
    return 1 if res["available"] else 0


def cmd_security(args, settings) -> int:
    """Spec 026: Goose's own prompt injection detection and adversary mode - status, on, off, rotate-tokens.

    `on` / `off` store the choice; members' profiles get it at their next worker start and the administrator's
    Goose profile when the gateway starts (or at once: Admin > Security > Apply now). `off` also turns
    adversary mode off: everything Goose Web wrote is then removed."""
    from . import goosesec
    from .db import Database
    dbp = settings.system_dir / "goose-web.db"
    if not dbp.exists():
        print("No database yet: run 'goose-web init' first.", file=sys.stderr)
        return 2
    if args.action == "status":
        cfg, state, chosen = goosesec.read_only(dbp)
    else:
        db = Database(dbp)
        try:
            if args.action == "rotate-tokens":
                goosesec.rotate_key(db)
                db.audit("goosesec.rotate", detail={"via": "cli"})
                print("Every classifier token was replaced.")
            else:
                change = {"enabled": True} if args.action == "on" else \
                    {"enabled": False, "adversary": {"members": False, "native": False}}
                cfg = goosesec.save(db, goosesec.clean(change, goosesec.load(db)))
                db.audit("goosesec.update", detail={**goosesec.summary(cfg), "via": "cli"})
                print(f"Goose security is {'ON' if args.action == 'on' else 'OFF'}.")
                if args.action == "off":
                    # spec 043: the switch Goose Web pinned in the Windows user environment goes at once (an uninstall
                    # that follows must not leave it behind); only a value that is still exactly what Goose Web wrote
                    store = goosesec.user_env_store(settings)
                    whole = db.get_setting(goosesec.STATE_SETTING)
                    nat = whole.get("native") if isinstance(whole, dict) and isinstance(whole.get("native"), dict) else {}
                    pinned = nat.get("envPin") if isinstance(nat.get("envPin"), dict) else {}
                    removed = []
                    for name, value in pinned.items():
                        if store is not None and store.get(name) == value:
                            store.delete(name)
                            removed.append(name)
                            print(f"{name} removed from the Windows user environment.")
                    if removed:
                        nat["envPin"] = {k: v for k, v in pinned.items() if k not in removed}
                        db.set_setting(goosesec.STATE_SETTING, {**whole, "native": nat})
                        db.audit("goosesec.native", detail={"changed": [f"{n} removed from the user environment"
                                                                        for n in removed], "via": "cli"})
            print("It takes effect when the gateway starts (members: at their next worker start), or at once with "
                  "Admin > Security > Apply now.")
        finally:
            db.close()
        cfg, state, chosen = goosesec.read_only(dbp)
    adv = cfg["adversary"]
    print(f"prompt injection detection: {'on' if cfg['enabled'] else 'off'}"
          + ("" if chosen else "  (default: no choice stored yet)"))
    print(f"  threshold: {cfg['threshold']}  (lower = stricter; Goose's default is 0.8)")
    print(f"  classifier (Prompt Guard 2): {'on' if cfg['classifier'] else 'off'}")
    if cfg["classifier"]:
        # FIX 2026-12-25 (prompt-guard-model-and-coverage): the switch is not the model - without the model the
        # endpoint answers 503 and Goose uses its patterns only (fail open)
        try:
            from . import guardmodel
            mproblem = guardmodel.verify_dir(guardmodel.model_dir(settings))
        except Exception as e:
            mproblem = f"it cannot be checked ({e.__class__.__name__})"
        print("  Prompt Guard 2 model: " + ("installed" if not mproblem else
              f"NOT usable ({str(mproblem)[:160]}): Goose uses its patterns only until it is - "
              "goose-web guard install-model"))
    port = goosesec.classifier_port(settings)
    print("  classification endpoint: " + (goosesec.classifier_url(port) if port else "off (guard.classifier_port: 0)"))
    # spec 043. FIX 2026-12-25 (prompt-guard-model-and-coverage): off Windows there is no user environment
    # (goosesec.user_env_store is None), and "user environment ...: not set" read like a gap nothing could close - say
    # what is pinned there instead, as the coverage card's pin row does
    pin_on = bool(cfg.get("pinEnvironment", True))
    if goosesec._is_windows():
        cur = None
        try:
            cur = goosesec.UserEnv().get(goosesec.OVERRIDE)   # read only
        except Exception:
            cur = None
        where = f"user environment {goosesec.OVERRIDE}: {cur if cur is not None else 'not set'}"
    elif cfg["enabled"] and pin_on and goosesec.native_managed(settings):
        where = (f"no user environment on this system: every Goose Web worker gets {goosesec.OVERRIDE}=true at "
                 "its start")
    elif cfg["enabled"] and pin_on:
        # as the card's pin row: the administrator's own (native) workers get the pin only while that profile is managed
        where = (f"no user environment on this system: members' agents get {goosesec.OVERRIDE}=true at every "
                 "start; the administrator's profile is not managed (guard.native_profile is false)")
    else:
        where = "no user environment on this system"
    print(f"  pinned in the environment: {'on' if pin_on else 'off'}  ({where})")
    print("  Code Mode: " + ("switched off while detection is on: in the administrator's Goose through Goose's API, and "
                             "pinned off with the Extension Manager for every member and isolated administrator (the "
                             "administrator's own Extension Manager is left as it is)" if goosesec.code_mode_blocked(cfg)
                             else "left as it is in every profile (its inner tool calls are NOT checked by Goose)"))
    print(f"adversary mode: members {'on' if adv['members'] else 'off'}, native profile "
          f"{'on' if adv['native'] else 'off'}")
    print(f"  reviewed tools: {', '.join(adv['tools'])}")
    print(f"  rules: {len(adv['rules'])} characters" + ("" if adv["rules"] else " (Goose's built-in rules)"))
    rroute, rmodel = goosesec.reviewer_of(cfg)
    print("  reviewer model: " + (f"{rroute} / {rmodel} for sandboxed members' reviews (through the model gateway); "
                                  "the administrator's Goose uses each chat's own model" if rroute
                                  else "each chat's own model (none chosen)"))
    if not goosesec.native_managed(settings):
        print("native profile: not managed (guard.native_profile is false): Goose Web does not change the "
              "administrator's own Goose profile")
    elif state:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(state.get("at") or 0)))
        print(f"native profile: {'applied' if state.get('ok') else 'NOT applied'} {when} (goose "
              f"{state.get('goose') or '?'}; adversary.md: {state.get('adversary') or 'off'})")
        if state.get("error"):
            print(f"  error: {str(state['error'])[:300]}")
        pinned = state.get("envPin") if isinstance(state.get("envPin"), dict) else {}
        if pinned or state.get("envForeign"):
            print(f"  user environment: pinned by Goose Web: {', '.join(pinned) or 'nothing'}"
                  + (f"; set by someone else and kept: {', '.join(state['envForeign'])}" if state.get("envForeign")
                     else ""))
        if isinstance(state.get("codeMode"), dict) and state["codeMode"].get("off"):
            print("  Code Mode: switched off by Goose Web")
    else:
        print("native profile: not applied yet (done when the gateway starts)")
    # release gate 2026-12-09: this note sat between `elif state:` and its `else:` - the native-state line went missing
    # before the first start and said "not applied yet" after an apply with adversary review on
    if not cfg["adversary"]["native"] and cfg["enabled"]:
        print("note: scheduled recipes and other unattended runs in Auto mode only LOG a detection finding and run the "
              "command; adversary review for the native profile turns it into a block (Admin > Security)")
    return 0


def _selftest_line(settings) -> str:
    """What the RUNNING GATEWAY measured at its last start: does a process in an application container start in the
    session it runs in (sandbox.selftest; <system_dir>/sandbox/selftest.json)? This command cannot measure it - it
    runs in the session of whoever types it."""
    import json as _json
    from . import sandbox as _sb
    f = Path(settings.system_dir) / "sandbox" / "selftest.json"
    try:
        res = _json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ("[--] sandbox self-test: no result yet - the gateway writes one at its start when the AppContainer "
                "backend or fallback is configured")
    ok, text = _sb.selftest_text(res)
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(res.get("at") or 0))
    return f"[{'OK' if ok and not res.get('limits') else '!!'}] sandbox self-test (by the gateway, {when}): {text}"


def _derived_routes_for_check(settings, taken: set[str]):
    """Model rules derived from the Provider library items teams (and people) hold, for `goose-web check`: the
    database is opened read-only (like _team_lines); [] when there is no database. Information only."""
    import sqlite3
    from .modelgw import derive_routes
    dbf = Path(settings.system_dir) / "goose-web.db"
    if not dbf.is_file():
        return [], []
    try:
        con = sqlite3.connect(dbf.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            con.row_factory = sqlite3.Row
            items = [dict(r) for r in con.execute(
                "SELECT team_id, name, payload FROM team_items WHERE kind='provider' ORDER BY team_id, name")]
            own = [dict(r) for r in con.execute(
                "SELECT user_id, name, payload FROM user_items WHERE kind='provider' ORDER BY user_id, name")]
        finally:
            con.close()
        return derive_routes(items, own, taken)
    except sqlite3.Error as e:
        return [], [f"team provider items could not be read ({e})"]


def _team_lines(settings) -> list[str]:
    """`check` lines for teams that have members who cannot chat as the team is set up: no provider, model or mode
    allowed; a default provider the team was not given (library item); a default provider without a default model.
    Found in use: such a team looked complete in the administration pages. The database is opened read-only;
    information only."""
    import json as _json
    import sqlite3
    from . import policy as _pol
    dbf = Path(settings.system_dir) / "goose-web.db"
    if not dbf.is_file():
        return []
    con = sqlite3.connect(dbf.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        con.row_factory = sqlite3.Row
        out = []
        for t in con.execute("SELECT id, name, policy FROM teams ORDER BY id"):
            n = con.execute("SELECT COUNT(*) FROM team_members WHERE team_id=?", (t["id"],)).fetchone()[0]
            if not n:
                continue
            try:
                pol = _json.loads(t["policy"] or "{}")
            except ValueError:
                pol = {}
            items = {r[0] for r in con.execute("SELECT name FROM team_items WHERE team_id=? AND kind='provider'", (t["id"],))}
            errs = [w["text"] for w in _pol.team_warnings(pol, hints=1, members=n, provider_items=items) if w["level"] == "err"]
            # an extension item the members do not get (a guarded extension without the permission it needs)
            exts = {r[0] for r in con.execute("SELECT name FROM team_items WHERE team_id=? AND kind='extension'", (t["id"],))}
            errs += [w["text"] for w in _pol.team_warnings(pol, hints=1, members=n, extension_items=exts)
                     if w["text"].startswith("Members do not get the extension")]
            # spec 047: a team folder or extra folder stored as a network (UNC) path (left out for the members)
            errs += [w["text"] for w in _pol.team_warnings(pol, hints=1, members=n)
                     if w.get("code") == "network_folder"]
            # spec 048 (review round 1 finding 4): deny_roots need the MXC backend; AppContainer fails closed, so
            # a team with denied folders and sandbox.backend appcontainer has members who cannot start an agent
            if _pol.deny_list(pol):
                from .config import sandbox_backend as _sb_backend
                errs += [w["text"] for w in _pol.team_warnings(pol, hints=1, members=n,
                                                              sandbox_backend=_sb_backend(settings))
                         if w.get("code") == "deny_needs_mxc"]
            for e in errs:
                out.append(f"[!!] team {t['name']} ({n} member(s)): {e}")
            if not errs:
                out.append(f"[OK] team {t['name']} ({n} member(s)): providers, models and modes are set so that members can chat")
        return out
    finally:
        con.close()


def _registry_line(settings) -> str:
    """The `check` line about environment variables stored in the registry (AC-1, SECURITY-ASSESSMENT 16). A
    sandboxed agent - MXC and AppContainer alike - can read the registry wherever Windows lets application containers
    read it: the user variables of the account the gateway runs as (HKEY_CURRENT_USER\\Environment) and the machine's
    (HKEY_LOCAL_MACHINE ... Session Manager\\Environment) are such places. Goose Web gives a sandboxed agent an
    environment of its own but does not keep it from those keys. Names only are judged, no value is read into this
    line. Information only: it never fails the check."""
    from . import winsec
    from .config import sandbox_on
    user, machine = winsec.user_environment_names(), winsec.machine_environment_names()
    if user is None and machine is None:
        return "[--] registry: the environment variables stored in the registry could not be listed"
    hot_u = sorted(n for n in user or [] if winsec.secret_looking(n))
    hot_m = sorted(n for n in machine or [] if winsec.secret_looking(n))
    count = f"{len(user or [])} user and {len(machine or [])} machine environment variable(s)"
    if not hot_u and not hot_m:
        return (f"[OK] registry: none of the {count} of this account and this machine is NAMED like a secret (values "
                "are not looked at). Keep secrets out of them: members' sandboxed agents can read them from the "
                "registry")

    def show(names):
        return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    parts = ([f"user variables of this account: {show(hot_u)}"] if hot_u else []) + \
            ([f"machine variables: {show(hot_m)}"] if hot_m else [])
    who = ("Members' sandboxed agents (MXC and AppContainer alike)" if sandbox_on(settings)
           else "Members' agents (the sandbox is off)")
    advice = ("Keep secrets out of user variables or run the gateway under an account used for nothing else"
              if hot_u else "Keep secrets out of machine variables")
    if hot_u and hot_m:
        advice += "; machine variables are readable under any account"
    return (f"[!!] registry: {len(hot_u) + len(hot_m)} environment variable(s) stored in the registry are named like "
            f"secrets ({'; '.join(parts)}). {who} can read them from the registry, whatever environment Goose Web "
            f"gives them. {advice} (ADMINISTRATION 11.3)")


def _home_library_line(settings) -> str:
    """The `check` line about Goose's home-folder skills, recipes and agents (spec 028). Goose loads them from the
    home folder of the gateway's account; GOOSE_PATH_ROOT does not move them. Inside the sandbox a member's agent is
    given no access to that folder; without it every member's agent loads them, and nothing in Goose Web can prevent
    that. Information only: it never fails the check."""
    from . import profiles as _profiles
    from .config import sandbox_on
    hl = _profiles.home_library_summary()
    counts = (len(hl["skills"]), len(hl["recipes"]), len(hl["agents"]))
    what = f"{counts[0]} skill(s), {counts[1]} recipe(s), {counts[2]} agent(s) in {hl['home']}"
    # Goose follows links, so linked folders are counted; the picker does not offer what is reached through one
    links = (f". Reached through a link, so not offered by the picker (Goose still loads them): "
             f"{', '.join(hl['linked'])}") if hl["linked"] else ""
    if not any(counts):
        return f"[--] home-folder Goose items: none in {hl['home']}"
    if sandbox_on(settings):
        # The same sentence whichever backend a member's agent ends up in (the configured one or the fallback):
        # which one that is, is the sandbox line's business (second review, M-11)
        return (f"[OK] home-folder Goose items: {what}. Members' agents are sandboxed and are given no access to "
                f"that folder (measured for both sandbox backends); offer skills "
                f"and recipes to a team in Admin > Teams > Library items{links}")
    return (f"[!!] home-folder Goose items: {what}. EVERY member's agent loads them while the sandbox is off "
            f"(sandbox.enabled); Goose Web cannot prevent that{links}")


def cmd_check(args, settings) -> int:
    from . import winsec
    from .workers import desktop_running, goose_version
    ok = True

    def line(label, value, good=True):
        nonlocal ok
        ok &= bool(good)
        print(f"[{'OK' if good else '!!'}] {label}: {value}")
    line("goose-web", __version__)
    line("platform", sys.platform + ("" if platform_supported() else " - " + WINDOWS_ONLY), platform_supported())
    line("config file", settings.source or "(defaults)")
    for mark, text in _config_lines(settings) + _signin_lines(settings):
        print(f"[{mark}] {text}")      # shown, not counted: an upgrade must not stop over a leftover line in a file
    from . import files, retention, uploads
    for mark, text in uploads.check_lines(settings) + retention.check_lines(settings) + files.check_lines(settings):
        print(f"[{mark}] {text}")      # specs 039, 040, 041
    _startup_failure_line()
    gb = settings.goose_binary
    gv = goose_version(gb)
    line("goose binary", f"{gb} ({gv or 'not runnable'})", bool(gv))
    if gv:
        from .hub import FEATURE_SINCE, MIN_GOOSE, parse_version
        v = parse_version(gv)
        if v and v < MIN_GOOSE:
            line("goose version", f"{gv} is older than {'.'.join(map(str, MIN_GOOSE))}, the oldest supported version", False)
        elif v:
            later = {k: since for k, since in FEATURE_SINCE.items() if v < since}
            if later:
                names = {"toolCallScoped": "tool calls scoped to their extension (checked by Goose Web instead)",
                         "toolshim": "tool-shim option", "liveVoice": "live voice",
                         "importWithoutSource": "chat import without a source (added by Goose Web)",
                         "persistentSystemPrompt": "saved per-chat system prompt (re-applied by Goose Web)",
                         "compactTokenLimit": "GOOSE_AUTO_COMPACT_TOKEN_LIMIT / the 225k cap"}
                print(f"[OK] goose version: {gv} is supported; added in later Goose versions: " + "; ".join(
                    f"{names[k]} ({'.'.join(map(str, s))})" for k, s in later.items()) +
                    ". See docs/ADMINISTRATION.md 11.7.")
    line("running as", f"{winsec.current_user()} integrity={winsec.integrity_level()}", not winsec.is_elevated())
    line("profiles root", settings.profiles_root, settings.profiles_root.exists())
    bad = install_acl_problems()
    line("install folder permissions",
         "only the installing account, administrators and SYSTEM can change the code" if not bad else
         "; ".join(f"{p} is writable by {', '.join(w)}" for p, w in bad) +
         " - any local user could change the code the gateway runs. Restrict it (scripts/install.ps1 does: "
         "icacls <folder> /inheritance:r /grant:r <you>:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F "
         "[<run-as account>:(OI)(CI)RX]; POSIX: chmod -R go-w)", not bad)
    # Programs the gateway also runs but that are not its own folders: reported, not failed (install.ps1 does not
    # change their permissions).
    others = [str(Path(sys.base_prefix))] + ([os.path.dirname(gb)] if gb and os.path.isabs(gb) else [])
    for p, w in install_acl_problems([p for p in dict.fromkeys(others) if os.path.isdir(p)]):
        print(f"[--] program folder {p} is writable by {', '.join(w)}: any local user could change a program the "
              "gateway runs; restrict it")
    if os.name == "nt":
        line("goose desktop running", desktop_running(gb))
    from .config import orphan_reaper, session_unload    # FIX idle-sessions-keep-mcp-servers
    um, most, probs = session_unload(settings)
    for p in probs:
        line("idle chats", p, False)
    if um <= 0:
        print("[--] idle chats: never unloaded (goose.session_unload_minutes = 0) - every chat opened in a worker keeps "
              "its agent and all its stdio MCP servers until the worker stops")
    else:
        print(f"[OK] idle chats: unloaded from their worker after {um} min idle, so Goose ends their MCP servers"
              + (f"; at most {most} loaded per worker" if most else "") + " (they load again when opened)")
    if os.name == "nt":
        on, grace, probs = orphan_reaper(settings)
        for p in probs:
            line("orphan reaper", p, False)
        print(f"[OK] orphan reaper: an MCP server process Goose let go but did not end is ended {grace} s after it was "
              "cut off from its worker's goose" if on else
              "[--] orphan reaper: off (goose.orphan_reaper: false) - a launcher's child (uvx, npx, a venv's python) "
              "can outlive its released server until the worker stops")
    port = int(settings.get("server", "port"))
    # the address the gateway binds (server.host); 0.0.0.0 / :: also answer on the loopback address. Probing
    # 127.0.0.1 only reported "free" for a gateway bound to a LAN address.
    bind = str(settings.get("server", "host") or "127.0.0.1").strip()
    probe = "127.0.0.1" if bind in ("0.0.0.0", "::", "") else bind
    try:
        with socket.create_connection((probe, port), timeout=2):
            free = False
    except OSError:
        free = True
    line(f"port {port}", (f"free on {probe}" if free else f"in use on {probe} (gateway already running?)"))
    from .config import sandbox_on
    if sandbox_on(settings):
        from . import mxc
        sm = mxc.summary(settings, refresh=True)
        m = sm.get("mxc") or {}
        for p in sm.get("readDirProblems") or []:
            line("sandbox.read_dirs", f"{p['path']} is never granted to members: {p['why']}", False)
        for text, good in mxc.runtime_lines(settings):    # spec 036: said, not counted
            print(f"[{'OK' if good else '!!'}] sandbox runtimes: {text}")
        from .config import extension_start_seconds     # FIX member-stdio-start-hang (1.26.1)
        lim, prob = extension_start_seconds(settings)
        gpy = mxc.members_python(settings)
        if prob:
            line("stdio start-up guard", prob, False)
        elif lim <= 0:
            print("[--] stdio start-up guard: off (sandbox.extension_start_seconds = 0) - a team's stdio extensions "
                  "start directly, and one that starts slowly can keep members' chats from opening (ADMINISTRATION "
                  "11.6)")
        elif not gpy:
            print("[--] stdio start-up guard: off - no members' Python in sandbox.read_dirs, so a team's stdio "
                  "extensions start directly (ADMINISTRATION 11.6)")
        else:
            print(f"[OK] stdio start-up guard: a team's stdio extensions start through it on {gpy}; their server "
                  f"gets {lim} s to answer initialize")
        from .config import python_socketpair_on       # FIX mxc-asyncio-socketpair (1.26.2)
        if python_socketpair_on(settings):
            print("[OK] python socket pairs: Python programs in members' MXC sandboxes get socket.socketpair() "
                  "(asyncio's wake-up channel) through their egress proxy - Goose Web's sitecustomize.py in "
                  "<profile>\\.goose-web\\python, first on PYTHONPATH (not for python -I/-E/-S)")
        else:
            print("[--] python socket pairs: off (sandbox.python_socketpair: false) - a Python program that uses "
                  "asyncio, such as any Python MCP server, hangs in a member's MXC sandbox (ADMINISTRATION 11.6)")
        from . import hosttools
        for text, good in hosttools.check_lines(settings):   # spec 035: a definition that cannot run is a problem
            line("host tool", text, good)
        for p in sm.get("relayProblems") or []:
            line("sandbox.relays", p.split(" ", 1)[1] if p.startswith("sandbox.relays ") else p, False)
        for p in sm.get("folderProblems") or []:
            if p.get("fatal"):
                line("sandbox folders", p["why"], False)
            else:       # a folder some agents can do without, or the fallback backend: said, not counted
                print(f"[!!] sandbox folders: {p['why']}")
        if "folderProblems" in sm:
            print(_selftest_line(settings))
        if "folderProblems" in sm and not sm["folderProblems"]:
            line("sandbox folders", "for the account running this check (AppContainer backend): it may change "
                 "permissions in the profiles root, and the program folders members' containers need are readable "
                 "by them or changeable. A team's extra folders are looked at when a member's agent starts")
        if not sm["membersCanStart"]:
            line("sandbox", f"backend {sm['backend']}: isolated non-admin workers will NOT start (fail closed): "
                 f"{sm['reason']}. See goose-web sandbox status; MXC: goose-web sandbox install-mxc", False)
        elif sm["backend"] == "mxc" and m.get("available"):
            if mxc.IS_WINDOWS:
                line("sandbox", f"on: isolated non-admin workers run in MXC (wxc-exec {m.get('version')}, probe "
                     f"{(m.get('probe') or {}).get('tier')}, Windows {m.get('build')}); network through per-member "
                     "egress proxies")
            else:
                caps = ", ".join(str(c) for c in ((m.get("probe") or {}).get("capabilities") or [])) or "-"
                line("sandbox", f"on: isolated non-admin workers run in MXC (lxc-exec {m.get('version')}, bubblewrap "
                     f"backend, {m.get('build')}, {caps}); network through per-member egress proxies")
        elif sm["backend"] == "mxc":
            print(f"[--] sandbox: {sm['reason']}")
        else:
            line("sandbox", "on: isolated non-admin workers run in their own AppContainer (sandbox.backend: "
                 "appcontainer)")
    # Spec 046 A7: the model gateway a sandboxed member reaches its models through - or why it is not serving.
    try:
        from .modelgw import load_routes
        mgw_on = bool(settings.get("modelgw", "enabled", False))
        mgw_routes, mgw_problems = load_routes(settings)
        for p in mgw_problems:
            print(f"[--] model gateway: {p}")
        # Spec 046 (2026-12-15): a team's Provider library items are gateway routes automatically - read them from the
        # database (read-only) so `check` names every route the running gateway would serve.
        derived, dproblems = _derived_routes_for_check(settings, {r.id for r in mgw_routes})
        for p in dproblems:
            print(f"[--] model gateway: {p}")
        all_routes = list(mgw_routes) + derived
        if not mgw_on:
            print("[--] model gateway: off (modelgw.enabled): sandboxed members reach only providers they can route "
                  "themselves")
        elif not all_routes:
            line("model gateway", "enabled but no valid route is configured; nothing is served", False)
        else:
            line("model gateway", f"{len(all_routes)} route(s): " + ", ".join(r.id for r in all_routes)
                 + f" (loopback, relayed to sandboxed members; {settings.get('modelgw', 'port', 0) or 'OS-assigned'}"
                 + "; team Provider library items are routes automatically)", True)
    except Exception as e:
        print(f"[--] model gateway: could not be checked ({e.__class__.__name__})")
    try:
        print(_home_library_line(settings))
    except Exception as e:
        print(f"[--] home-folder Goose items: could not be listed ({e.__class__.__name__})")
    try:
        print(_registry_line(settings))
    except Exception as e:
        print(f"[--] registry: could not be checked ({e.__class__.__name__})")
    try:
        for ln in _team_lines(settings):
            print(ln)
    except Exception as e:
        print(f"[--] teams: could not be checked ({e.__class__.__name__})")
    from . import logjanitor, tls
    try:
        st = tls.status(settings, _tls_override(settings, readonly=True))
        cert = st.get("cert") or {}
        line("https", f"{st['effective']} (mode {st['mode']}, from {st.get('source', 'config')})"
             + (f"; certificate valid {cert.get('daysLeft')} more days" if cert.get("daysLeft") is not None else ""),
             not st.get("error") and (st["effective"] != "files" or not cert.get("error")))
    except Exception as e:
        line("https", f"cannot read the TLS settings: {e}", False)
    from . import guardmodel
    ok_rt, rt = guard_runtime()
    gd = guardmodel.model_dir(settings)
    gproblem = guardmodel.verify_dir(gd)
    # Information unless the runtime is missing: without the model the guard fails open (spec 018 R7).
    line("prompt guard runtime", rt, ok_rt)
    print(f"[{'OK' if not gproblem else '--'}] prompt guard model: " + (f"installed in {gd}" if not gproblem else
          f"{gproblem}; the guard fails open without it (goose-web guard install-model, goose-web guard status)"))
    if not gproblem:
        acl_bad = model_acl_problem(gd)
        if acl_bad and acl_bad[0]:
            line("prompt guard model permissions", acl_bad[1], False)
        elif acl_bad:
            print(f"[--] prompt guard model permissions: {acl_bad[1]}")
    gpin = guardmodel.pin(settings)
    print(f"[{'OK' if gpin['url'] and gpin['sha256'] else '--'}] prompt guard package source ({gpin['source']}): "
          + (f"{gpin['url']} sha256 {gpin['sha256'][:16]}..." if gpin["url"] and gpin["sha256"] else
             "none; set guard.model_url and guard.model_sha256 together, or install with --file"))
    # Spec 026: Goose's own prompt injection detection and adversary mode. Information only: none of it stops the
    # gateway (a classifier that cannot be reached makes Goose fall back to its patterns).
    try:
        from . import goosesec
        scfg, sstate, _chosen = goosesec.read_only(settings.system_dir / "goose-web.db")
        adv = scfg["adversary"]
        print(f"[OK] goose security: prompt injection detection {'on' if scfg['enabled'] else 'off'}"
              + (f" (threshold {scfg['threshold']}, classifier {'on' if scfg['classifier'] else 'off'})"
                 if scfg["enabled"] else "")
              + f"; adversary mode: members {'on' if adv['members'] else 'off'}, native profile "
                f"{'on' if adv['native'] else 'off'} (goose-web security status)")
        cport = goosesec.classifier_port(settings)
        if not cport:
            print("[--] classification endpoint: off (guard.classifier_port is 0); Goose-native detection uses "
                  "patterns only")
        else:
            try:
                with socket.create_connection(("127.0.0.1", cport), timeout=2):
                    cfree = False
            except OSError:
                cfree = True
            print(f"[OK] classification endpoint: 127.0.0.1:{cport} "
                  + ("free" if cfree else "in use (gateway already running?)"))
        if not goosesec.native_managed(settings):
            print("[--] goose security, native profile: not managed (guard.native_profile is false)")
        elif sstate:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(sstate.get("at") or 0)))
            if sstate.get("ok"):
                print(f"[OK] goose security, native profile: applied {when} (goose {sstate.get('goose') or '?'}; "
                      f"adversary.md {sstate.get('adversary') or 'off'})")
            else:
                print(f"[--] goose security, native profile: NOT applied at {when}: "
                      f"{str(sstate.get('error') or 'unknown error')[:200]} (retried when the gateway starts)")
        else:
            print("[--] goose security, native profile: not applied yet (done when the gateway starts)")
    except Exception as e:
        print(f"[--] goose security: cannot read the settings ({e.__class__.__name__}: {e})")
    u = logjanitor.usage(settings)
    print(f"[OK] logs: {u['bytes'] / 2**20:.1f} MB of {u['budget'] / 2**20:.0f} MB "
          f"({u['percent']}% of the disk) in {u['files']} file(s)")
    if os.name == "nt":
        # Information only (a fresh install runs check before it registers the task): autostart at logon.
        tasks = _gateway_tasks()
        enabled = [t for t in tasks if not t.endswith("(Disabled)")]
        print(f"[{'OK' if enabled else '--'}] autostart task: "
              f"{', '.join(tasks) if tasks else 'none registered for this install (scripts/register-service.ps1)'}")
    return 0 if ok else 1


def cmd_gateway(args, settings) -> int:
    """FIX deploy-interrupts-running-turns: the deploy scripts' idle check (control.py)."""
    import json
    from . import control
    r = control.request(settings, args.action, seconds=args.seconds, reason=args.reason, timeout=args.timeout)
    if args.json:
        print(json.dumps(r, indent=1, default=str))
    else:
        for line in control.describe(r):
            print(line)
    return control.exit_code(args.action, r)


class _NullIO:
    """Stand-in for stdout/stderr under pythonw.exe (no console), where they are None. Keeps the last lines
    written, so that a start that fails can say why (D-5)."""
    _gw_null = True

    def __init__(self):
        import collections
        self.tail = collections.deque(maxlen=40)

    def write(self, s):
        self.tail.append(str(s))
        return len(s)

    def flush(self):
        pass

    def isatty(self):
        return False


_NOT_SERVE = {"init", "user", "ip", "check", "native-root", "native-hints", "sandbox", "tls", "guard", "gateway",
              "security", "version"}
_RUN: dict = {"cmd": None}      # the command of this run, once the arguments were understood


def _startup_error_file(argv: list[str]) -> Path:
    """Where a gateway that could not start leaves its reason: beside the gateway log when the configuration is
    named (--config or GOOSE_WEB_CONFIG: <its folder>/logs), else in the temp folder."""
    import tempfile
    cfg = os.environ.get("GOOSE_WEB_CONFIG") or ""
    for i, a in enumerate(argv):
        if a == "--config" and i + 1 < len(argv):
            cfg = argv[i + 1]
        elif a.startswith("--config="):
            cfg = a.split("=", 1)[1]
    if cfg:
        return Path(cfg).resolve().parent / "logs" / "startup-error.log"
    return Path(tempfile.gettempdir()) / "goose-web-startup-error.log"


def _record_startup_failure(argv: list[str], what: str) -> None:
    """Review 2026-11-12, D-5: the gateway is started by a task, with pythonw.exe - nobody sees what it prints, and a
    start that fails before the log file exists (a broken config.yaml, a missing module, a refused port) left no
    trace anywhere. Never raises."""
    try:
        f = _startup_error_file(argv)
        f.parent.mkdir(parents=True, exist_ok=True)
        said = "".join(t for s in (sys.stdout, sys.stderr) for t in getattr(s, "tail", ()))[-4000:]
        text = (f"{time.strftime('%Y-%m-%d %H:%M:%S')} Goose Web {__version__} did not start "
                f"(arguments: {' '.join(a for a in argv if not a.lower().startswith('--password'))})\n{what.rstrip()}\n"
                + (f"--- what it printed ---\n{said.rstrip()}\n" if said.strip() else ""))
        f.write_text(text, encoding="utf-8")
    except Exception:
        pass


def _config_lines(settings) -> list[tuple[str, str]]:
    """`check`: (mark, line) for what the configuration holds that is easily missed (review 2026-11-12, D-6): a
    name no setting answers to ("!!"), what the environment sets over the file, and a sandbox desktop that is
    shared with the signed-in account. The environment is that of whoever runs `check` - the gateway's task may
    have another - so none of these lines changes the exit code; the gateway logs its own at start."""
    from .config import sandbox_desktop
    out = [("!!", f"config: no setting is called {u} - it has no effect (a mistyped name? see CONFIGURATION.md)")
           for u in getattr(settings, "unknown", [])]
    if getattr(settings, "overrides", []):
        out.append(("--", "config: set by the environment, over the file: " + ", ".join(settings.overrides)))
    if sandbox_desktop(settings) == "shared":
        out.append(("--", "sandbox desktop: shared - where somebody is signed in to the gateway's account, members' "
                          "agents can read that account's screen (and its clipboard, with the AppContainer backend); "
                          "ADMINISTRATION 11.3"))
    return out


def _signin_lines(settings) -> list[tuple[str, str]]:
    """`check`: an OIDC provider that is not reached over https - refused at sign-in since 1.23.0 (A-2). Somebody
    who signs in only through it is locked out until it is changed; this says so before they find out. The
    database is opened read-only."""
    import json as _json
    import sqlite3
    from .auth import (REMEMBER_HOURS_MAX, SESSION_HOURS_MAX, clamp_idle_minutes, clamp_remember_hours,
                       clamp_session_hours, oidc_url_insecure)
    dbf = Path(settings.system_dir) / "goose-web.db"
    out = []
    stored: dict = {}
    row = None
    if dbf.is_file():
        try:
            con = sqlite3.connect(dbf.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
            try:
                row = con.execute("SELECT value FROM settings WHERE key='auth'").fetchone()
                for k in ("session_hours", "idle_minutes", "remember_hours"):
                    r = con.execute("SELECT value FROM settings WHERE key=?", (k,)).fetchone()
                    if r:
                        stored[k] = _json.loads(r[0])
            finally:
                con.close()
        except (sqlite3.Error, ValueError, TypeError):
            row = None
    # spec 032: how long a sign-in lasts, and a configured value that is above the limit (it counts as the limit)
    asked = stored.get("session_hours") or settings.get("auth", "session_hours")
    hours = clamp_session_hours(asked)
    idle = clamp_idle_minutes(stored["idle_minutes"] if "idle_minutes" in stored else settings.get("auth", "idle_minutes"))
    # spec 037: "keep me signed in" - its own lifetime, 24 hours at most, 0 = off
    kept_asked = stored["remember_hours"] if "remember_hours" in stored else settings.get("auth", "remember_hours")
    kept = clamp_remember_hours(kept_asked)
    out.append(("--", f"sign-in: lasts {hours:g} h from signing in, never extended; "
                      + (f"\"keep me signed in\" lasts {kept:g} h (auth.remember_hours); " if kept else
                         "no \"keep me signed in\" (auth.remember_hours is 0); ")
                      + (f"an unused sign-in ends after {idle:g} min" if idle else "no idle limit (auth.idle_minutes)")))
    try:
        if asked not in (None, "") and float(asked) > SESSION_HOURS_MAX:
            out.append(("!!", f"sign-in lifetime: {asked} hours is configured, the limit is {SESSION_HOURS_MAX:g} - "
                              f"{SESSION_HOURS_MAX:g} is used"))
    except (TypeError, ValueError):
        out.append(("!!", f"sign-in lifetime: {asked!r} is not a number of hours - {SESSION_HOURS_MAX:g} is used"))
    try:
        if kept_asked not in (None, "") and float(kept_asked) > REMEMBER_HOURS_MAX:
            out.append(("!!", f"keep me signed in: {kept_asked} hours is configured, the limit is "
                              f"{REMEMBER_HOURS_MAX:g} - {REMEMBER_HOURS_MAX:g} is used"))
    except (TypeError, ValueError):
        out.append(("!!", f"keep me signed in: {kept_asked!r} is not a number of hours - {REMEMBER_HOURS_MAX:g} is "
                          "used"))
    if not dbf.is_file():
        return out
    try:
        for o in (_json.loads(row[0]) if row else {}).get("oidc") or []:
            if isinstance(o, dict) and oidc_url_insecure(o.get("issuer"), o):
                out.append(("!!", f"sign-in provider {str(o.get('id'))[:40]!r}: its issuer is not an https address, "
                                  "so sign-in with it is refused. Change the issuer, or tick \"Allow an http:// "
                                  "provider\" for it under Admin > Sign-in (only on a network you trust)"))
    except (sqlite3.Error, ValueError, TypeError):
        pass
    return out


def _startup_failure_line() -> None:
    """`check`: a start of the gateway that failed in the last seven days, with its last line."""
    cfg = [a for a in sys.argv[1:]]
    try:
        f = _startup_error_file(cfg)
        if f.is_file() and time.time() - f.stat().st_mtime < 7 * 86400:
            lines = [ln for ln in f.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(f.stat().st_mtime))
            print(f"[!!] the gateway did not start on {when}: {lines[-1][:200] if lines else '?'} ({f})")
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    """The command line. A `serve` that ends with an error or an exception leaves its reason in a file
    (_record_startup_failure) before the error goes its usual way."""
    args_ = list(sys.argv[1:] if argv is None else argv)
    _RUN["cmd"], _RUN["argv"] = None, args_

    def serve() -> bool:
        # the command as it was understood; when not even that was reached (a configuration that cannot be read,
        # arguments nobody understands): whatever does not name another command
        if _RUN["cmd"] is not None:
            return _RUN["cmd"] == "serve"
        return not any(a in _NOT_SERVE for a in args_) and "-h" not in args_ and "--help" not in args_
    try:
        rc = _main(argv)
    except KeyboardInterrupt:           # somebody stopped a gateway that ran in a console: not a failed start
        raise
    except SystemExit as e:
        if serve() and e.code not in (0, None):
            _record_startup_failure(args_, f"exit code {e.code}")
        raise
    except BaseException:
        if serve():
            import traceback
            _record_startup_failure(args_, traceback.format_exc())
        raise
    if serve() and rc:
        _record_startup_failure(args_, f"exit code {rc}")
    return rc


def _main(argv: list[str] | None = None) -> int:
    from .config import load_settings
    if sys.stdout is None:
        sys.stdout = _NullIO()
    if sys.stderr is None:
        sys.stderr = _NullIO()
    p = argparse.ArgumentParser(prog="goose-web", description="Goose AI Web Interface")
    p.add_argument("--config", help="path to config.yaml")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve", help="run the gateway (default)")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    i = sub.add_parser("init", help="create the database and the first admin")
    i.add_argument("--admin", help="admin username (default: the current OS user)")
    ipw = i.add_mutually_exclusive_group()
    ipw.add_argument("--password", help="initial admin password (default: a random one, printed once)")
    ipw.add_argument("--password-file", metavar="FILE",
                     help="read the initial admin password from the first line of FILE ('-' = stdin)")
    i.add_argument("--native-root", default="auto",
                   help="Goose profile folder to bind the admin to: auto | fresh | <path>")
    i.add_argument("--force", action="store_true")
    u = sub.add_parser("user", help="manage users from the console")
    u.add_argument("action", choices=["list", "add", "reset", "reset-totp"])
    u.add_argument("name", nargs="?")
    u.add_argument("--password")
    u.add_argument("--admin", action="store_true")
    ipc = sub.add_parser("ip", help="list or unblock addresses blocked after failed sign-ins")
    ipc.add_argument("action", choices=["list", "unblock"])
    ipc.add_argument("address", nargs="?", help="address to unblock (an IPv6 address unblocks its /64)")
    ipc.add_argument("--all", action="store_true", help="unblock every address and clear all counters")
    nr = sub.add_parser("native-root", help="show or move the native Goose profile (Goose appdata folder)")
    nr.add_argument("path", nargs="?", help="new folder that contains config\\ (e.g. C:\\AI\\Goose_appdata)")
    nh = sub.add_parser("native-hints", help="let Goose Web manage the native profile's .goosehints")
    nh.add_argument("action", choices=["status", "enable", "disable"])
    nh.add_argument("user", nargs="?", help="enable: the native-profile user whose hints are written")
    nh.add_argument("--team", help="enable: put the user in this team (created if missing), e.g. Admins")
    nh.add_argument("--adopt", action="store_true",
                    help="enable: keep the current .goosehints as a hints document (on --team, else on the user)")
    nh.add_argument("--doc-name", help="name for the adopted document (default '<user> goose hints')")
    sbx = sub.add_parser("sandbox", help="per-user sandbox: status, install-mxc (the pinned MXC executor), or remove "
                                         "one user's (or all) AppContainers")
    sbx.add_argument("action", choices=["status", "install-mxc", "remove", "selftest", "devices"])
    sbx.add_argument("user", nargs="?")
    sbx.add_argument("--all", action="store_true",
                     help="remove: every recorded container, its folder grants and relay rewrites (before an uninstall)")
    sbx.add_argument("--file", help="install-mxc: a local @microsoft/mxc-sdk package .tgz instead of the download "
                                    "(its npm integrity, the executable's SHA-256 and signature are still checked)")
    sbx.add_argument("--if-missing", action="store_true", help="install-mxc: do nothing if a verified executor is there")
    sbx.add_argument("--force", action="store_true", help="install-mxc: reinstall even if a verified executor is there")
    tl = sub.add_parser("tls", help="built-in HTTPS certificate: status, renew, export-ca PATH, trust")
    tl.add_argument("action", choices=["status", "renew", "export-ca", "trust"])
    tl.add_argument("path", nargs="?")
    gd = sub.add_parser("guard", help="prompt guard model: status, install-model, remove-model")
    gd.add_argument("action", choices=["status", "install-model", "remove-model"])
    gd.add_argument("--file", help="install-model: a local package zip instead of the download (offline install: the "
                                   "published zip copied by hand, or one from scripts/export-prompt-guard.py)")
    gd.add_argument("--sha256", help="install-model --file: the package's SHA-256 (default: the pinned one)")
    gd.add_argument("--if-missing", action="store_true", help="install-model: do nothing if a valid model is there")
    gd.add_argument("--force", action="store_true", help="install-model: reinstall even if the same package is there")
    gw = sub.add_parser("gateway", help="ask the running gateway: status (is a chat running?), drain, undrain "
                                        "(status: exit 0 = idle, 3 = busy or unknown; drain/undrain: exit 0 = "
                                        "done, 5 = not done - run status for what is running)")
    gw.add_argument("action", choices=["status", "drain", "undrain"])
    gw.add_argument("--seconds", type=float, default=120,
                    help="drain: refuse new prompts this long (max 900); ends earlier with undrain or the restart")
    gw.add_argument("--reason", default="", help="drain: shown in the gateway log")
    gw.add_argument("--timeout", type=float, default=20, help="seconds to wait for the gateway's answer")
    gw.add_argument("--json", action="store_true", help="print the full answer as JSON")
    sec = sub.add_parser("security", help="Goose's own prompt injection detection and adversary mode for every "
                                          "profile: status, on, off (also turns adversary mode off), rotate-tokens")
    sec.add_argument("action", choices=["status", "on", "off", "rotate-tokens"])
    upd = sub.add_parser("update", help="updates from the configured repository (spec 044): check = the newest release "
                                        "and whether it is newer; status = the last update started from the browser. "
                                        "To update, use Admin > Settings > Updates or "
                                        + ("scripts\\upgrade.ps1" if sys.platform == "win32" else "scripts/upgrade.sh"))
    upd.add_argument("action", choices=["check", "status"])
    sub.add_parser("check", help="diagnostics")
    sub.add_parser("version")
    args = p.parse_args(argv)
    _RUN["cmd"] = args.cmd or "serve"
    settings = load_settings(args.config)
    cmd = args.cmd or "serve"
    if cmd == "version":
        print(__version__)
        return 0
    if cmd == "serve" and not hasattr(args, "host"):
        args.host, args.port = None, None
    return {"serve": cmd_serve, "init": cmd_init, "user": cmd_user, "ip": cmd_ip, "check": cmd_check,
            "native-root": cmd_native_root, "native-hints": cmd_native_hints, "sandbox": cmd_sandbox, "tls": cmd_tls,
            "guard": cmd_guard, "gateway": cmd_gateway, "security": cmd_security,
            "update": cmd_update}[cmd](args, settings)


if __name__ == "__main__":
    sys.exit(main())
