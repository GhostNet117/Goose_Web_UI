"""Shared runtime context and request helpers (auth, CSRF, client IP, JSON errors)."""
from __future__ import annotations

import contextvars
import json
import logging
import os
import time
import weakref
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse

from . import policy as pol
from . import security
from .auth import AuthService, Identity
from .config import Settings
from .db import Database
from .hub import Hub, Upstream
from .profiles import Profiles
from .workers import WorkerManager

log = logging.getLogger("goose_web")

TOTP_ENROL_MESSAGE = ("Administrators must use two-factor sign-in. Turn it on first in Settings > Two-factor "
                      "authentication; until then only that page, your password and sign-out are available.")


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


class HTTPError(Exception):
    def __init__(self, status: int, code: str, message: str = "", **extra: Any):
        super().__init__(message or code)
        self.status, self.code, self.message, self.extra = status, code, message or code, extra

    def response(self) -> JSONResponse:
        return JSONResponse({"error": self.code, "message": self.message, **self.extra}, status_code=self.status)


# Security rounds 2-3 (CWE-770): work on a path on a share runs in a worker thread (it may wait on SMB). One person
# has at most SHARE_CHECKS_PER_PERSON share requests at a time (each holds its slot until its response is sent:
# ShareRequests) - beyond that the request is refused at once (429), so one person cannot fill the thread pools
# every user's requests share.
# Security round 5: all people together have at most SHARE_WORK_TOTAL share requests at once - half of asyncio's
# default thread pool (min(32, CPUs + 4) threads), so share work never takes the threads the other requests (local
# files, uploads, sign-in) need - and one person at most half of those (up to 4), so no one person holds them all.
SHARE_WORK_TOTAL = max(2, min(32, (os.cpu_count() or 1) + 4) // 2)
# loop 2 round 6 (CWE-770): at most half of a server's in-flight resolutions too (policy.UNC_INFLIGHT_PER_SERVER) -
# one person's share requests never hold every resolution slot of a server, so others' paths are not refused
SHARE_CHECKS_PER_PERSON = max(1, min(pol.UNC_INFLIGHT_PER_SERVER // 2, SHARE_WORK_TOTAL // 2))
_SHARE_GATES: "weakref.WeakKeyDictionary[Any, dict[Any, Any]]" = weakref.WeakKeyDictionary()
SHARE_BUSY = ("Too many requests for a network share are running for you at once; try again in a moment.")


class _ShareHold:
    __slots__ = ("gate", "total", "done", "running", "owed")

    def __init__(self) -> None:
        self.gate: Any = None       # the person's slot, held from the request's first share call ...
        self.total: Any = None      # ... with one of the SHARE_WORK_TOTAL slots ...
        self.done = False           # ... until the response has been sent (then a late task cannot use it)
        self.running = 0            # hardening (CWE-770): its share calls whose thread has not ended yet
        self.owed = False           # the slots go back once those threads have ended


def _give_back(hold: "_ShareHold") -> None:
    """The hold's slots go back now - or, while one of its calls still runs in a thread (its task was cancelled, a
    thread cannot be stopped), when the last of them ends: a slot always stands for a running thread."""
    if hold.running:
        hold.owed = True
        return
    for sem in (hold.gate, hold.total):
        if sem is not None:
            sem.release()
    hold.gate = hold.total = None
    hold.owed = False


async def _until_ended(fn: Any, args: tuple, on_end: Any) -> Any:
    """fn(*args) in a worker thread; on_end() runs when the THREAD has ended - also when the awaiting task is
    cancelled first (asyncio.to_thread would let the caller go while the thread runs on)."""
    import asyncio
    import functools
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    fut = loop.run_in_executor(None, functools.partial(ctx.run, fn, *args))

    def ended(f: Any) -> None:
        if not f.cancelled():
            f.exception()            # retrieved: an error after a cancelled caller is not reported twice
        on_end()

    fut.add_done_callback(ended)
    return await asyncio.shield(fut)


_SHARE_REQUEST: "contextvars.ContextVar[_ShareHold | None]" = contextvars.ContextVar("gw_share_request", default=None)


class ShareRequests:
    """Security round 3 (CWE-770), pure ASGI middleware: an HTTP request that touches a share holds ONE of its
    person's SHARE_CHECKS_PER_PERSON slots from its first share check (share_thread) until its response has been
    sent - the listing, reads, writes and the download stream of that request included - so one person's share
    requests never use more than that many threads at a time. A request beyond that is refused at once (429)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        hold = _ShareHold()
        token = _SHARE_REQUEST.set(hold)

        async def sending(msg: Any) -> None:
            if not hold.done and msg.get("type") == "http.response.start":
                # security loop 2 round 2 (CWE-770): the answer starts - the request's share work is done, so a
                # client that reads its body slowly holds no slot (as share_release; later share calls of a streamed
                # answer take a slot each while they run)
                hold.done = True
                _give_back(hold)
            await send(msg)
        try:
            await self.app(scope, receive, sending)
        finally:
            _SHARE_REQUEST.reset(token)
            hold.done = True
            _give_back(hold)


def share_release() -> None:
    """Security round 6 (CWE-770): this request stops holding its share slots - called right before it waits on the
    client (a download's body going out, an upload piece coming in), so a client that does not read or send holds no
    slot. Its later share calls each take a slot only while they run (waiting for one, not refused)."""
    hold = _SHARE_REQUEST.get()
    if hold is None or hold.done:
        return
    hold.done = True
    _give_back(hold)


async def share_thread(user: Any, fn: Any, *args: Any) -> Any:
    """fn(*args) in a worker thread, for a path on a share. The first such call of an HTTP request takes one of this
    person's SHARE_CHECKS_PER_PERSON slots (and one of SHARE_WORK_TOTAL) for the request (ShareRequests); its later
    calls run in it. Outside a request (or without the middleware) each call takes a slot while it runs. No slot free:
    429 - except for a request that was let in already and gave its slots back (share_release) or a task it left
    behind: those calls wait for a slot."""
    import asyncio
    hold = _SHARE_REQUEST.get()
    late = hold is not None and hold.done
    if late:
        hold = None                                        # let in earlier: on its own now, per call (it waits)
    if hold is not None and hold.gate is not None:
        return await _held(hold, fn, args)                 # this request holds its person's slot already
    loop = asyncio.get_running_loop()
    gates = _SHARE_GATES.setdefault(loop, {})
    key = (user or {}).get("id") if isinstance(user, dict) else user
    gate = gates.get(key) or gates.setdefault(key, asyncio.Semaphore(SHARE_CHECKS_PER_PERSON))
    total = gates.get("__total__") or gates.setdefault("__total__", asyncio.Semaphore(SHARE_WORK_TOTAL))
    if not late and (gate.locked() or total.locked()):
        raise HTTPError(429, "busy", SHARE_BUSY)
    await gate.acquire()                                   # free: at once; a late call waits its turn
    try:
        await total.acquire()
    except BaseException:
        gate.release()
        raise
    if hold is not None:
        hold.gate, hold.total = gate, total                # given back when the response has been sent
        return await _held(hold, fn, args)

    def free() -> None:                                    # hardening (CWE-770): when the thread has ended
        total.release()
        gate.release()
    return await _until_ended(fn, args, free)


async def _held(hold: "_ShareHold", fn: Any, args: tuple) -> Any:
    """fn(*args) in a thread under the request's held slots, counted until the thread has ended."""
    hold.running += 1

    def ended() -> None:
        hold.running -= 1
        if hold.owed and not hold.running:
            _give_back(hold)
    return await _until_ended(fn, args, ended)


@dataclass
class Ctx:
    settings: Settings
    db: Database
    auth: AuthService
    profiles: Profiles
    workers: WorkerManager
    hub: Hub
    version: str
    goose_version: str = ""
    started_at: float = field(default_factory=time.time)
    guard: Any = None                 # guard.GuardService (spec 018)
    classify: Any = None              # classifyapi.ClassifyService (spec 026): Goose's classification endpoint
    modelgw: Any = None               # modelgw.ModelGateway (spec 046): the models a sandboxed member can reach
    host_tools: Any = None            # hosttools.HostTools (spec 035): servers lent to sandboxed members
    reaper: Any = None                # reaper.OrphanReaper (FIX idle-sessions-keep-mcp-servers), Windows

    # ---------------------------------------------------------- cookies / origin
    @property
    def secure(self) -> bool:
        from . import tls
        return self.settings.public_url.startswith("https://") or tls.is_active()

    @property
    def cookie_name(self) -> str:
        return "__Host-gw" if self.secure else "gw"

    def allowed_origins(self, conn: HTTPConnection) -> set[str]:
        out = set(self.settings.get("server", "allowed_origins") or [])
        if self.settings.public_url:
            # A public URL is configured: only its origin (and configured extras) count. The request's Host
            # is not used, so a rebound DNS name cannot make its own origin acceptable. Add other direct-access
            # origins (for example http://127.0.0.1:8710) to server.allowed_origins if they are needed.
            out.add(self.settings.public_url)
            origin = url_origin(self.settings.public_url)
            if origin:
                out.add(origin)
            return out
        host = conn.headers.get("host")
        if host:
            # No public URL: direct access (e.g. http://127.0.0.1:8710 on the gateway host itself). The Host
            # header is on the allow-list here (app.HostGuard refuses any other Host).
            scheme = "https" if conn.url.scheme in ("https", "wss") else "http"
            out.add(f"{scheme}://{host}")
            fwd = conn.headers.get("x-forwarded-proto") if self.from_trusted_proxy(conn) else None
            if fwd:
                out.add(f"{fwd}://{conn.headers.get('x-forwarded-host') or host}")
        return out

    def from_trusted_proxy(self, conn: HTTPConnection) -> bool:
        peer = conn.client.host if conn.client else ""
        return _ip_in(peer, self.settings.get("server", "trusted_proxies") or [])

    def client_ip(self, conn: HTTPConnection) -> str:
        """The client address: the peer, or (from a trusted proxy) the right-most X-Forwarded-For entry that is
        not itself a trusted proxy. Only entries that parse as IP addresses are used; an entry that does not
        falls back to the peer, so a non-address can never dodge the IP block or reach the audit log (A-7)."""
        peer = conn.client.host if conn.client else ""
        if not self.from_trusted_proxy(conn):
            return peer
        xff = conn.headers.get("x-forwarded-for")
        if not xff:
            return peer
        trusted = self.settings.get("server", "trusted_proxies") or []
        found = ""
        for entry in reversed(xff.split(",")[-32:]):
            ip = security.parse_ip(entry)
            if ip is None:
                return found or peer
            found = ip
            if not _ip_in(ip, trusted):
                return ip
        return found or peer

    # ---------------------------------------------------------- identity
    def identity(self, conn: HTTPConnection) -> Identity | None:
        authz = conn.headers.get("authorization") or ""
        if authz.lower().startswith("bearer "):
            return self.auth.resolve_token(authz[7:].strip())
        token = conn.cookies.get(self.cookie_name)
        return self.auth.resolve_cookie(token) if token else None

    def require(self, request: Request, admin: bool = False, allow_pw_change: bool = False,
                allow_totp_enrol: bool = False) -> Identity:
        """The signed-in identity, after the CSRF/Origin checks for cookie writes.

        allow_pw_change: the route stays open to an account that must change its password (and to one that must
        enrol two-factor). allow_totp_enrol: the route stays open to an administrator who must enrol two-factor
        first ("require two-factor for administrators", A-8) - the enrolment routes themselves."""
        ident = self.identity(request)
        if ident is None:
            raise HTTPError(401, "unauthorized", "Sign in required")
        if request.method not in ("GET", "HEAD", "OPTIONS") and ident.via == "cookie":
            self.check_csrf(request, ident)
        if ident.user["must_change_pw"] and not allow_pw_change:
            raise HTTPError(403, "password_change_required", "Change your password first")
        if not (allow_pw_change or allow_totp_enrol) and self.auth.totp_enrolment_required(ident.user):
            raise HTTPError(403, "totp_enrolment_required", TOTP_ENROL_MESSAGE)
        if admin and ident.user["role"] != "admin":
            raise HTTPError(403, "forbidden", "Administrators only")
        return ident

    def check_csrf(self, request: Request, ident: Identity) -> None:
        """Origin allow-list + double-submit CSRF token for a cookie-authenticated write."""
        origin = request.headers.get("origin")
        if origin and origin not in self.allowed_origins(request):
            raise HTTPError(403, "bad_origin", "Cross-origin request refused")
        if not security.consteq(request.headers.get("x-csrf-token"), (ident.session or {}).get("csrf")):
            raise HTTPError(403, "csrf", "Missing or invalid CSRF token. Reload the page.")

    def must_enrol_or_change(self, user: dict) -> bool:
        """True while the account may only use the password / two-factor enrolment routes (no WebSocket)."""
        return bool(user["must_change_pw"]) or self.auth.totp_enrolment_required(user)

    # ---------------------------------------------------------- users / profiles / policy
    def policy_for(self, user: dict) -> dict:
        from . import goosesec, useritems
        teams = self.db.user_teams(user["id"])
        # spec 038: plus the providers given to this person alone (in the socket's rights fingerprint too)
        # spec 043: without Code Mode while an administrator has switched it off for every profile
        p = pol.effective_policy(user, teams, grants=useritems.grants(self.db, user["id"]),
                                 code_mode=not goosesec.code_mode_blocked(self.db))
        if teams and user.get("role") != "admin":
            folder = self.profiles.ensure_team_folder(teams[0])
            # Spec 047: a team folder stored as a network (UNC) path is not handed to the member (the file API
            # and the sandbox refuse it, and ensure_team_folder does not touch it); the team page warns about it.
            tf = str(folder or self.profiles.team_folder(teams[0]))
            if not security.is_unc_path(tf):
                p["team_folder"] = tf
        return p

    def roots_for(self, user: dict, policy: dict | None = None) -> list[str]:
        """Every folder the user may be in (chat folder, file browser): writable first, then read-only (spec 031)."""
        policy = policy or self.policy_for(user)
        return pol.user_roots(policy, str(self.profiles.workspace(user)))

    def write_roots_for(self, user: dict, policy: dict | None = None) -> list[str]:
        """The folders the user may write (uploads, new folders; Modify for the sandbox)."""
        policy = policy or self.policy_for(user)
        return pol.user_write_roots(policy, str(self.profiles.workspace(user)))

    def read_roots_for(self, user: dict, policy: dict | None = None) -> list[str]:
        policy = policy or self.policy_for(user)
        return pol.user_read_roots(policy, str(self.profiles.workspace(user)))

    def path_ok(self, user: dict, path: str, write: bool = False) -> bool:
        """May `user` reach `path` through the file API - `write`: create or change something there? Never inside
        system_dir (database, TLS keys, backups, logs, sandbox records) and never a UNC/device path - for
        administrators too (A-6, A-12). A member writes only in the writable folders (spec 031); both the path as
        written and the path with links resolved must lie in them (policy.path_allowed)."""
        if not path:
            return False
        if security.is_unc_path(path):
            # Spec 051: a network path only inside a network location an administrator gave a team (or a person) -
            # for administrators too: A-12 still keeps the gateway from opening an SMB connection anywhere else.
            # A share of this computer is never a location (network_location_problem), so the system folder cannot
            # be reached this way.
            canon = pol.network_location(path)
            if not canon:
                return False
            # security rounds 1-2 (A-6 / C-11 on shares, CWE-41): the system folder, the profiles root and the native
            # Goose roots may themselves be on a share (a redirected AppData) - never reached through a location
            # either, by any name of their server, as written or as resolved (path_allowed `protected`)
            roots = pol.Roots(self.network_roots(), []) if user["role"] == "admin" else \
                (self.write_roots_for(user) if write else self.roots_for(user))
            # path_allowed compares lexically first: a path in no location is refused with no name lookup and no
            # connection; one inside a location is resolved by policy._real_unc (known, reachable, bounded)
            return pol.path_allowed(canon, roots, protected=self.protected_folders())
        if self.in_system_dir(path):
            return False
        if user["role"] == "admin":
            return os.path.isabs(path)
        return pol.path_allowed(path, self.write_roots_for(user) if write else self.roots_for(user))

    def protected_folders(self) -> list[str]:
        """Security round 1: the folders no network location may expose (policy.protected_folders) - the system
        folder, the profiles root and the native Goose roots (the default one, the stored native_root and every
        native profile)."""
        from .config import default_native_goose_root
        natives = [default_native_goose_root()]
        try:
            natives.append(str(self.db.get_setting("native_root") or ""))
            natives += [str(u.get("profile_path") or "") for u in self.db.users() if u.get("profile_mode") == "native"]
        except Exception:
            pass
        return pol.protected_folders(profiles_root=str(self.settings.profiles_root),
                                     system_dir=str(self.settings.system_dir), native_roots=[n for n in natives if n])

    def network_roots(self) -> list[str]:
        """Spec 051: every network location of every team and every person's overrides (canonical form) - the only
        network folders an administrator's file browser may open."""
        out: list[str] = []
        try:
            rows = [t.get("policy") for t in self.db.query("SELECT policy FROM teams")]
            rows += [u.get("policy_overrides") for u in self.db.users()]
        except Exception:
            return []
        for p in rows:
            if isinstance(p, str):
                try:
                    import json as _json
                    p = _json.loads(p or "{}")
                except ValueError:
                    p = {}
            if not isinstance(p, dict):
                continue
            for k in ("allowed_roots", "read_roots"):
                for r in p.get(k) or []:
                    if isinstance(r, str) and security.is_unc_path(r) and pol.usable_root(r):
                        out.append(pol.network_location(r))
        out = list(dict.fromkeys(out))
        pol.register_network_roots(out)        # stored policies: administrator-made (A-12 guard of policy._real)
        return out

    def in_system_dir(self, path: str) -> bool:
        """True when `path` is system_dir or below it, compared both as written and after resolving links
        (realpath), case-insensitively on Windows. Anything that cannot be resolved counts as inside."""
        try:
            base = self.settings.system_dir
            bases = {_norm(os.path.abspath(base)), _norm(os.path.realpath(base))}
            cands = {_norm(os.path.abspath(path)), _norm(os.path.realpath(path))}
        except (OSError, ValueError):
            return True
        return any(c == b or c.startswith(b.rstrip(os.sep) + os.sep) for c in cands for b in bases)

    def upstream_for(self, user: dict) -> Upstream:
        key = user["username"].lower()
        native = self.profiles.is_native(user)
        if not native:
            # The provisioning manifest lives in <system_dir>/manifests (C-3); a profile without one (new, or
            # provisioned by 1.11 or older) is provisioned now, which also applies the 1.12 extension pinning.
            if not self.profiles.manifest_path(user).exists():
                try:
                    self.profiles.provision(user)
                except Exception:
                    log.exception("provisioning %s failed", user["username"])
        self.workers.register(key, user["username"], self.profiles.path_root_env(user), native,
                              self.profiles.team_recipe_dirs(user) if not native else [],
                              sandbox=self.sandbox_spec(user), scheduler_allowed=self.scheduler_allowed(user),
                              plugins_allowed=self.plugins_allowed(user))
        return self.hub.upstream(key, user["username"])

    def plugins_allowed(self, user: dict, policy: dict | None = None) -> bool:
        """S-1 (review 2026-11-25): may Goose load plugins (`.agents/plugins`) from the folder a member's worker starts
        in (their workspace, workers.start_dir)? The rule of session/new in the member's own workspace: allow_shell.
        Administrators and the native profile are not affected."""
        if user.get("role") == "admin" or self.profiles.is_native(user):
            return True
        return bool((policy or self.policy_for(user)).get("allow_shell"))

    def scheduler_allowed(self, user: dict, policy: dict | None = None) -> bool:
        """FIX scheduler-needs-schedules (1.26.0): an isolated member's worker runs Goose's scheduler only when the
        member's team allows schedules. Administrators and the native profile are not affected."""
        if user.get("role") == "admin" or self.profiles.is_native(user):
            return True
        return bool((policy or self.policy_for(user)).get("schedules"))

    def rights_fingerprint(self, user: dict, target: dict | None = None) -> str:
        """What a WebSocket is allowed to do, as one comparable string: the caller's role and effective policy and
        the folder roots of the profile it is attached to. A socket keeps the rights it was opened with, so the
        gateway compares this at every re-validation and ends a socket whose rights changed (review 2026-11-12,
        A-1: a demoted administrator, or a member whose team lost a permission or a folder, kept the old rights
        until the tab was closed). The browser reconnects at once and gets the current ones."""
        import json
        policy = self.policy_for(user)
        roots = self.roots_for(target if target is not None else user, policy)
        return json.dumps([user.get("role"), policy, [str(r) for r in roots]], sort_keys=True, default=str)

    def sandboxed(self, user: dict) -> bool:
        """Spec 012: isolated non-admin users run in their own AppContainer when sandbox.enabled is on."""
        from .config import sandbox_on
        return sandbox_on(self.settings) and not self.profiles.is_native(user) \
            and user.get("role") != "admin"

    def sandbox_spec(self, user: dict) -> dict | None:
        if not self.sandboxed(user):
            return None
        from . import sandbox as sb
        from .config import default_native_goose_root, sandbox_backend, sandbox_config_problems
        root = str(self.profiles.root_for(user))
        read_dirs = [str(d) for d in (self.settings.get("sandbox", "read_dirs") or []) if d]
        from . import mxc
        native = [default_native_goose_root(), str(self.db.get_setting("native_root") or "")]
        # MX-6: a read_dir naming the system folder, the profiles root, a member's profile or the native profile
        # (in any spelling) is left out for both backends
        refused = {d for d, _ in mxc.read_dir_problems(self.settings, native)}
        read_dirs = [d for d in read_dirs if d not in refused]
        net = str(self.settings.get("sandbox", "network") or "internet").strip().lower()
        pol_now = self.policy_for(user)
        if str(pol_now.get("network") or "") in ("none", "internet", "internet+lan"):   # spec 048: the team's own mode
            net = str(pol_now["network"])
        from . import relay as rl
        name = sb.container_name(str(self.settings.profiles_root), user["username"])
        # AC-6: an entry that is not host:port is left out and reported (config.sandbox_relay_problems: the log,
        # `check`, `sandbox status`); it must not raise here, where it failed the member's connection
        raw = self.settings.get("sandbox", "relays") or []
        targets = [t for t in (raw if isinstance(raw, (list, tuple)) else []) if t and not rl.target_problem(t)]
        from .config import sandbox_relay_problems
        for p in sandbox_relay_problems(self.settings):
            if p not in _RELAY_PROBLEMS_LOGGED:
                _RELAY_PROBLEMS_LOGGED.add(p)
                log.error("sandbox: %s", p)
        # Spec 026: Goose's prompt injection detection inside the sandbox asks the gateway's classification endpoint
        # (loopback, its own port). It is the only part of the gateway a sandboxed agent can reach.
        cls = self.classify
        if cls is not None and cls.listening and cls.in_use():
            t = f"127.0.0.1:{cls.bound_port}"
            if t not in targets:
                targets.append(t)
        # Spec 046: the model gateway, derived here so an administrator never maintains a second copy of its port in
        # sandbox.relays. Only while it listens and the member may use a route; a member with no model route gets no
        # entry (nothing to reach).
        mgw = self.modelgw
        if mgw is not None and mgw.listening and getattr(mgw, "routes", None):
            # only when a route could serve this member: a derived route of their team or their own provider, or a
            # config route granted by a modelroute item (spec 046, 2026-12-15: team providers are gateway routes) -
            # and only the models the member's team policy allows (review 2026-12-15)
            try:
                mine = mgw.allowed_models(user) if hasattr(mgw, "allowed_models") else None
                if mine is None:
                    mine = mgw.routes_for(user) if hasattr(mgw, "routes_for") else mgw.routes
            except Exception:
                mine = mgw.routes
            t = mgw.relay_target() if mine else None
            if t and t not in targets:
                targets.append(t)
        relays = rl.relay_specs(name, int(user["id"]), targets) if targets else []
        # Spec 036: the programs the sandbox may run are found first on its PATH - the goose folder (uv, uvx, npx)
        # and the administrator's read_dirs, in that order (not the gateway's own Python added below for relays)
        goose_dir = os.path.dirname(str(self.settings.goose_binary or ""))
        path_dirs = list(dict.fromkeys([d for d in [goose_dir, *read_dirs] if d and os.path.isabs(d)]))
        policy = pol_now
        roots = self.write_roots_for(user, policy)          # Modify
        ro_roots = self.read_roots_for(user, policy)        # spec 031: Read & execute only
        mxc_grants = sb.desired_grants(root, roots, read_dirs, self.settings.goose_binary, read_roots=ro_roots)
        if relays:   # the AppContainer relay forwarder runs on the gateway's base Python (not needed with MXC)
            read_dirs = read_dirs + [rl.python_for_container()[1]]
        # Spec 048: folders the member may not reach at all, even inside a granted folder (policy deny_roots; DENY
        # WINS). The MXC policy builder makes them deniedPaths (Windows and Linux). The AppContainer backend has no
        # deny primitive (its grants are an allow entry inherited by everything below the folder), so a worker with
        # deny_roots does not start in AppContainer - it fails closed (workers._start_sandboxed, review round 1
        # finding 4); the file API and the chat firewall still refuse them everywhere.
        deny = list(getattr(roots, "deny", None) or [])
        # Spec 025: both backends' facts; the worker picks the backend at start (MXC, or the AppContainer fallback).
        # Every value is stable between calls: a changed spec marks the worker for a restart when it is quiet.
        # Spec 051: the AppContainer backend's grants are ACL entries - never on a network location (it would change
        # the share's ACL on another computer); MXC grants them (spike 2026-12-23).
        ac_roots = [r for r in roots if not security.is_unc_path(r)]
        ac_ro = [r for r in ro_roots if not security.is_unc_path(r)]
        return {"name": name, "profile_root": root, "relays": relays,
                "grants": sb.desired_grants(root, ac_roots, read_dirs, self.settings.goose_binary, read_roots=ac_ro),
                "caps": sb.NETWORK_CAPS.get(net, sb.NETWORK_CAPS["internet"]),
                "backend": sandbox_backend(self.settings), "config_problems": sandbox_config_problems(self.settings),
                "network": net, "relay_targets": [r["target"] for r in relays], "mxc_grants": mxc_grants,
                "deny": deny, "path_dirs": path_dirs,
                # FIX mxc-asyncio-socketpair (1.26.2): the folder of Goose Web's sitecustomize.py ('' = off)
                "python_shim": self.profiles.python_shim(user),
                "profiles_root": str(self.settings.profiles_root), "system_dir": str(self.settings.system_dir),
                "protected_write": mxc.protected_write_paths(self.settings),
                "protected_any": sorted({p for p in native if p})}

    def public_user(self, u: dict) -> dict:
        return {"id": u["id"], "username": u["username"], "displayName": u["display_name"] or u["username"],
                "email": u["email"], "role": u["role"], "authSource": u["auth_source"],
                "totpEnabled": bool(u["totp_enabled"]), "mustChangePassword": bool(u["must_change_pw"]),
                "profileMode": u["profile_mode"], "disabled": bool(u["disabled"]),
                "locked": u["locked_until"] > time.time(), "createdAt": u["created_at"],
                "lastLoginAt": u["last_login_at"], "lastLogin": u["last_login_at"]}

    def audit(self, request: HTTPConnection, action: str, user: dict | None, target: str = "",
              detail: dict | None = None, ok: bool = True) -> None:
        self.db.audit(action, user=user, ip=self.client_ip(request), target=target, detail=detail, ok=ok)


_RELAY_PROBLEMS_LOGGED: set[str] = set()     # each bad sandbox.relays entry is logged once


def url_origin(url: str) -> str:
    """The browser Origin of an absolute URL: scheme://host[:port], lower-cased, default port omitted."""
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return ""
    if u.scheme not in ("http", "https") or not u.hostname:
        return ""
    host = u.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if port and port != {"http": 80, "https": 443}[u.scheme]:
        host = f"{host}:{port}"
    return f"{u.scheme}://{host}"


_ip_in = security.ip_in  # one implementation, shared with the IP block (ipblock.py)


DEFAULT_BODY_LIMIT = 2 * 1024 * 1024


class BodyTooLarge(HTTPError):
    """413 raised while a request body is being received (A-1/A-2); app.BodyLimit turns it into a response."""

    def __init__(self, message: str = "Request body too large"):
        super().__init__(413, "too_large", message)


async def read_body(request: Request, limit: int) -> bytes:
    """The request body, refused with 413 as soon as it is known to exceed `limit`: up front from Content-Length,
    otherwise while streaming (chunked bodies), so at most `limit` bytes are ever held in memory (A-1)."""
    try:
        declared = int(request.headers.get("content-length") or 0)
    except ValueError:
        raise HTTPError(400, "bad_request", "Invalid Content-Length")
    if declared > limit:
        raise BodyTooLarge()
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise BodyTooLarge()
    return bytes(buf)


async def body_json(request: Request, limit: int = DEFAULT_BODY_LIMIT) -> dict:
    raw = await read_body(request, limit)
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        raise HTTPError(400, "bad_json", "Body must be JSON")
    if not isinstance(data, dict):
        raise HTTPError(400, "bad_json", "Body must be a JSON object")
    return data
