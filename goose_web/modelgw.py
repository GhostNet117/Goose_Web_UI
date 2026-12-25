"""The model gateway: one loopback endpoint a sandboxed member can reach, for every external model (spec 046).

An isolated member's container has no network of its own. The only path Goose Web guarantees is `sandbox.relays`:
a local service on loopback, reached through a per-member forwarder inside that member's container and a named
pipe. A provider that points straight at a vendor (for example `https://api.example.com/v1`) has no forwarder, so every
turn fails in about a second with "Network error: Could not connect" - and widening `sandbox.network` to
`internet+lan` would give every member egress to every private destination on the network. This module is the
narrow path instead: one listener on 127.0.0.1, relayed like any other local service, that holds the vendor
credentials host-side and serves only the models an administrator configured.

  member's goose (container)
     -> http://127.64.x.y:<port>/v1/chat/completions     (per-member forwarder, relay.py)
          -> named pipe -> gateway -> 127.0.0.1:<port>   (this listener)
               -> https://<vendor>/v1/chat/completions   (Authorization injected here)

What it is NOT: an open proxy. The `model` field selects one of the configured routes; a model that is not on the
list is refused (403) and never forwarded. The upstream base URL comes from config.yaml only - nothing a member
sends can change where a request goes. A member's team decides which routes that member may use (A5).

Identity comes from the request's token (Bearer gwm1.<user_id>.<hmac>, constructed like goosesec.token_for with
its own key), never from the body: a member cannot spend another member's budget or reach another member's routes.

Nothing a member sends is logged, audited or kept: counters are per route and per member, plus a daily rollup with
numbers only (mirrors the egress proxy's MX-4 rule). An error line names the class and the route, never the body.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import re
import secrets
import socket
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

log = logging.getLogger("goose_web")

SETTING_KEY = "modelgw_key"          # HMAC key of the member tokens; never leaves the database
PROBE_SETTING = "modelgw_probe"      # {route: [fingerprint, at, ok, ms, status, reason]}
DAILY_TABLE = "modelgw_daily"
MEMBER_TOKEN_ENV = "GOOSE_WEB_MODEL_TOKEN"   # the env name Goose reads the member's gateway token from (secrets.yaml)
MANUAL_PROVIDER_ID = "goose-web-models"      # the one provider for routes declared in config.yaml (modelroute grants)
ORIGIN_CONFIG = "config"
ORIGIN_TEAM = "team"
ORIGIN_USER = "user"

TOKEN_RE = re.compile(r"gwm1\.(\d{1,12})\.([0-9a-f]{64})")
ROUTE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,63}$")
MAX_BODY = 32 * 1024 * 1024          # a large prompt with images; a body over this is refused (413)
NO_STORE = {"Cache-Control": "no-store"}

# The five failure classes of spec 046 A8. Each has a stable code the member's side can show and an HTTP status that
# Goose's OpenAI client reports as a provider error rather than a network error.
ERR_ROUTE = ("route_not_allowed", 403, "This model is not offered to your account's sandbox. Ask an administrator "
                                      "to add it to your team's models.")
ERR_AUTH = ("gateway_unauthorized", 401, "The model gateway did not accept this profile's token. It is renewed at "
                                         "the next start of your agent.")
ERR_UPSTREAM_AUTH = ("upstream_auth", 502, "The model gateway reached the provider, which refused its credential. "
                                           "This is an administrator problem, not yours.")
ERR_UPSTREAM = ("upstream_error", 502, "The provider failed. Try again; if it persists the gateway's health page "
                                       "has the reason.")
ERR_TIMEOUT = ("upstream_timeout", 504, "The provider did not answer in time.")
ERR_UPSTREAM_LIMIT = ("upstream_rate_limited", 429, "The provider is rate limiting this account right now. Try "
                                                    "again in a little while.")
ERR_LIMIT = ("rate_limited", 429, "Too many requests from this account right now.")
ERR_TOO_LARGE = ("too_large", 413, "The request is larger than the gateway forwards.")


def _error(code_status_message: tuple[str, int, str], detail: str = "") -> JSONResponse:
    code, status, message = code_status_message
    body = {"error": {"code": code, "message": message, "type": "model_gateway"}}
    if detail:
        body["error"]["detail"] = detail[:300]
    return JSONResponse(body, status_code=status, headers=NO_STORE)


# ----------------------------------------------------------------------------------------------- configuration
@dataclass
class ModelRoute:
    """One upstream a member may use. Built from config.yaml (`modelgw.routes`) or derived from a team's Provider
    library item (spec 046, 2026-12-15: a provider added to a team is added to the gateway automatically)."""
    id: str
    base_url: str
    credential: str                 # an id in the secret store (config) or the provider's api_key_env (derived); "" = no key
    models: list[str] = field(default_factory=list)
    timeout_s: float = 900.0
    map_model: dict[str, str] = field(default_factory=dict)   # member-facing name -> upstream name
    # Spec 046 (2026-12-14): "openai" (the default) or "anthropic". The member's Goose always speaks OpenAI to this
    # gateway; an anthropic route is translated out and back, so Claude through a local Anthropic-compatible proxy
    # is reachable from the same member-facing URL, with the same key custody.
    engine: str = "openai"
    # Where an anthropic-engine route takes /v1/messages. Default: base_url + "/messages"; a proxy whose base_url is
    # the bare host (a local proxy answering POST /v1/messages) names "/v1/messages" here.
    messages_path: str = "/messages"
    # Extra upstream headers a derived route's provider definition declares (never logged or shown).
    headers: dict[str, str] = field(default_factory=dict)
    # config: hand-written in modelgw.routes and granted with a modelroute item. team / user: derived from a
    # Provider library item (auto routes, 2026-12-15).
    origin: str = "config"
    provider_id: str = ""           # the Goose provider id a derived route serves
    team_id: int | None = None
    user_id: int | None = None
    secrets_from: str = ""          # derived: the profile whose secrets.yaml holds `credential`
    # Derived routes: the provider definition they came from. `model_meta` are its model entries (name, context_limit,
    # reasoning, request_params, ...): the member's gateway provider file is built from them, so an effort variant
    # such as an effort-variant provider (e.g. reasoning_effort "max") keeps it (Goose merges request_params into its requests).
    provider_json: dict = field(default_factory=dict)
    model_meta: list[dict] = field(default_factory=list)

    def upstream_for(self, model: str) -> str | None:
        """The upstream model id, or None when this route does not serve `model`."""
        if model in self.models:
            return self.map_model.get(model, model)
        return None


def _clean_base(url: Any) -> str:
    """https anywhere, http only to loopback (a local proxy). Raises ValueError with the reason."""
    text = str(url or "").strip()
    if not text:
        raise ValueError("base_url is empty")
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("https", "http"):
        raise ValueError(f"base_url {text[:80]!r} must be https (or http to loopback)")
    if not parts.hostname:
        raise ValueError(f"base_url {text[:80]!r} has no host")
    if parts.username or parts.password:
        raise ValueError(f"base_url {text[:80]!r} carries a user or password; use credential")
    if parts.fragment or parts.query:
        raise ValueError(f"base_url {text[:80]!r} must not carry a query or fragment")
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"base_url {text[:80]!r}: plain http is only allowed to loopback")
    return text.rstrip("/")


def load_routes(settings) -> tuple[list[ModelRoute], list[str]]:
    """-> (routes, problems). A bad route is left out and named; it never stops the gateway from starting."""
    raw = settings.get("modelgw", "routes") or []
    problems: list[str] = []
    out: list[ModelRoute] = []
    if not isinstance(raw, (list, tuple)):
        return [], [f"modelgw.routes is {raw!r}; use a list of route entries"]
    seen: set[str] = set()
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            problems.append(f"modelgw.routes[{i}] is not a mapping")
            continue
        rid = str(item.get("id") or "").strip()
        if not ROUTE_ID_RE.match(rid):
            problems.append(f"modelgw.routes[{i}]: id {rid!r} must be letters, digits, dot, dash or underscore")
            continue
        if rid in seen:
            problems.append(f"modelgw.routes[{i}]: id {rid!r} is used twice")
            continue
        try:
            base = _clean_base(item.get("base_url"))
        except ValueError as e:
            problems.append(f"modelgw.routes[{i}] ({rid}): {e}")
            continue
        cred = str(item.get("credential") or "").strip()
        if not cred:
            problems.append(f"modelgw.routes[{i}] ({rid}): credential is required (an id in the secret store)")
            continue
        models = item.get("models")
        if not isinstance(models, (list, tuple)) or not models or not all(isinstance(m, str) and m.strip()
                                                                          for m in models):
            problems.append(f"modelgw.routes[{i}] ({rid}): models must be a non-empty list of model ids")
            continue
        try:
            timeout = float(item.get("timeout_s") or 900)
        except (TypeError, ValueError):
            timeout = 900.0
        timeout = max(10.0, min(3600.0, timeout))
        engine = str(item.get("engine") or "openai").strip().lower()
        if engine not in ("openai", "anthropic"):
            problems.append(f"modelgw.routes[{i}] ({rid}): engine must be openai or anthropic, not {engine!r}")
            continue
        mp = item.get("map_model") if isinstance(item.get("map_model"), dict) else {}
        mapping = {str(k): str(v) for k, v in mp.items() if str(k).strip() and str(v).strip()}
        seen.add(rid)
        mpath = str(item.get("messages_path") or "/messages").strip()
        if not mpath.startswith("/") or "?" in mpath or "#" in mpath:
            problems.append(f"modelgw.routes[{i}] ({rid}): messages_path must be a path starting with '/'")
            continue
        out.append(ModelRoute(id=rid, base_url=base, credential=cred, models=[m.strip() for m in models],
                              timeout_s=timeout, map_model=mapping, engine=engine, messages_path=mpath))
    return out, problems


# ----------------------------------------------------------------------------- routes derived from team providers
# Spec 046 (2026-12-15): "all models/providers added to a team are automatically added to the proxy". A Provider library
# item of a team (kind='provider') - or a provider given to one person (user_items, spec 038) - already says which
# upstream, which credential name and which models that provider is. That definition now becomes a gateway route on
# its own: no hand-written modelgw.routes entry and no modelroute grant to keep in step. The credential is read from
# the source profile's secrets.yaml at request time (Profiles.secret_value), so the vendor key stays there and in no
# member's profile; the member gets a provider file with the SAME provider id that points at the gateway's
# route-scoped URL (/r/<route>/v1), so the team policy (allowed_providers, default_provider), second-factor
# provider_groups aliases and the pickers all keep working unchanged.
def _route_from_provider(item: dict, *, origin: str, taken: set[str], team_id: int | None = None,
                         user_id: int | None = None) -> tuple[ModelRoute | None, str]:
    """One team provider item (or one person's provider row) -> (route, problem). A route that cannot be built is
    left out and named; it never stops the gateway or the other routes."""
    label = f"provider library item {item.get('name') or '?'}" if origin == ORIGIN_TEAM else \
        f"provider given to user {user_id} ({item.get('name') or '?'})"
    payload = item.get("payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            return None, f"{label}: payload is not JSON"
    if not isinstance(payload, dict):
        return None, f"{label}: payload is not a mapping"
    pj = payload.get("json")
    if not isinstance(pj, dict):
        return None, f"{label}: has no provider definition (json)"
    pid = str(payload.get("providerId") or pj.get("name") or item.get("name") or "").strip()
    if not pid or not ROUTE_ID_RE.match(pid) or len(pid) > 64:
        # A provider id Goose accepts but the gateway's route ids do not: the provider file is still delivered the
        # old way (with its key), so nothing is taken away.
        return None, f"{label}: provider id {pid[:80]!r} is not a usable route id; the provider is delivered as before"
    engine = str(pj.get("engine") or "openai").strip().lower()
    if engine not in ("openai", "anthropic"):
        return None, ""      # an engine the gateway does not speak (ollama, ...): leave the provider alone, not a problem
    try:
        base = _clean_base(pj.get("base_url"))
    except ValueError as e:
        return None, f"{label} ({pid}): {e}"
    base_path = str(pj.get("base_path") or "").strip().strip("/")
    if engine == "anthropic":
        raw_models = pj.get("models")
        messages_path = "/" + base_path if base_path else ("/messages" if base.endswith("/v1") else "/v1/messages")
    else:
        messages_path = "/messages"
        if base_path.endswith("chat/completions"):
            prefix = base_path[: -len("chat/completions")].strip("/")
            if prefix and not base.rstrip("/").endswith("/" + prefix):
                base = base + "/" + prefix
    raw_models = pj.get("models")
    models: list[str] = []
    model_meta: list[dict] = []
    for m in raw_models if isinstance(raw_models, list) else []:
        if isinstance(m, str) and m.strip():
            entry = {"name": m.strip()}
        elif isinstance(m, dict) and isinstance(m.get("name"), str) and m["name"].strip():
            entry = m
        else:
            continue
        if entry["name"] not in models:
            models.append(entry["name"])
            model_meta.append(entry)
    # a provider given to one person carries the models given with it (spec 038): "*" = every model of the provider
    if origin == ORIGIN_USER:
        given = payload.get("models") if isinstance(payload.get("models"), list) else []
        given = [str(x).strip() for x in given if isinstance(x, str) and str(x).strip()]
        if given and "*" not in given:
            keep = set(given)
            models = [m for m in models if m in keep]
            model_meta = [e for e in model_meta if e.get("name") in keep]
    if not models:
        return None, f"{label} ({pid}): it lists no models; nothing to route (is the provider file there and valid?)"
    requires_auth = pj.get("requires_auth")
    key_env = str(pj.get("api_key_env") or "").strip()
    credential = key_env if (key_env and requires_auth is not False) else ""
    try:
        timeout = float(pj.get("timeout_seconds") or 900)
    except (TypeError, ValueError):
        timeout = 900.0
    timeout = max(10.0, min(3600.0, timeout))
    hdrs = pj.get("headers") if isinstance(pj.get("headers"), dict) else {}
    headers = {str(k): str(v) for k, v in hdrs.items() if str(k).strip() and isinstance(v, (str, int, float))}
    suffix = f"_t{team_id}" if origin == ORIGIN_TEAM else f"_u{user_id}"
    rid = pid
    if rid in taken:
        room = 64 - len(suffix)
        rid = pid[:room] + suffix
    n = 2
    while rid in taken:
        tail = f"{suffix}_{n}"
        rid = pid[: 64 - len(tail)] + tail
        n += 1
    taken.add(rid)
    return ModelRoute(id=rid, base_url=base, credential=credential, models=models, timeout_s=timeout,
                      engine=engine, messages_path=messages_path or "/messages", headers=headers, origin=origin,
                      provider_id=pid, team_id=team_id, user_id=user_id,
                      secrets_from=str(payload.get("secretsFrom") or "").strip(),
                      provider_json=pj, model_meta=model_meta), ""


def derive_routes(items: list[dict], user_items: list[dict], taken: set[str] | None = None
                  ) -> tuple[list[ModelRoute], list[str]]:
    """-> (derived routes, problems) for every Provider library item of a team and every provider given to one
    person. `taken`: route ids already used (config.yaml routes and anything assigned before)."""
    used = set(taken or ())
    routes: list[ModelRoute] = []
    problems: list[str] = []
    for it in items or []:
        r, p = _route_from_provider(it, origin=ORIGIN_TEAM, taken=used, team_id=it.get("team_id"))
        if r is not None:
            routes.append(r)
        if p:
            problems.append(p)
    for it in user_items or []:
        r, p = _route_from_provider(it, origin=ORIGIN_USER, taken=used, user_id=it.get("user_id"))
        if r is not None:
            routes.append(r)
        if p:
            problems.append(p)
    return routes, problems


def derive_routes_from_db(db, taken: set[str] | None = None) -> tuple[list[ModelRoute], list[str]]:
    items = db.query("SELECT team_id, name, payload FROM team_items WHERE kind='provider' ORDER BY team_id, name")
    own = db.query("SELECT user_id, name, payload FROM user_items WHERE kind='provider' ORDER BY user_id, name")
    return derive_routes(items or [], own or [], taken)


def _route_covers_url(route: ModelRoute, base_url: str) -> bool:
    return bool(base_url) and route.base_url.rstrip("/").lower() == str(base_url).rstrip("/").lower()


# ----------------------------------------------------------------------------------------------- identity
def _key(db) -> bytes:
    stored = db.get_setting(SETTING_KEY)
    if isinstance(stored, str) and stored:
        with contextlib.suppress(ValueError):
            return bytes.fromhex(stored)
    key = secrets.token_bytes(32)
    db.set_setting(SETTING_KEY, key.hex())
    return key


def rotate_key(db) -> None:
    db.set_setting(SETTING_KEY, secrets.token_bytes(32).hex())


def token_for(db, user_id: int, key: bytes | None = None) -> str:
    """The member's gateway token. Shaped like goosesec.token_for (a version, an id, an HMAC) but its own key, so a
    classifier token and a gateway token are not interchangeable."""
    k = key if key is not None else _key(db)
    mac = hmac.new(k, f"modelgw:{int(user_id)}".encode(), hashlib.sha256).hexdigest()
    return f"gwm1.{int(user_id)}.{mac}"


def verify_token(db, token: str | None, key: bytes | None = None) -> int | None:
    if not token:
        return None
    m = TOKEN_RE.fullmatch(token.strip())
    if not m:
        return None
    uid = int(m.group(1))
    k = key if key is not None else _key(db)
    want = hmac.new(k, f"modelgw:{uid}".encode(), hashlib.sha256).hexdigest()
    return uid if hmac.compare_digest(want, m.group(2)) else None


# ----------------------------------------------------------------------------------------------- the counters
class Counters:
    """Per route and per member, numbers only. No prompt, header or body is ever kept (A7)."""

    def __init__(self) -> None:
        self.since = time.time()
        self.routes: dict[str, dict] = {}
        self.members: dict[int, dict] = {}
        self.last_error: dict[str, dict] = {}
        # Spec 051 FR-006: adversary reviews per reviewer route - answered there, or by the chat's own model instead
        self.reviews: dict[str, dict] = {}

    def review(self, route: str, redirected: bool, not_allowed: bool = False) -> None:
        """redirected = answered by the reviewer route; else the chat's own model answered: `fallback` (the reviewer
        could not answer) or `notAllowed` (security round 1: this member may not use the reviewer route and model)."""
        r = self.reviews.setdefault(route, {"redirected": 0, "fallback": 0, "notAllowed": 0, "lastAt": None})
        if redirected:
            r["redirected"] += 1
            r["lastAt"] = time.time()
        elif not_allowed:
            r["notAllowed"] = int(r.get("notAllowed") or 0) + 1
        else:
            r["fallback"] += 1

    def _r(self, route: str) -> dict:
        return self.routes.setdefault(route, {"requests": 0, "ok": 0, "refused": 0, "errors": 0, "bytesIn": 0,
                                              "bytesOut": 0, "tokens": 0, "lastMs": 0.0, "lastAt": 0.0})

    def request(self, uid: int, route: str, bytes_in: int) -> None:
        r = self._r(route)
        r["requests"] += 1
        r["bytesIn"] += max(0, bytes_in)
        m = self.members.setdefault(uid, {"requests": 0, "ok": 0, "refused": 0, "errors": 0, "tokens": 0})
        m["requests"] += 1

    def ok(self, uid: int, route: str, bytes_out: int, tokens: int, ms: float) -> None:
        r = self._r(route)
        r["ok"] += 1
        r["bytesOut"] += max(0, bytes_out)
        r["tokens"] += max(0, tokens)
        r["lastMs"], r["lastAt"] = round(ms, 1), time.time()
        m = self.members.setdefault(uid, {"requests": 0, "ok": 0, "refused": 0, "errors": 0, "tokens": 0})
        m["ok"] += 1
        m["tokens"] += max(0, tokens)

    def refused(self, uid: int, route: str, code: str, detail: str = "") -> None:
        self._r(route)["refused"] += 1
        self.members.setdefault(uid, {"requests": 0, "ok": 0, "refused": 0, "errors": 0, "tokens": 0})["refused"] += 1
        self.last_error[route] = {"at": time.time(), "code": code, "detail": detail[:200]}

    def failed(self, uid: int, route: str, code: str, detail: str = "") -> None:
        self._r(route)["errors"] += 1
        self.members.setdefault(uid, {"requests": 0, "ok": 0, "refused": 0, "errors": 0, "tokens": 0})["errors"] += 1
        self.last_error[route] = {"at": time.time(), "code": code, "detail": detail[:200]}

    def describe(self) -> dict:
        return {"since": self.since, "routes": {k: dict(v) for k, v in self.routes.items()},
                "members": {str(k): dict(v) for k, v in self.members.items()},
                "lastError": {k: dict(v) for k, v in self.last_error.items()},
                "reviews": {k: dict(v) for k, v in self.reviews.items()}}


# ----------------------------------------------------------------------------------------------- the service
class ModelGateway:
    """The listener, its routes, its tokens and its counters. One per gateway (Ctx.modelgw)."""

    CACHE_TTL = 15.0

    def __init__(self, settings, db, *, port: int | None = None, ephemeral: bool = False, client=None):
        self.settings = settings
        self.db = db
        self.ephemeral = ephemeral
        self.enabled = bool(settings.get("modelgw", "enabled", False))
        self.port = 0 if ephemeral else int(port if port is not None else (settings.get("modelgw", "port", 0) or 0))
        def num(key: str, default: float, lo: float, hi: float) -> float:
            v = settings.get("modelgw", key, default)
            try:
                if isinstance(v, bool):
                    raise ValueError
                return max(lo, min(hi, float(v if v not in (None, "") else default)))
            except (TypeError, ValueError):
                log.warning("model gateway: modelgw.%s is %r, not a number; using %s", key, v, default)
                return default
        self.default_timeout = num("upstream_timeout_s", 900, 10, 3600)
        self.max_conn = int(num("max_connections", 256, 8, 4096))
        self.state = "off"
        self.reason = ""
        self.bound_port = 0
        self.since = time.time()
        # config routes are the hand-written modelgw.routes entries (origin config). Derived routes (team / user
        # Provider library items) are merged in by reload_routes(), called at start and by the caller after any
        # team / user item or membership change (api._reprovision calls invalidate()).
        self.manual_routes, self.manual_problems = load_routes(settings)
        self.routes: list[ModelRoute] = list(self.manual_routes)
        self.problems: list[str] = list(self.manual_problems)
        # Derivation source: (settings, db) by default; the app may replace it with a function that returns
        # (team provider items, user provider items) - the same reads Profiles.provision makes. Tests can set it.
        self._provider_source: Any = None
        # (username, credential env name) -> value, set by app.py to Profiles.secret_value: a derived route's
        # credential is read from the source profile's secrets.yaml (never from a member's profile)
        self.secret_lookup: Any = None
        self.counters = Counters()
        # M2 (review 2026-12-14): one member must not be able to open as many upstream calls as the global
        # connection limit allows and starve every other member. A token bucket per member, per minute.
        from .security import RateLimiter
        self.limiter = RateLimiter(int(num("rate_per_minute", 240, 10, 100000)), 60.0)
        self._server = None
        self._task: asyncio.Task | None = None
        self._sock: socket.socket | None = None
        self._stopping = False
        self._cache: dict[str, tuple[float, Any]] = {}
        self._client = client
        self.app = Starlette(routes=[
            Route("/v1/chat/completions", self.chat, methods=["POST"]),
            Route("/v1/models", self.models, methods=["GET"]),
            # derived (team / user provider) routes: one route-scoped URL per provider, so two providers that offer
            # the same model id (effort variants, a second account) are never confused and a provider's file cannot
            # select another provider's route
            Route("/r/{rid:str}/v1/chat/completions", self.chat, methods=["POST"]),
            Route("/r/{rid:str}/v1/models", self.models, methods=["GET"]),
            Route("/gw/health", self.health, methods=["GET"]),
            Route("/gw/probe", self.probe, methods=["POST"]),
        ], exception_handlers={404: self._not_found, 405: self._not_found, 500: self._failed})

    # ------------------------------------------------------------------ state
    @property
    def listening(self) -> bool:
        return self.state == "listening"

    @property
    def base_url(self) -> str | None:
        """The member-facing base URL, or None while the gateway does not hold the port."""
        return f"http://127.0.0.1:{self.bound_port}/v1" if self.listening else None

    def relay_target(self) -> str | None:
        """The entry workers put through relay_specs, derived here - never a second global config list (A1)."""
        if not (self.enabled and self.listening and self.bound_port):
            return None
        return f"127.0.0.1:{self.bound_port}"

    def model_ids(self, routes: list[ModelRoute] | None = None) -> list[str]:
        return [m for r in (routes if routes is not None else self.routes) for m in r.models]

    def route_for(self, model: str, allowed_routes: set[str] | None = None,
                  routes: list[ModelRoute] | None = None) -> ModelRoute | None:
        """The route that serves `model`. M1 (review 2026-12-14): when two routes list the same model name, the FIRST
        in config order must not decide - only a route this member was granted may serve the request. `allowed_routes`
        None means "any" (an administrator, and the probe). `routes` limits the search (a route-scoped URL)."""
        for r in (routes if routes is not None else self.routes):
            if r.upstream_for(model) is None:
                continue
            if allowed_routes is None or r.id in allowed_routes:
                return r
        return None

    def route_by_id(self, rid: str) -> ModelRoute | None:
        for r in self.routes:
            if r.id == rid:
                return r
        return None

    def reload_routes(self) -> None:
        """Re-derive the routes from the Provider library items (team items + user_items) and merge them after
        the config.yaml routes. Called at start and by invalidate(); cheap (two small reads, no network)."""
        try:
            items, own = self._provider_source() if callable(self._provider_source) else (
                self.db.query("SELECT team_id, name, payload FROM team_items WHERE kind='provider' ORDER BY team_id, name"),
                self.db.query("SELECT user_id, name, payload FROM user_items WHERE kind='provider' ORDER BY user_id, name"))
        except Exception as e:     # a broken read must never take the gateway down
            log.warning("model gateway: providers could not be read for derived routes (%s: %s)",
                        e.__class__.__name__, str(e)[:200])
            items, own = [], []
        taken = {r.id for r in self.manual_routes}
        derived, problems = derive_routes(items or [], own or [], taken)
        self.routes = list(self.manual_routes) + derived
        self.problems = list(self.manual_problems) + problems

    def describe(self) -> dict:
        return {"enabled": self.enabled, "state": self.state, "reason": self.reason,
                "port": self.bound_port or self.port, "baseUrl": self.base_url,
                "relay": self.relay_target(),
                "routes": [{"id": r.id, "engine": r.engine, "models": r.models, "baseUrl": _redact(r.base_url),
                            "origin": r.origin, "provider": r.provider_id, "team": r.team_id, "user": r.user_id,
                            "credentialSet": bool(self._secret(r))} for r in self.routes],
                "problems": self.problems, "timeoutS": self.default_timeout, "since": self.since,
                "counters": self.counters.describe(), "probe": self.probe_cache()}

    def _cached(self, name: str, fn) -> Any:
        hit = self._cache.get(name)
        now = time.monotonic()
        if hit and now - hit[0] < self.CACHE_TTL:
            return hit[1]
        value = fn()
        self._cache[name] = (now, value)
        if len(self._cache) > 4096:
            self._cache.clear()
        return value

    def invalidate(self) -> None:
        """Forget every cached grant and re-derive the routes (a team / user item or membership changed)."""
        self._cache.clear()
        self.reload_routes()

    def _user(self, token: str) -> dict | None:
        """The identity behind a member token, read fresh on every request (review 2026-12-15 L1: a disabled
        account or a changed role must take effect at once, not after CACHE_TTL). `policy_overrides` is carried
        so `_member_policy` evaluates the same policy as Ctx.policy_for (review 2026-12-15 M1)."""
        key = self._cached("key", lambda: _key(self.db))
        uid = verify_token(self.db, token, key)
        if uid is None:
            return None
        return self.db.one("SELECT id, username, role, disabled, policy_overrides FROM users "
                           "WHERE id=? AND disabled=0", (uid,))

    def member_token(self, user_id: int) -> str:
        """The token a profile is given for this gateway (renewed at every provisioning)."""
        return token_for(self.db, int(user_id))

    def allowed_models(self, user: dict) -> set[str]:
        """The model ids this member may use (public form of _allowed_models, for provisioning and the picker)."""
        return self._allowed_models(user)

    def _granted(self, user: dict) -> set[str]:
        """The route ids this member's team was granted by a `modelroute` item (config.yaml routes; M1: picks the
        route that serves a model name)."""
        def load() -> set[str]:
            rows = self.db.query(
                "SELECT ti.payload FROM team_items ti JOIN team_members tm ON tm.team_id = ti.team_id "
                "WHERE tm.user_id=? AND ti.kind='modelroute'", (user["id"],))
            allowed: set[str] = set()
            for row in rows or []:
                with contextlib.suppress(ValueError, TypeError, KeyError):
                    payload = json.loads(row["payload"]) if isinstance(row["payload"], str) else row["payload"]
                    rid = payload.get("route")
                    if rid:
                        allowed.add(str(rid))
            return allowed
        return self._cached(f"granted:{user['id']}", load)

    def _team_ids(self, user: dict) -> set[int]:
        def load() -> set[int]:
            rows = self.db.query("SELECT team_id FROM team_members WHERE user_id=?", (user["id"],))
            return {int(r["team_id"]) for r in rows or []}
        return self._cached(f"teams:{user['id']}", load)

    def routes_for(self, user: dict) -> list[ModelRoute]:
        """Every route this user may reach through the gateway (spec 046, 2026-12-15: a Provider library item of the
        user's team, or a provider given to the user alone, is a route automatically):
          - derived from a team Provider item: every member of that team;
          - derived from a provider given to one person (user_items): that person only (it wins over the team's
            row of the same provider, as useritems.merge does for the profile);
          - config.yaml routes: the team's `modelroute` grants (M1).
        Administrators may reach every route."""
        if user.get("role") == "admin":
            return list(self.routes)
        teams = self._team_ids(user)
        granted = self._granted(user)
        picked: dict[str, ModelRoute] = {}
        for r in self.routes:
            if r.origin == ORIGIN_TEAM and r.team_id in teams:
                picked.setdefault(r.provider_id or r.id, r)
            elif r.origin == ORIGIN_USER and r.user_id == int(user["id"]):
                picked[r.provider_id or r.id] = r
        out = [picked[k] for k in sorted(picked)]
        out += [r for r in self.routes if r.origin == ORIGIN_CONFIG and r.id in granted]
        return out

    def team_routes(self, team_id: int) -> list[ModelRoute]:
        """The routes derived from this team's Provider library items (for the admin page: what a team's
        providers are on the gateway as)."""
        return [r for r in self.routes if r.origin == ORIGIN_TEAM and r.team_id == int(team_id)]

    def _member_policy(self, user: dict) -> dict | None:
        """The member's effective team policy (policy.effective_policy with user_items grants, as Ctx.policy_for
        computes it), or None for an administrator (not restricted by a team policy). Cached; invalidate() clears.
        Review 2026-12-15 M1: the user row passed to effective_policy carries the person's policy_overrides - a
        narrow row ({id, username, role, disabled}) evaluated the team policy alone and let a model the
        administrator removed for this person through the gateway."""
        if user.get("role") == "admin":
            return None
        def load() -> dict:
            from . import policy as polmod, useritems
            # the full row from the database, whatever shape the caller's dict has (provisioning passes the
            # full user row; a request used to pass a five-column row): policy_overrides MUST be there
            row = self.db.user_by_id(int(user["id"])) or user
            return polmod.effective_policy(row, self.db.user_teams(user["id"]),
                                           grants=useritems.grants(self.db, user["id"]))
        return self._cached(f"policy:{user['id']}", load)

    def _route_models_for(self, user: dict, route: ModelRoute) -> list[str]:
        """The models of `route` this member may actually use (review 2026-12-15, CWE-863). A route derived from a
        Provider library item or a user_items row is checked against the member's team policy as well: the provider
        must be in allowed_providers and each model must pass policy.model_allowed (allowed_models, or the models
        granted to this person with that provider) - the same authorization the ACP path and the chat pickers
        enforce. Without it, adding a provider to a team's library would let every member call every model of it
        even when the team's policy restricts them. A config.yaml route granted by a modelroute item stays
        grant-only (spec 046 A5: the grant is the administrator's explicit act for that route)."""
        pol = self._member_policy(user)
        if pol is None:
            return list(route.models)
        if route.origin in (ORIGIN_TEAM, ORIGIN_USER):
            from . import policy as polmod
            provider = route.provider_id or route.id
            if not polmod.allows(pol, "allowed_providers", provider):
                return []
            return [m for m in route.models if polmod.model_allowed(pol, m, provider)]
        return list(route.models)

    def _route_allowed(self, user: dict, route: ModelRoute) -> bool:
        return any(r.id == route.id for r in self.routes_for(user))

    def _allowed_routes(self, user: dict) -> set[str]:
        return {r.id for r in self.routes_for(user)}

    def _allowed_models(self, user: dict) -> set[str]:
        """A5: the models this member may use (within the team policy). Administrators see every route."""
        return {m for r in self.routes_for(user) for m in self._route_models_for(user, r)}

    def manual_allowed_models(self, user: dict) -> set[str]:
        """Public form of _manual_allowed_models (for the goose-web-models provider and its file)."""
        return self._manual_allowed_models(user)

    def _manual_allowed_models(self, user: dict) -> set[str]:
        """What the generic /v1 endpoint (the goose-web-models provider: config.yaml routes granted by a modelroute
        item) may serve this user. Derived routes are served only at their route-scoped URL (/r/<id>/v1)."""
        if user.get("role") == "admin":
            return {m for r in self.manual_routes for m in r.models}
        ids = self._granted(user)
        return {m for r in self.manual_routes if r.id in ids for m in r.models}

    def gateway_providers(self, user: dict) -> list[tuple[str, dict]]:
        """(provider id, provider JSON) for every derived route this user may reach - one provider file per
        Provider library item, with the SAME provider id Goose already knows (so the team policy
        allowed_providers, default_provider, provider_groups aliases and the pickers all keep working), pointing
        at the gateway's route-scoped URL. The key is the member's own gateway token (api_key_env
        GOOSE_WEB_MODEL_TOKEN); no vendor credential enters the profile. Profiles._model_gateway_providers adds
        the goose-web-models provider for config.yaml routes."""
        if not (self.listening and self.bound_port):
            return []
        out: list[tuple[str, dict]] = []
        seen: set[str] = set()
        for r in self.routes_for(user):
            if r.origin not in (ORIGIN_TEAM, ORIGIN_USER) or not r.provider_id or r.provider_id in seen:
                continue
            seen.add(r.provider_id)
            # review 2026-12-15 (CWE-863): the provider file lists only the models the member's team policy allows
            allowed = set(self._route_models_for(user, r))
            if not allowed:
                continue
            pj = r.provider_json or {}
            models = []
            for e in r.model_meta or [{"name": m} for m in r.models]:
                if isinstance(e, dict) and e.get("name") in allowed:
                    models.append(dict(e))
            if not models:
                models = [{"name": m} for m in r.models if m in allowed]
            out.append((r.provider_id, {
                "name": r.provider_id,
                "engine": "openai",          # the member's Goose always speaks OpenAI to the gateway
                "display_name": str(pj.get("display_name") or r.provider_id),
                "description": str(pj.get("description") or "")[:500],
                "base_url": f"http://127.0.0.1:{self.bound_port}/r/{r.id}/v1",
                "models": models,
                "supports_streaming": bool(pj.get("supports_streaming", True)),
                "requires_auth": True,
                "api_key_env": MEMBER_TOKEN_ENV,
            }))
        return out

    # ------------------------------------------------------------------ responses
    async def _not_found(self, request: Request, exc) -> Response:
        return _error(("not_found", 404, "Not found"))

    async def _failed(self, request: Request, exc) -> Response:
        log.exception("model gateway")
        return _error(("server_error", 500, "The gateway failed to handle the request"))

    async def _body(self, request: Request) -> bytes | None:
        try:
            declared = int(request.headers.get("content-length") or 0)
        except ValueError:
            declared = 0
        if declared > MAX_BODY:
            return None
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BODY:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    def _bearer(self, request: Request) -> dict | None:
        auth = request.headers.get("authorization") or ""
        scheme, _, token = auth.partition(" ")
        return self._user(token.strip()) if scheme.lower() == "bearer" else None

    # ------------------------------------------------------------------ the routes
    async def models(self, request: Request) -> Response:
        user = self._bearer(request)
        if not user:
            self.counters.refused(0, "-", ERR_AUTH[0])
            return _error(ERR_AUTH)
        rid = request.path_params.get("rid")
        if rid:
            # route-scoped URL: only that route's models (within the member's team policy), and only for a member
            # who may reach that route
            route = self.route_by_id(str(rid))
            if route is None or not self._route_allowed(user, route):
                self.counters.refused(user["id"], route.id if route else "-", ERR_ROUTE[0])
                return _error(ERR_ROUTE)
            ids = self._route_models_for(user, route)
        else:
            allowed = self._manual_allowed_models(user)
            ids = [m for m in self.model_ids(self.manual_routes) if m in allowed]
        data = [{"id": m, "object": "model", "owned_by": "goose-web-gateway"} for m in ids]
        return JSONResponse({"object": "list", "data": data}, headers=NO_STORE)

    async def health(self, request: Request) -> Response:
        user = self._bearer(request)
        if not user or user.get("role") != "admin":
            self.counters.refused((user or {}).get("id") or 0, "-", ERR_AUTH[0])
            return _error(ERR_AUTH)
        return JSONResponse(self.describe(), headers=NO_STORE)

    async def chat(self, request: Request) -> Response:
        user = self._bearer(request)
        if not user:
            self.counters.refused(0, "-", ERR_AUTH[0])
            return _error(ERR_AUTH)
        raw = await self._body(request)
        if raw is None:
            self.counters.refused(user["id"], "-", ERR_TOO_LARGE[0])
            return _error(ERR_TOO_LARGE)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.counters.refused(user["id"], "-", "bad_request")
            return _error(("bad_request", 400, "The body is not valid JSON"))
        if not isinstance(payload, dict) or not isinstance(payload.get("model"), str):
            self.counters.refused(user["id"], "-", "bad_request")
            return _error(("bad_request", 400, 'The body needs a "model"'))
        model = payload["model"].strip()
        rid = str(request.path_params.get("rid") or "").strip()
        if rid:
            # route-scoped URL (/r/<id>/v1): the provider file of a derived route. The member must reach that
            # route (their team's Provider item, or their own provider), and the route must serve the model.
            route = self.route_by_id(rid)
            # review 2026-12-15 (CWE-863): the model must also pass the member's team policy (allowed_providers /
            # allowed_models / granted_models) - adding a provider to a team's library must not open models the
            # team's policy excludes
            ok_route = route is not None and self._route_allowed(user, route) \
                and model in self._route_models_for(user, route)
            if not ok_route:
                # review 2026-12-15 L2: the member's model text is never kept unless this route actually serves it
                known = model if (route is not None and route.upstream_for(model) is not None) else ""
                self.counters.refused(user["id"], route.id if route else "-", ERR_ROUTE[0], known)
                self._audit_refusal_scoped(user, route.id if route else "", ERR_ROUTE[0], model)
                return _error(ERR_ROUTE)
        else:
            # the generic URL (/v1): config.yaml routes granted to the team by a `modelroute` item, and an
            # administrator. A derived route's model is not served here: its own URL names the provider.
            allowed = self._manual_allowed_models(user)
            # M1 (review 2026-12-14): the route for a model name must be one this member was granted - two routes
            # listing the same name must not be decided by their order in config.yaml.
            allowed_routes = {r.id for r in self.manual_routes} if user.get("role") == "admin" else self._granted(user)
            route = self.route_for(model, allowed_routes, routes=self.manual_routes)
            # A model that exists but is not this member's, and a model that does not exist at all, are the same
            # answer on the wire: a member learns nothing about routes they do not have.
            if route is None or model not in allowed:
                # review 2026-12-15 L2: keep the model text only when a route this member was granted serves it
                known = model if (route is not None and route.upstream_for(model) is not None) else ""
                self.counters.refused(user["id"], route.id if route else "-", ERR_ROUTE[0], known)
                self._audit_refusal(user, route.id if route else "-", ERR_ROUTE[0], model)
                return _error(ERR_ROUTE)
        # Spec 051 FR-003..FR-005: Goose's adversary review goes to the reviewer model when one is chosen - only after
        # the member's own route and model were allowed above. When the reviewer cannot answer, the request goes on
        # unchanged to that route and model (the chat's own), so a review is never lost; the rate limit counts once.
        limited = False
        target = self._review_target(payload)
        if target is not None and not self.reviewer_allowed(user, *target):
            # Security round 1 (CWE-863): the review shape is text the member controls, so it can never be a grant.
            # The reviewer route answers only members who may use that route and model anyway; everyone else's
            # review stays on the chat's own route and model, which were authorized above.
            self.counters.review(target[0].id, redirected=False, not_allowed=True)
            target = None
        if target is not None:
            if not self.limiter.hit(str(user["id"])):
                self.counters.refused(user["id"], route.id, ERR_LIMIT[0])
                return _error(ERR_LIMIT)
            limited = True
            sent = await self._send_review(request, user, payload, len(raw), *target)
            if sent is not None:
                return sent
        secret = self._secret(route)
        if route.credential and not secret:
            self.counters.failed(user["id"], route.id, ERR_UPSTREAM_AUTH[0], f"secret {route.credential} is missing")
            return _error(ERR_UPSTREAM_AUTH, f"credential {route.credential!r} is not configured")
        if not limited and not self.limiter.hit(str(user["id"])):
            self.counters.refused(user["id"], route.id, ERR_LIMIT[0])
            return _error(ERR_LIMIT)
        self.counters.request(user["id"], route.id, len(raw))
        upstream = route.upstream_for(model) or model
        body = _with_request_params({**payload, "model": upstream}, route, model)
        return await self._forward(request, user, route, body, secret or "")

    # ------------------------------------------------------------------ spec 051: the reviewer model
    def _review_target(self, payload: dict) -> tuple[ModelRoute, str] | None:
        """(reviewer route, its member-facing model) when a reviewer model is chosen (Admin > Security) and `payload`
        is Goose's adversary review; else None. A chosen reviewer that is no longer a route and model of this gateway
        counts as a fallback: the chat's own model answers."""
        from . import goosesec
        try:
            cfg = self._cached("goosesec", lambda: goosesec.load(self.db))
            rid, model = goosesec.reviewer_of(cfg)
        except Exception:
            log.exception("model gateway: the reviewer setting could not be read; reviews use the chat's own model")
            return None
        if not rid or not is_adversary_review(payload):
            return None
        route = self.route_by_id(rid)
        if route is None or route.upstream_for(model) is None:
            self.counters.review(rid, redirected=False)
            return None
        return route, model

    def reviewer_allowed(self, user: dict, route: ModelRoute, model: str) -> bool:
        """Security round 1 (CWE-863): a review is answered by the reviewer route only for a member who may use that
        route and model through this gateway anyway (the same checks chat() makes for the member's own route), so
        choosing a reviewer model never widens what a member can reach."""
        try:
            return self._route_allowed(user, route) and model in self._route_models_for(user, route)
        except Exception:
            log.exception("model gateway: reviewer authorization failed; this review uses the chat's own model")
            return False

    def reviewer_reach(self, users: list[dict], options: list[ModelRoute] | None = None) -> dict[str, dict[str, int]]:
        """For the admin page: {route id: {model: how many of `users` may use it}} - whose reviews a reviewer model
        would answer. One routes_for / _route_models_for per user and route (both cached)."""
        routes = list(self.routes if options is None else options)
        reach: dict[str, dict[str, int]] = {r.id: {m: 0 for m in r.models} for r in routes}
        for u in users:
            try:
                mine = {r.id for r in self.routes_for(u)}
                for r in routes:
                    if r.id in mine:
                        for m in self._route_models_for(u, r):
                            if m in reach[r.id]:
                                reach[r.id][m] += 1
            except Exception:
                log.exception("model gateway: reviewer reach for user %s", u.get("id"))
        return reach

    async def _send_review(self, request: Request, user: dict, payload: dict, size: int, route: ModelRoute,
                           model: str) -> Response | None:
        """Forward a review to the reviewer route (counted on it, like any request of this member). None = it could
        not be answered there (no credential, or an error status before any answer was streamed): the caller sends
        the original request to the member's own route instead."""
        secret = self._secret(route)
        if route.credential and not secret:
            self.counters.failed(user["id"], route.id, ERR_UPSTREAM_AUTH[0], "reviewer: credential missing")
            self.counters.review(route.id, redirected=False)
            return None
        self.counters.request(user["id"], route.id, size)
        resp = await self._forward(request, user, route, reviewer_body(payload, route, model), secret or "",
                                   review=True)
        if resp.status_code >= 400:
            self.counters.review(route.id, redirected=False)
            return None
        # security round 3 (CWE-636): Goose gets the reviewer's answer only when it holds a verdict Goose can read -
        # a cut-off or verdict-less answer would let the tool call run; the chat's own model answers instead
        try:
            answer = json.loads(bytes(resp.body or b"").decode("utf-8"))
        except (ValueError, UnicodeDecodeError, AttributeError):
            answer = None
        so = payload.get("stream_options")
        try:      # round 6 note: a malformed answer (odd field types) falls back as well - never a 500 to Goose
            verdict = review_verdict(answer)
            reply = None if verdict is None else review_reply(
                answer, verdict, payload.get("stream") is True, isinstance(so, dict) and so.get("include_usage") is True)
        except Exception:
            verdict = reply = None
        if reply is None:
            log.info("model gateway: the reviewer route %s gave no readable verdict (cut off or not ALLOW/BLOCK); the "
                     "chat's own model reviews this tool call", route.id)
            self.counters.review(route.id, redirected=False)
            return None
        self.counters.review(route.id, redirected=True)
        return reply

    def reviewer_stats(self) -> dict:
        """FR-006: reviews of the chosen reviewer route since the gateway started: {route, redirected, fallback,
        lastAt, since}; numbers only."""
        from . import goosesec
        try:
            rid, model = goosesec.reviewer_of(self._cached("goosesec", lambda: goosesec.load(self.db)))
        except Exception:
            rid, model = "", ""
        r = self.counters.reviews.get(rid) or {} if rid else {}
        return {"route": rid, "model": model, "redirected": int(r.get("redirected") or 0),
                "fallback": int(r.get("fallback") or 0), "notAllowed": int(r.get("notAllowed") or 0),
                "lastAt": r.get("lastAt"), "since": self.counters.since}

    def _secret(self, route: ModelRoute) -> str | None:
        """The vendor credential. A config.yaml route's credential lives in Goose Web's own store (A2) - the
        setting `modelgw_credentials`, a mapping of credential id -> value written by the admin page's secret form.
        A derived route's credential is the provider's `api_key_env`, read from the source profile's secrets.yaml
        (Profiles.secret_value, wired by app.py as `secret_lookup`) at request time - the vendor key stays in the
        source profile and in no member's profile. A route with no credential (`credential` "") needs none."""
        if not route.credential:
            return ""
        if route.origin == ORIGIN_CONFIG:
            def load() -> dict:
                stored = self.db.get_setting("modelgw_credentials")
                return stored if isinstance(stored, dict) else {}
            creds = self._cached("creds", load)
            value = creds.get(route.credential)
        else:
            lookup = self.secret_lookup
            def load_file() -> str | None:
                v = lookup(route.secrets_from, route.credential) if callable(lookup) else None
                return v.strip() if isinstance(v, str) and v.strip() else None
            value = self._cached(f"secret:{route.secrets_from}:{route.credential}", load_file)
        return value.strip() if isinstance(value, str) and value.strip() else None

    async def _forward(self, request: Request, user: dict, route: ModelRoute, body: dict, secret: str,
                       review: bool = False) -> Response:
        import httpx
        anthropic = (route.engine == "anthropic")
        want_stream = bool(body.get("stream"))
        if anthropic:
            # Spec 046 (2026-12-14): an Anthropic-engine route (Claude through a local Anthropic-compatible proxy).
            # The member speaks OpenAI; this is the only place the two shapes meet.
            headers = {"x-api-key": secret, "Authorization": f"Bearer {secret}",
                       "anthropic-version": ANTHROPIC_VERSION, "Content-Type": "application/json",
                       "Accept": "text/event-stream" if want_stream else "application/json"}
            send_body = to_anthropic_body(body, body.get("model") or "")
        else:
            headers = {"Authorization": f"Bearer {secret}", "Content-Type": "application/json",
                       "Accept": "text/event-stream" if want_stream else "application/json"}
            send_body = body
        if not secret:
            headers.pop("Authorization", None)       # a route with no credential (a local model server)
            headers.pop("x-api-key", None)
        for k, v in (route.headers or {}).items():
            headers[str(k)] = str(v)                  # extra upstream headers the provider definition declares
        t0 = time.perf_counter()
        client = self._client
        own = client is None
        if own:
            client = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(route.timeout_s or self.default_timeout,
                                                                              connect=15.0))
        url = f"{route.base_url}" + (route.messages_path if anthropic else "/chat/completions")
        try:
            if want_stream:
                req = client.build_request("POST", url, json=send_body, headers=headers)
                resp = await client.send(req, stream=True)

                async def gen():
                    total, tokens = 0, 0
                    conv = _AnthropicStream(str(body.get("model") or "")) if anthropic else None
                    buf = b""
                    try:
                        async for chunk in resp.aiter_raw():
                            total += len(chunk)
                            if conv is None:
                                tokens = _usage_from_sse(chunk, tokens)
                                yield chunk
                                continue
                            # line-buffered, so a JSON event split across TCP reads is still translated whole
                            buf += chunk
                            while b"\n" in buf:
                                line, buf = buf.split(b"\n", 1)
                                out = conv.feed(line)
                                if out:
                                    yield out
                            tokens = conv.tokens
                        if conv is not None:
                            if buf.strip():
                                out = conv.feed(buf)
                                if out:
                                    yield out
                            yield conv.end()
                    finally:
                        with contextlib.suppress(Exception):
                            await resp.aclose()
                        ms = (time.perf_counter() - t0) * 1000
                        if resp.status_code == 200:
                            self.counters.ok(user["id"], route.id, total, tokens, ms)
                        else:
                            code = (ERR_UPSTREAM_AUTH[0] if resp.status_code in (401, 403)
                                    else ERR_UPSTREAM_LIMIT[0] if resp.status_code == 429 else ERR_UPSTREAM[0])
                            self.counters.failed(user["id"], route.id, code, f"upstream {resp.status_code}")
                        if own:
                            with contextlib.suppress(Exception):
                                await client.aclose()
                if resp.status_code != 200:
                    code = (ERR_UPSTREAM_AUTH if resp.status_code in (401, 403)
                            else ERR_UPSTREAM_LIMIT if resp.status_code == 429 else ERR_UPSTREAM)
                    self.counters.failed(user["id"], route.id, code[0], f"upstream {resp.status_code}")
                    with contextlib.suppress(Exception):
                        await resp.aclose()
                    if own:
                        with contextlib.suppress(Exception):
                            await client.aclose()
                    return _error(code, f"the provider answered {resp.status_code}")
                return StreamingResponse(gen(), media_type=resp.headers.get("content-type", "text/event-stream"),
                                         headers=NO_STORE)
            resp = await client.post(url, json=send_body, headers=headers)
            ms = (time.perf_counter() - t0) * 1000
            if resp.status_code in (401, 403):
                self.counters.failed(user["id"], route.id, ERR_UPSTREAM_AUTH[0], f"upstream {resp.status_code}")
                return _error(ERR_UPSTREAM_AUTH, f"the provider answered {resp.status_code}")
            if resp.status_code == 429:
                self.counters.failed(user["id"], route.id, ERR_UPSTREAM_LIMIT[0], "upstream 429")
                return _error(ERR_UPSTREAM_LIMIT)
            if resp.status_code >= 500 or resp.status_code >= 400:
                self.counters.failed(user["id"], route.id, ERR_UPSTREAM[0], f"upstream {resp.status_code}")
                return _error(ERR_UPSTREAM, f"the provider answered {resp.status_code}")
            tokens = 0
            if anthropic:
                with contextlib.suppress(Exception):
                    j = from_anthropic_response(resp.json() or {}, str(body.get("model") or ""), review=review)
                    tokens = int((j.get("usage") or {}).get("total_tokens") or 0)
                    self.counters.ok(user["id"], route.id, 0, tokens, ms)
                    return JSONResponse(j, headers=NO_STORE)
                self.counters.failed(user["id"], route.id, ERR_UPSTREAM[0], "unreadable anthropic answer")
                return _error(ERR_UPSTREAM, "the provider's answer could not be read")
            with contextlib.suppress(Exception):
                tokens = int(((resp.json() or {}).get("usage") or {}).get("total_tokens") or 0)
            self.counters.ok(user["id"], route.id, len(resp.content), tokens, ms)
            return Response(resp.content, status_code=resp.status_code,
                            media_type=resp.headers.get("content-type", "application/json"), headers=NO_STORE)
        except httpx.TimeoutException:
            self.counters.failed(user["id"], route.id, ERR_TIMEOUT[0], f"{route.timeout_s:.0f}s")
            return _error(ERR_TIMEOUT)
        except (httpx.HTTPError, OSError) as e:
            self.counters.failed(user["id"], route.id, ERR_UPSTREAM[0], e.__class__.__name__)
            log.warning("model gateway: route %s: %s: %s", route.id, e.__class__.__name__, str(e)[:200])
            return _error(ERR_UPSTREAM, e.__class__.__name__)
        finally:
            # L1 (review 2026-12-14): a client this method created is closed on every path that is not still
            # streaming (the streamed branch closes its own as the body drains). An injected client belongs to
            # the caller and outlives the request (tests, a pool).
            if own and not want_stream:
                with contextlib.suppress(Exception):
                    await client.aclose()

    def _audit_refusal(self, user: dict, route: str, code: str, model: str) -> None:
        """One line per refusal, with the class and the model id - never the body. Wired by app.py to the activity
        log; a missing hook is fine (tests)."""
        hook = getattr(self, "on_refusal", None)
        if hook is None:
            return
        # L2 (review 2026-12-14): the model string is text a member typed. It is kept only when this gateway
        # actually serves it, so the activity log holds a known id, not arbitrary member input.
        known = model if self.route_for(model) is not None else ""
        with contextlib.suppress(Exception):
            hook(user, route, code, known)

    def _audit_refusal_scoped(self, user: dict, route_id: str, code: str, model: str) -> None:
        """_audit_refusal for a route-scoped refusal: the model id is kept when the route serves it."""
        hook = getattr(self, "on_refusal", None)
        if hook is None:
            return
        r = self.route_by_id(route_id) if route_id else None
        known = model if (r is not None and r.upstream_for(model) is not None) else ""
        with contextlib.suppress(Exception):
            hook(user, route_id or "-", code, known)

    # ------------------------------------------------------------------ readiness (A6)
    def probe_cache(self) -> dict:
        stored = self.db.get_setting(PROBE_SETTING)
        return stored if isinstance(stored, dict) else {}

    async def probe_routes(self, only: list[str] | None = None) -> list[dict]:
        """One minimal real call per route. Records the verdict; never raises."""
        import httpx
        out: list[dict] = []
        cache = dict(self.probe_cache())
        client = self._client
        own = client is None
        if own:
            client = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(30.0, connect=10.0))
        try:
            for route in self.routes:
                if only and route.id not in only:
                    continue
                secret = self._secret(route)
                fp = _fingerprint(route)
                if route.credential and not secret:
                    out.append({"route": route.id, "ok": False, "status": 0, "ms": 0,
                                "reason": f"credential {route.credential!r} is not configured"})
                    cache[route.id] = [fp, time.time(), False, 0, 0, f"credential {route.credential!r} missing"]
                    continue
                secret = secret or ""
                model = route.models[0]
                up = route.map_model.get(model, model)
                # no request_params in a probe: a provider's `max_tokens: 200000` must not turn a 1-token call
                # into a long generation; the probe only asks whether the credential and the endpoint answer
                body = {"model": up, "messages": [{"role": "user", "content": "ok"}], "max_tokens": 1,
                        "stream": False}
                if route.engine == "anthropic":
                    url = f"{route.base_url}{route.messages_path}"
                    body = to_anthropic_body(body, up)
                    hdrs = {"x-api-key": secret, "Authorization": f"Bearer {secret}",
                            "anthropic-version": ANTHROPIC_VERSION, "Content-Type": "application/json"}
                else:
                    url = f"{route.base_url}/chat/completions"
                    hdrs = {"Authorization": f"Bearer {secret}", "Content-Type": "application/json"}
                if not secret:
                    hdrs.pop("Authorization", None)
                    hdrs.pop("x-api-key", None)
                for k, v in (route.headers or {}).items():
                    hdrs[str(k)] = str(v)
                t0 = time.perf_counter()
                try:
                    r = await client.post(url, json=body, headers=hdrs)
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    ok = r.status_code == 200
                    reason = "" if ok else _upstream_reason(r)
                    out.append({"route": route.id, "ok": ok, "status": r.status_code, "ms": ms, "reason": reason})
                    cache[route.id] = [fp, time.time(), ok, ms, r.status_code, reason]
                except Exception as e:
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    reason = f"{e.__class__.__name__}: {str(e)[:160]}"
                    out.append({"route": route.id, "ok": False, "status": 0, "ms": ms, "reason": reason})
                    cache[route.id] = [fp, time.time(), False, ms, 0, reason]
        finally:
            if own:
                with contextlib.suppress(Exception):
                    await client.aclose()
        self.db.set_setting(PROBE_SETTING, cache)
        return out

    async def probe(self, request: Request) -> Response:
        user = self._bearer(request)
        if not user or user.get("role") != "admin":
            return _error(ERR_AUTH)
        try:
            data = await request.json()
        except Exception:
            data = {}
        only = data.get("routes") if isinstance(data, dict) and isinstance(data.get("routes"), list) else None
        result = await self.probe_routes([str(x) for x in only] if only else None)
        return JSONResponse({"ok": all(r["ok"] for r in result) if result else False, "routes": result},
                            headers=NO_STORE)

    # ------------------------------------------------------------------ the listener
    def _bind(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sys.platform == "win32":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.port))
            sock.listen(128)
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        return sock

    async def start(self) -> None:
        """Bind and serve. Never raises: a port that cannot be bound leaves the service `unavailable` (A7)."""
        if self._task is not None:
            return
        if not self.enabled:
            self.state, self.reason, self.since = "off", "modelgw.enabled is false", time.time()
            return
        # derived routes come from the Provider library items teams (and people) hold right now
        self.reload_routes()
        if not self.routes:
            self.state, self.reason, self.since = "unavailable", "no valid route is configured", time.time()
            log.warning("model gateway: no valid route is configured; nothing to serve")
            return
        try:
            import uvicorn
            sock = self._bind()
        except OSError as e:
            self.state, self.since = "unavailable", time.time()
            self.reason = f"127.0.0.1:{self.port} could not be bound ({e.__class__.__name__}: {e.strerror or e})"
            log.warning("model gateway: %s", self.reason)
            return
        except ImportError as e:   # pragma: no cover - uvicorn is a dependency
            self.state, self.reason, self.since = "unavailable", f"uvicorn is missing ({e})", time.time()
            return

        class _Server(uvicorn.Server):
            def install_signal_handlers(self) -> None:   # uvicorn < 0.29
                return None

            @contextlib.contextmanager
            def capture_signals(self):                    # uvicorn >= 0.29
                yield

        config = uvicorn.Config(self.app, log_config=None, access_log=False, lifespan="off", timeout_keep_alive=5,
                                limit_concurrency=self.max_conn, server_header=False, date_header=False)
        self._sock, self._server = sock, _Server(config)
        self.bound_port = sock.getsockname()[1]
        self._task = asyncio.create_task(self._serve(sock))
        self.state, self.reason, self.since = "listening", "", time.time()
        log.info("model gateway: listening on 127.0.0.1:%d, %d route(s): %s", self.bound_port, len(self.routes),
                 ", ".join(r.id for r in self.routes))

    async def _serve(self, sock: socket.socket) -> None:
        try:
            await self._server.serve(sockets=[sock])
        except asyncio.CancelledError:
            raise
        except BaseException as e:   # uvicorn ends a failed start-up with SystemExit: never stop the gateway
            log.error("model gateway stopped: %s: %s", e.__class__.__name__, e)
        finally:
            if self.state == "listening" and not self._stopping:
                self.state, self.reason, self.since = "unavailable", "the listener stopped", time.time()
                log.warning("model gateway: the listener stopped; members' models are unreachable until the gateway "
                            "restarts")

    async def stop(self) -> None:
        self._stopping = True
        task, self._task = self._task, None
        if self._server is not None:
            self._server.should_exit = True
        if task is not None:
            try:
                await asyncio.wait_for(task, 5)
            except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
                task.cancel()
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
        self._sock = self._server = None
        if self.state == "listening":
            self.state, self.reason, self.since = "off", "stopped", time.time()
        self._stopping = False



# ----------------------------------------------------------------------------------------------- anthropic routes
# Spec 046 (2026-12-14): Claude may be served by a local Anthropic-compatible proxy (engine anthropic). A
# member's Goose always speaks OpenAI to this gateway, so an anthropic route is translated here: the request body
# OpenAI -> Anthropic /v1/messages, the answer Anthropic -> OpenAI, and a streamed answer event by event. Only the
# shapes are translated; no field a member sends is interpreted, and nothing is logged.
ANTHROPIC_VERSION = "2023-06-01"


def to_anthropic_body(body: dict, upstream_model: str) -> dict:
    """OpenAI chat-completions -> Anthropic messages. System messages become the top-level `system`; the rest keep
    their roles and text; images and tool blocks are passed through only when they are already in Anthropic's shape."""
    system_parts: list[str] = []
    messages: list[dict] = []
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        content = m.get("content")
        if role in ("system", "developer"):
            if isinstance(content, str):
                system_parts.append(content)
            elif isinstance(content, list):
                system_parts.extend(str(c.get("text") or "") for c in content if isinstance(c, dict))
            continue
        if role not in ("user", "assistant"):
            continue
        if isinstance(content, str):
            blocks = [{"type": "text", "text": content}]
        elif isinstance(content, list):
            blocks = []
            for c in content:
                if not isinstance(c, dict):
                    continue
                if c.get("type") in ("text", "image", "tool_use", "tool_result"):
                    blocks.append(c)
                elif c.get("type") == "input_text" and c.get("text"):
                    blocks.append({"type": "text", "text": str(c["text"])})
            if not blocks:
                continue
        else:
            continue
        messages.append({"role": role, "content": blocks})
    out: dict = {"model": upstream_model, "messages": messages,
                 "max_tokens": int(body.get("max_tokens") or body.get("max_completion_tokens") or 8192)}
    if system_parts:
        out["system"] = "\n\n".join(p for p in system_parts if p)
    for src, dst in (("temperature", "temperature"), ("top_p", "top_p"), ("stop", "stop_sequences")):
        if body.get(src) is not None:
            out[dst] = body[src]
    return out


def from_anthropic_response(j: dict, model: str, review: bool = False) -> dict:
    """Anthropic message -> OpenAI chat.completion (`review`: a reviewer's answer - _anthropic_stop strict)."""
    text = []
    tool_calls = []
    for block in j.get("content") or []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            text.append(str(block.get("text") or ""))
        elif block.get("type") == "tool_use":
            tool_calls.append({"id": block.get("id") or "", "type": "function",
                               "function": {"name": block.get("name") or "",
                                            "arguments": json.dumps(block.get("input") or {})}})
    message: dict = {"role": "assistant", "content": "".join(text) or None}
    if tool_calls:
        message["tool_calls"] = tool_calls
    usage = j.get("usage") or {}
    return {"id": j.get("id") or "chatcmpl-gw", "object": "chat.completion", "created": int(time.time()),
            "model": model, "choices": [{"index": 0, "message": message,
                                         "finish_reason": _anthropic_stop(j.get("stop_reason"), strict=review)}],
            "usage": {"prompt_tokens": int(usage.get("input_tokens") or 0),
                      "completion_tokens": int(usage.get("output_tokens") or 0),
                      "total_tokens": int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)}}


_ANTHROPIC_STOPS = {"end_turn": "stop", "stop_sequence": "stop", "max_tokens": "length", "tool_use": "tool_calls",
                    "refusal": "content_filter", "model_context_window_exceeded": "length", "pause_turn": "length"}


def _anthropic_stop(reason: Any, strict: bool = False) -> str:
    """An Anthropic stop_reason as an OpenAI finish_reason. Security loop 2 (CWE-636): for a review (`strict`) only
    end_turn and stop_sequence are a normal end - any other or missing reason is not, so an ALLOW in an answer that
    was ended early is no verdict (review_verdict); a chat keeps "stop" for a reason it does not know."""
    return _ANTHROPIC_STOPS.get(str(reason or ""), "length" if strict else "stop")


class _AnthropicStream:
    """Anthropic SSE -> OpenAI SSE, chunk by chunk. Keeps no more state than the current content block."""

    def __init__(self, model: str):
        self.model = model
        self.tokens = 0
        self.sent_role = False

    def _chunk(self, delta: dict, finish: str | None = None) -> bytes:
        obj = {"id": "chatcmpl-gw", "object": "chat.completion.chunk", "created": int(time.time()),
               "model": self.model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        return b"data: " + json.dumps(obj).encode() + b"\n\n"

    def feed(self, line: bytes) -> bytes:
        """One SSE line in, zero or one OpenAI chunk out (b"" when the event carries nothing to forward)."""
        line = line.strip()
        if not line.startswith(b"data:"):
            return b""
        payload = line[5:].strip()
        if not payload or payload == b"[DONE]":
            return b""
        try:
            ev = json.loads(payload)
        except ValueError:
            return b""
        kind = ev.get("type")
        if kind == "message_start":
            usage = ((ev.get("message") or {}).get("usage") or {})
            self.tokens = int(usage.get("input_tokens") or 0)
            self.sent_role = True
            return self._chunk({"role": "assistant", "content": ""})
        if kind == "content_block_delta":
            d = ev.get("delta") or {}
            if d.get("type") == "text_delta" and d.get("text"):
                return self._chunk({"content": str(d["text"])})
            return b""
        if kind == "message_delta":
            usage = ev.get("usage") or {}
            self.tokens += int(usage.get("output_tokens") or 0)
            finish = _anthropic_stop((ev.get("delta") or {}).get("stop_reason"))
            return self._chunk({}, finish)
        if kind == "message_stop":
            return b"data: [DONE]\n\n"
        return b""

    def end(self) -> bytes:
        return b"data: [DONE]\n\n"

# ----------------------------------------------------------------------------------------------- helpers
# Keys Goose never lets request_params override (CONFIGURATION.md "Thinking effort") - the gateway keeps the same rule
# for a derived route: the member's own request is not overridden for these.
_PARAM_SKIP = {"messages", "model", "stream", "stream_options"}


def _with_request_params(body: dict, route: ModelRoute, model: str) -> dict:
    """The request body with the provider definition's static `request_params` for this model merged in (a derived
    route only; an effort variant provider declares its reasoning_effort there). A declared
    value replaces what the member's Goose sent (CONFIGURATION.md "Thinking effort": a declared request_params value
    replaces Goose's), except the four keys Goose never lets it override; null is sent as null. Never mutates `body`.
    The member's gateway provider file carries the same request_params, so Goose usually merges them already - this
    keeps a member who removed them from their own copy of the file from dropping the provider's setting."""
    entry = next((e for e in (route.model_meta or []) if isinstance(e, dict) and e.get("name") == model), None)
    rp = entry.get("request_params") if isinstance(entry, dict) else None
    if not isinstance(rp, dict) or not rp:
        return body
    out = dict(body)
    for k, v in rp.items():
        if k in _PARAM_SKIP:
            continue
        out[k] = v
    return out


# ----------------------------------------------------------------------------------------------- adversary review
# Spec 051: the reviewer model. Goose's adversary review always calls the chat's own provider and model (Goose has no
# setting for another). A sandboxed member's model calls all come through this gateway, so here - and only for a
# request of exactly the shape of Goose's review - the call can be answered by the model the administrator chose.
_WS_RE = re.compile(r"\s+")
_NOT_A_REVIEW_KEYS = ("tools", "functions", "tool_choice", "function_call", "response_format")


def _plain_text(content: Any) -> str | None:
    """The text of an OpenAI message `content`: a string, or a non-empty list made ONLY of text parts; else None (an
    image or any other part means it is not a review)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list) and content:
        texts: list[str] = []
        for part in content:
            if not (isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)):
                return None
            texts.append(part["text"])
        return "\n".join(texts)
    return None


def is_adversary_review(payload: Any) -> bool:
    """FR-003 (c): True only for the exact shape of Goose's adversary review (goosesec.ADVERSARY_*; real Goose 1.61.1
    measured in spec 051 spike s4): two messages - the reviewer's system prompt (role system or developer) and one
    user message built from the review template - and no tools, functions, tool choice or response format, n 1."""
    from .goosesec import (ADVERSARY_SYSTEM_PROMPT, ADVERSARY_USER_MARK, ADVERSARY_USER_PREFIX,
                           ADVERSARY_USER_SUFFIX)
    if not isinstance(payload, dict):
        return False
    if any(payload.get(k) for k in _NOT_A_REVIEW_KEYS) or payload.get("n") not in (None, 1):
        return False
    msgs = payload.get("messages")
    if not isinstance(msgs, list) or len(msgs) != 2 or not all(isinstance(m, dict) for m in msgs):
        return False
    if msgs[0].get("role") not in ("system", "developer") or msgs[1].get("role") != "user":
        return False
    system, user = _plain_text(msgs[0].get("content")), _plain_text(msgs[1].get("content"))
    if system is None or user is None or len(user) > MAX_BODY:
        return False
    if _WS_RE.sub(" ", system).strip() != ADVERSARY_SYSTEM_PROMPT:
        return False
    user = user.replace("\r\n", "\n")
    return user.startswith(ADVERSARY_USER_PREFIX) and user.endswith(ADVERSARY_USER_SUFFIX) \
        and ADVERSARY_USER_MARK in user


def reviewer_body(payload: dict, route: ModelRoute, model: str) -> dict:
    """FR-004: what the reviewer route receives - the model, the two messages as plain text and the reviewer route's
    own request parameters for that model. Nothing else of the member's request (no effort, temperature or provider
    extras of the chat's model). Security round 3 (CWE-636): the output limit is the one Goose asked for (none: the
    route's own) - never lowered, so a reviewer that reasons first still reaches its verdict - and the answer is
    asked for whole, never as a stream: the gateway checks the verdict (review_verdict) before Goose sees it."""
    msgs = payload["messages"]
    body: dict[str, Any] = {
        "model": route.upstream_for(model) or model,
        "messages": [{"role": "system", "content": _plain_text(msgs[0].get("content")) or ""},
                     {"role": "user", "content": (_plain_text(msgs[1].get("content")) or "").replace("\r\n", "\n")}],
    }
    asked: dict[str, int] = {}
    for k in ("max_tokens", "max_completion_tokens"):
        v = payload.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and v > 0:
            body[k] = asked[k] = v
    out = _with_request_params(body, route, model)
    # loop 2 round 3 (CWE-770): the output limit is what Goose asked for, but never above a limit the reviewer
    # route DECLARES for the model (its request_params - an administrator's cap, which every other request keeps):
    # min(asked, declared) in every limit key that is sent (a server honours either key). With no declared limit
    # Goose's stands (rounds 3/5 and the hardening: a request_params value is never a way around it); without
    # either, none is sent. A cap that cuts a review short only makes it fall back: a cut-off ALLOW is no verdict.
    entry = next((e for e in (route.model_meta or []) if isinstance(e, dict) and e.get("name") == model), None)
    rp = entry.get("request_params") if isinstance(entry, dict) else None
    caps = [v for k in ("max_tokens", "max_completion_tokens") if isinstance(rp, dict)
            and isinstance(v := rp.get(k), int) and not isinstance(v, bool) and v > 0]
    if asked or caps:
        limit = min(([max(asked.values())] if asked else []) + caps)
        for k in ("max_tokens", "max_completion_tokens"):
            if k in out or k in asked:
                out[k] = limit
    for k in (*_NOT_A_REVIEW_KEYS, "stream", "stream_options"):   # never a tool call; always one whole answer
        out.pop(k, None)
    return out


# hardening: the two words in ASCII letters only, any case - with re.IGNORECASE Unicode case folding let the KELVIN
# SIGN (U+212A) stand for the k of BLOCK, and the verdict handed to Goose would have been neither word. Spelled out
# instead of re.ASCII so a letter right after the word (ALLOWED, ALLOWé) still means no verdict (Unicode \b).
# Loop 2 round 4 (CWE-636): a first word that STARTS with BLOCK (BLOCKED, Blocking, BLOCKS) is a block - failing
# closed, never a second judgement by the chat's own model; a longer word that starts with ALLOW (ALLOWED) stays none.
_VERDICT_RE = re.compile(r"^[\s*_`#>\"'\-]*(?:([Aa][Ll][Ll][Oo][Ww])\b|([Bb][Ll][Oo][Cc][Kk])\w*)[\s*_`\"'.:\-]*")


def review_verdict(answer: Any) -> str | None:
    """Security round 3 (CWE-636): the reviewer's answer as Goose asked for it - 'ALLOW' or 'BLOCK' on the first
    line, the reason after it - or None when it holds no verdict to trust: no ALLOW or BLOCK at the start of its
    first line, an ALLOW in an answer that was cut off (finish_reason 'length') or stopped for another reason, or not
    an answer at all. Round 5: a BLOCK on the first line counts even when the reason was cut off (failing closed).
    None makes the review fall back to the chat's own model, as a failed reviewer does; a verdict is never guessed."""
    if not isinstance(answer, dict):
        return None
    choices = answer.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        return None
    ch = choices[0]
    msg = ch.get("message")
    if not isinstance(msg, dict):         # hardening: a message that is not an object is no answer (never raises)
        return None
    content = _plain_text(msg.get("content"))
    if not content or not content.strip():
        return None
    first, _, rest = content.strip().partition("\n")
    m = _VERDICT_RE.match(first)
    if not m:
        return None
    verdict = "ALLOW" if m.group(1) else "BLOCK"
    # loop 2 round 2 (CWE-636): an ALLOW counts only from an answer that says it ended normally ("stop") - a missing
    # finish_reason (some OpenAI-compatible providers leave it out) is not trusted either; a BLOCK always counts
    if ch.get("finish_reason") != "stop" and verdict != "BLOCK":
        # cut off ('length') or stopped for another reason: an ALLOW is not trusted - the rest might have turned
        # it - so the chat's own model reviews. Security round 5 (CWE-636): a BLOCK the reviewer already gave on its
        # first line counts (failing closed): a cut-off reason must not let the tool call be judged again.
        return None
    reason = (first[m.end():].strip(" *_`\"'.:-\t") + "\n" + rest).strip()
    return verdict + ("\n" + reason if reason else "")


def review_reply(answer: dict, verdict: str, stream: bool, include_usage: bool) -> Response:
    """The checked review for Goose: the reviewer's answer with its text in Goose's form (review_verdict) - as JSON,
    or, when Goose asked for a stream, as the same answer in OpenAI stream chunks."""
    created = answer.get("created")    # hardening: a malformed field of the reviewer's answer never raises
    created = int(created) if isinstance(created, (int, float)) and not isinstance(created, bool) \
        and 0 < created < 1e11 else int(time.time())
    base = {"id": str(answer.get("id") or "chatcmpl-review")[:200], "created": created,
            "model": str(answer.get("model") or "")}
    usage = answer.get("usage") if isinstance(answer.get("usage"), dict) else None
    if not stream:
        out = {**base, "object": "chat.completion",
               "choices": [{"index": 0, "message": {"role": "assistant", "content": verdict}, "finish_reason": "stop"}]}
        if usage is not None:
            out["usage"] = usage
        return JSONResponse(out, headers=NO_STORE)
    chunk = {**base, "object": "chat.completion.chunk"}
    parts = [{**chunk, "choices": [{"index": 0, "delta": {"role": "assistant", "content": verdict},
                                    "finish_reason": None}]},
             {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
    if include_usage and usage is not None:
        parts.append({**chunk, "choices": [], "usage": usage})
    data = b"".join(b"data: " + json.dumps(x).encode("utf-8") + b"\n\n" for x in parts) + b"data: [DONE]\n\n"
    return Response(data, media_type="text/event-stream", headers=NO_STORE)


def _redact(url: str) -> str:
    """A base URL for the admin page: the host and path, never a query or userinfo (there is none, by _clean_base)."""
    return url


def _fingerprint(route: ModelRoute) -> str:
    text = "|".join([route.id, route.base_url, route.credential, *route.models])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _usage_from_sse(chunk: bytes, previous: int) -> int:
    """The last `usage.total_tokens` seen in a stream, so a streamed answer is counted like a whole one."""
    if b"usage" not in chunk:
        return previous
    for line in chunk.split(b"\n"):
        line = line.strip()
        if not line.startswith(b"data:"):
            continue
        payload = line[5:].strip()
        if payload == b"[DONE]":
            continue
        with contextlib.suppress(ValueError, TypeError):
            obj = json.loads(payload)
            n = int(((obj or {}).get("usage") or {}).get("total_tokens") or 0)
            if n:
                previous = n
    return previous


def _upstream_reason(resp) -> str:
    """A short, body-free reason from an upstream error: the status and its error type if it is JSON."""
    if resp.status_code == 429:
        return "429 rate limited by the provider (temporary)"
    with contextlib.suppress(Exception):
        obj = resp.json()
        err = obj.get("error") if isinstance(obj, dict) else None
        if isinstance(err, dict):
            return f"{resp.status_code} {str(err.get('type') or err.get('code') or '')}"[:160]
        if isinstance(err, str):
            return f"{resp.status_code} {err[:140]}"
    return f"{resp.status_code} {resp.reason_phrase}"[:160]


def daily_rollup(db, counters: "Counters", day: str | None = None) -> None:
    """Store one day's numbers per route (no member names, no content). Called at midnight by app.py and at stop."""
    import datetime
    day = day or datetime.date.today().isoformat()
    for route, values in counters.routes.items():
        with contextlib.suppress(Exception):
            db.execute(f"INSERT INTO {DAILY_TABLE}(day, route, requests, ok, refused, errors, bytes_in, bytes_out, "
                       "tokens) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(day, route) DO UPDATE SET "
                       "requests=excluded.requests, ok=excluded.ok, refused=excluded.refused, errors=excluded.errors, "
                       "bytes_in=excluded.bytes_in, bytes_out=excluded.bytes_out, tokens=excluded.tokens",
                       (day, route, values["requests"], values["ok"], values["refused"], values["errors"],
                        values["bytesIn"], values["bytesOut"], values["tokens"]))
