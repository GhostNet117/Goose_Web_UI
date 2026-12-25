# Goose Web architecture

This document explains how Goose Web (the "Goose AI Web Interface") works
internally. It is written for developers who want to change the code and for
operators who need to understand what runs where, which process owns which
files, and where the security boundaries are.

Everything here describes the code in this repository. Where a feature is still
being built, the section says so explicitly.

Related documents:

| Document | Contents |
|---|---|
| `README.md` | Feature list, quick start, deployment options |
| `docs/CONFIGURATION.md` | Every configuration key, precedence, profile layout, scheduler ownership |
| `docs/API.md` | REST endpoints and the `/ws` real-time channel |
| `docs/acp-reference.md` | Agent Client Protocol methods, agent requests and notifications used by Goose |
| `docs/SECURITY-ASSESSMENT.md` | Threat model, STRIDE analysis, findings, hardening checklist |
| `USER-GUIDE.md` | End-user guide (separate document) |
| `ADMINISTRATION.md` | Administration guide (separate document) |
| `TROUBLESHOOTING.md` | Troubleshooting guide (separate document) |

## Contents

1. [Overview](#1-overview)
2. [File-by-file map](#2-file-by-file-map)
3. [Process model and worker lifecycle](#3-process-model-and-worker-lifecycle)
4. [Startup and shutdown](#4-startup-and-shutdown)
5. [HTTP request flow](#5-http-request-flow)
6. [WebSocket flow and ACP relay](#6-websocket-flow-and-acp-relay)
7. [The hub](#7-the-hub)
8. [Front end](#8-front-end)
9. [Service worker](#9-service-worker)
10. [Data model](#10-data-model)
11. [Profiles on disk](#11-profiles-on-disk)
12. [Security layers](#12-security-layers)
13. [Configuration loading](#13-configuration-loading)
14. [Packaging, deployment and CI](#14-packaging-deployment-and-ci)
15. [Testing layout](#15-testing-layout)
16. [Extension points: adding a feature](#16-extension-points-adding-a-feature)

---

## 1. Overview

Goose Web is a multi-user gateway and browser interface for the Goose agent.
The browser loads a single-page application (vanilla ES modules, no build step)
from the gateway, a Python ASGI application built on Starlette and served by
uvicorn. The gateway authenticates the user, applies that user's policy, and
relays Agent Client Protocol (ACP) JSON-RPC messages between the browser and a
`goose serve` process. Each user profile gets its own `goose serve` worker,
bound to `127.0.0.1` on a random port and protected by a per-worker secret.
Workers start on demand, keep running while a chat is active or schedules
need them, and stop after a period of idleness. The gateway keeps one
persistent upstream WebSocket per profile and shares it between all of that
user's browser tabs. Closing a tab therefore never cancels a running agent,
and a tab that joins late gets the session's buffered updates replayed. The
Goose workers talk to the LLM providers and start the MCP extensions. Goose
Web never calls a model itself.

```
 +-------------------+        HTTPS / WSS         +----------------------+
 |  Browser (SPA/PWA)|  <---------------------->   |  Reverse proxy (TLS) |
 |  tabs of alice    |                             |  e.g. goose.example  |
 |  tabs of bob      |                             |  .org  (optional)    |
 +-------------------+                             +----------+-----------+
                                                              |
                                          HTTP + WebSocket /ws | (loopback or LAN)
                                                              v
 +--------------------------------------------------------------------------+
 |  goose-web gateway  (Starlette app under uvicorn, default port 8710)     |
 |                                                                          |
 |  SecurityHeaders > GZip > HostGuard > IPBlockGuard > routes               |
 |  REST API (api.py)        /ws endpoint (app.py)                          |
 |  auth.py  policy.py  profiles.py                                         |
 |  db.py (SQLite: <system_dir>/goose-web.db)                              |
 |  hub.py: one Upstream per profile, session buffers, asks, herd           |
 |  workers.py: spawns and monitors one `goose serve` per profile           |
 +---------------+-----------------------------------+----------------------+
                 | ws://127.0.0.1:<random>/acp       | ws://127.0.0.1:<random>/acp
                 | header X-Secret-Key: <secret>     | header X-Secret-Key: <secret>
                 v                                   v
 +-------------------------------+   +-------------------------------+
 | goose serve (profile "alice") |   | goose serve (profile "bob")   |
 | GOOSE_PATH_ROOT=              |   | GOOSE_PATH_ROOT=              |
 |   <profiles_root>/alice       |   |   <profiles_root>/bob         |
 +---------------+---------------+   +---------------+---------------+
                 |                                   |
        +--------+---------+                 +-------+----------+
        v                  v                 v                  v
 +-------------+   +----------------+  +-------------+  +----------------+
 | LLM provider|   | MCP extensions |  | LLM provider|  | MCP extensions |
 | (HTTPS API) |   | (stdio / HTTP) |  | (HTTPS API) |  | (stdio / HTTP) |
 +-------------+   +----------------+  +-------------+  +----------------+
```

The main ideas:

| Concept | Where | Summary |
|---|---|---|
| Profile | `profiles.py`, `workers.py` | A Goose configuration root. Every user has one. It is either *isolated* (`<profiles_root>/<username>`, provisioned by the gateway) or *native* (the operating-system user's normal Goose directory, used by the installing administrator). |
| Worker | `workers.py` | One `goose serve` process per profile, loopback only, random port, random secret. |
| Upstream | `hub.py` | One persistent ACP WebSocket from the gateway to a worker, shared by all tabs of that profile. |
| Client | `hub.py` | One browser tab connected to `/ws`. |
| Herd | `hub.py`, `static/js/herd.js` | The list of agents (sessions) that are working, need the user, finished, or failed. The gateway derives it from the ACP stream. |
| Ask | `hub.py`, `static/js/asks.js` | An agent-to-client request (permission, elicitation, recipe parameters). It is fanned out to every tab, and the first answer wins. |
| Policy | `policy.py` | Per-user effective permissions: the user's one team over a least-privilege base, then per-user overrides. Enforced by a default-deny ACP method firewall. |

## 2. File-by-file map

### Back end (`goose_web/`)

| File | Responsibility |
|---|---|
| `__init__.py` | Package version. |
| `__main__.py` | CLI: `python -m goose_web [--config FILE] serve|init|user|check|gateway|version`. Logging setup, first-run initialisation (database, native root, first admin, `Everyone` team), user management, environment checks, `uvicorn.run`. |
| `config.py` | `Settings`: built-in defaults, then `config.yaml`, then `GOOSE_WEB__SECTION__KEY` environment variables. Goose binary auto-detection, default native Goose root. |
| `app.py` | ASGI app factory `create_app`: middleware (`SecurityHeaders`, `GZipExceptDownloads` - `GZipMiddleware` but for the two download routes -, `HostGuard`, `IPBlockGuard`), static and SPA routes, `/ws` endpoint, lifespan, webhook SSRF guard and sender, event/audit handlers wired into the hub. |
| `context.py` | `Ctx` (shared services), `HTTPError`, request helpers: identity resolution, `require()` (auth, CSRF, origin, role), allowed origins, client IP, policy and roots for a user, `upstream_for(user)`, `body_json`. |
| `api.py` | All REST handlers and the `routes` list: auth, current user, preferences, TOTP, API tokens, hints, notifications, file system, MCP App frames, herd, and every `/api/admin/*` endpoint. |
| `uploads.py` | Spec 039: chunked, resumable uploads (`/api/fs/uploads`, section [12.7](#127-uploads-and-downloads)): the upload limit (Admin > Settings over `server.max_upload_mb`, 1..5120 MB; `limit_mb` for `app.BodyLimit`), start / piece / status / cancel, the hidden partial file and its identity checks, the never-replacing rename, `record_saved` (the single-request upload's files), `cleanup` (partial files idle 24 h), `POST /api/fs/uploads/link` (spec 040). |
| `winshare.py` | Spec 051 (security finding R6-3, CWE-367): handle-based operations on Windows network shares - each open is verified (`open_verified`, `open_child`; a request may open an item more than once): its handle must be on the checked server and share both by its final path and by its physical network name (`physical_path`: a DFS referral's target), and every later step of that operation acts through that handle: folder listing with a bounds-checked parser (`list_dir`), new items made inside the verified folder handle and removed again when the share put them elsewhere (`create_child`), rename, delete, attributes and times (`set_basic`), `share_is_dfs` (SMB2_SHARE_CAP_DFS). Windows only (elsewhere every function that touches a handle raises `NotImplementedError`; the pure rules - `plain_final`, `one_part`, `same_place`, `SentElsewhere` - work everywhere). |
| `shareio.py` | Spec 051: the os calls that open or change things in a folder (`mkdir`, `makedirs`, `create_excl`, `open_file`, `unlink`, `rmdir`, `rename`, `set_times`, `set_dir_times`) - for a local path or off Windows exactly the os call; for a Windows share through `winshare`'s verified handles (a referral elsewhere raises `winshare.SentElsewhere` and changes nothing; the handle is closed). Besides: `set_hidden` (the hidden attribute - on a Windows share through the item's verified handle, on a local Windows path through the Windows attribute calls `GetFileAttributesW` / `SetFileAttributesW`, off Windows nothing), `remove_tree` (a share only: an item or a whole folder tree, each item deleted through its own verified handle - `files._remove_tree` keeps the local delete) and `probe_write` (the location Check's write test: a new file created and deleted again - on a share a create inside the folder's verified handle plus a delete through the new file's own handle; locally closed and removed by name). Used by `files.py`, `uploads.py` and `api.py`. |
| `files.py` | Spec 041: the Files page's API (`/api/files/*`, section [12.7](#127-uploads-and-downloads)): the person's locations, list / info / type from the first bytes (a small magic-number table) / SHA-256 (in a thread, cached in `file_hashes`) / download / preview, new folder, rename, move (across volumes: copy then delete), delete into the location's recycle folder `.goose-web-recycle` and restore, the folder's activity (`files.*` audit rows), `purge_recycle` (maintenance loop, `files.recycle_days`), `gate` (the `files` / `files_manage` permissions, also used by `/api/fs/download|read` and uploads with `target: "folder"`), `check_lines`. |
| `retention.py` | Spec 040: chats and their uploads deleted after N days without use (section [10.5](#105-chat-and-attachment-retention-retentionpy-spec-040)): last use (`note_activity` from the audit hook, `chat_access`), Goose's session times (`sessions.db`, read-only), `sessions_in_use` (a read-only look at the hub), the sweep / preview, `/api/admin/retention*`, `check_lines`. |
| `tls.py` | Spec 015: built-in HTTPS - mode resolution (`auto`/`self-signed`/`files`/`off`, Admin UI override), local CA and server certificate (`cryptography`, EC P-256) with every local name/address, renewal (expiry, new names) and hot reload into the live `SSLContext`. |
| `activity.py` | Spec 015: user activity log, JSON lines in `<system_dir>/logs/activity.jsonl` (every audit event + connections). |
| `logjanitor.py` | Spec 015: keeps all logs under `logs.max_disk_percent` of the volume (oldest unused files first, copytruncate for a live worker log), prunes the audit table. |
| `relay.py` | Spec 014: relays from sandboxed workers to allow-listed local services: per-user loopback address, the forwarder that runs inside the container (TCP to named pipe), `PipeRelayServer` (named pipe with a container-only DACL to TCP), and the provider URL rewrite/restore. 1.18.1: `state_mapping` reads the worker's relay record (`<system_dir>/sandbox/<container>.relays.json`) and `Profiles.provision` writes team provider and extension URLs with it applied (`rewrite_text`), so re-provisioning a sandboxed member is a no-op instead of putting the real loopback URL back (the member's chats timed out until the worker restarted). |
| `mxc.py` | Spec 025: the MXC sandbox backend (default). `MXC_PIN` (npm package, integrity, `wxc-exec.exe` SHA-256/size/signer), `install` (download or `--file`, verify, atomic swap into `<install>/vendor/mxc/<version>`), `PinnedFile` / `verify_exe` (hash through a write-denied handle kept until launch), `authenticode`, `run_probe` / `probe_problems` / `build_problem`, `Availability` (thread-safe cache: success for the gateway's life, failure re-checked every 30 s), `filter_grants` / `grant_problem` (never the system folder, profiles root, other profiles, native profile, code folders for writing; junction-aware), `build_policy` (deterministic contract-1.0.0 request), `launch` (suspended start, job objects, `NtResumeProcess`), `explain_exit`, `summary`. |
| `egress.py` | Spec 025: `EgressProxy`, the per-member loopback HTTP/CONNECT proxy of MXC workers (Basic credential compared in constant time; relays, public, LAN per `sandbox.network`; loopback, own addresses, link-local/metadata refused; DNS answers vetted and pinned; limits; `sandbox.egress` activity lines), and `ProxyRegistry` (one proxy per member key, kept across worker restarts). Plain-HTTP requests to `<name>.goose-web.invalid` are handed to `hosttools.HostTools` (never resolved or forwarded). |
| `hosttools.py` | Spec 035 (1.26.0): host tools. `load_servers` (definitions from `host_tools.servers`, `from_extension` = the administrator's own Goose extension; problems incl. program folders broad groups can change: `program_problems`), `HostProcess` (one stdio MCP server per member and host tool, outside the sandbox: own job, a reader and a writer thread, bounded write queue and deadline, JSON handled off the event loop, ids remapped, server requests refused), `HostTools` (authorisation per request from the member's team items, sessions, the member-facing MCP subset: `initialize` from the gateway's own handshake, filtered `tools/list`, lent `tools/call`, `ping`, cancellations; limits; `sandbox.hosttool` activity lines with a per-member limiter; idle sweep; stop when the member's proxy is revoked), `member_entry` (the `streamable_http` entry provisioning writes). |
| `sandbox.py` | Spec 012: per-user AppContainer (create/derive, folder grants with icacls, `CreateProcess` with `SECURITY_CAPABILITIES` and an inherited-handle allow-list, suspended start + job object) and `StdioChannel`, the newline-delimited JSON-RPC transport the hub uses instead of a WebSocket for sandboxed (`goose acp`) workers. |
| `hub.py` | `Hub`, `Upstream`, `Client`, `SessionState`: relays ACP, rewrites ids, buffers and replays session updates, fans out asks, derives herd status, watches for external changes, audits calls. `broadcast_user` (1.18.2): one message to every socket of a user (the `_gw/prefs` notification). |
| `control.py` | 1.16.0: the local control channel in `<system_dir>/run/` (`gateway.json`, `req-*.json` / `resp-*.json`): the gateway answers "what is running" (`Hub.busy_report`) and drains before a restart; the client side of `goose-web gateway status|drain|undrain`, with the fallback for gateways older than 1.16 (herd marks in the database). Section [7.8](#78-deploy-busy-check-and-drain-controlpy). |
| `effort.py` | 1.16.1: thinking-effort defaults - the effort ranking shared with `chatoptions.js` (`top_effort`), `DEFAULT_EFFORT` (`max`, set on isolated profiles by `profiles.py`), and each custom provider's engine read from `custom_providers/*.json`, added as `gwEngine` to `providers/list` replies (`Upstream._with_engines`) so the New chat picker can say when Goose sends no effort for a model. |
| `elsewhere.py` | Spec 020: "Working elsewhere" - reads the native profile's `sessions.db` read-only (only when it changed, only while an administrator watches), derives running / finished, groups sessions of one job, `ElsewhereWatcher` per native profile. Section [7.9](#79-running-elsewhere-elsewherepy-spec-020). |
| `transcript.py` | FIX chat-open-readonly-fallback: the read-only copy of a chat Goose cannot load (`GET /api/sessions/{id}/transcript`). Reads a profile's `sessions.db` read-only (`mode=ro`, `PRAGMA query_only`, short busy timeout, closed at once; never created when missing), only user-visible messages, paged by message id; reduces content blocks to text, thinking, tool name + shortened arguments / result, image placeholders and notices; caps per message and per page. Access is checked by `api.session_transcript` ([section 5.5](#55-rest-endpoints-that-reach-the-agent)). |
| `workers.py` | `WorkerManager` and `Worker`: spawns, health-checks, restarts and idles out `goose serve`; scheduler ownership; worker logs; Windows Job Object; Goose Desktop detection. |
| `policy.py` | Least-privilege default, legacy (1.4) and admin policies, `effective_policy` (one team + overrides), chat gating (`chat_block`, `check_session_choice`), team warnings (`team_warnings`), roots (`user_roots`), path containment (`path_allowed`), and the ACP method firewall (`check`). |
| `guard.py` | Prompt guard (spec 018): rule sets (validation, SPL-aware pipeline parser, globs, defaults), `GuardContext` per user (team or admin guard), `Classifier` (Prompt Guard 2 22M on ONNX Runtime: windows, cache, lazy load), `GuardService` (contexts cached per user, `check_prompt`, `check_tool`, health, fail open, `guard.unavailable`). |
| `guardmodel.py` | The model package: folder, pin (`MODEL_PIN` = the GitHub release asset, or `guard.model_url/sha256`), download (proxy environment, retries, size cap, progress), SHA-256-verified install from the pin or a local zip (safe extract, integrity check against `export.json`), remove. |
| `goosesec.py` | Spec 026 (1.20.0): Goose-native security. The administrators' settings (`goose_security`: prompt injection detection, threshold, classifier; adversary mode for members / the native profile, tools, rules) with validation and defaults; the per-profile classifier tokens (HMAC of the user id with `goose_security_key`); `adversary_text`; `profile_plan` (config keys, secret, `adversary.md`, worker environment), the one source for `Profiles.provision`, the worker environment and the native apply; `apply_native` / `sync_native` (the native profile through Goose's `config/read`, `config/upsert`, `config/remove`; `native_drift` reads `config.yaml` only, so Goose is not started when nothing differs); `read_only` for the CLI. Section [12.12](#1212-goose-native-security-goosesecpy-classifyapipy-spec-026). |
| `classifyapi.py` | Spec 026: `ClassifyService`, the classification endpoint Goose's prompt injection detection asks. A Starlette app with one route (`POST /classify`, Goose's Classification API format) on a uvicorn server over a socket the gateway binds itself to `127.0.0.1:<guard.classifier_port>` (exclusive on Windows; a failed bind = `unavailable`, never an exception); Bearer token per profile, per-profile rate limit, body cap, `GuardService.score_external` with a deadline below Goose's 5 s; counters, `self_test`. |
| `auth.py` | `AuthService`: local passwords, LDAP/Active Directory, OIDC (authorization code with PKCE), TOTP, lockout and rate limits, cookie sessions, API tokens. |
| `ipblock.py` | `IPBlocker`: counts failed sign-ins per client address (IPv4, or IPv6 /64) in the `ip_blocks` table, blocks after `auth.ip_block_threshold` in a row within the window, expiry, unblock, listing; in-memory cache of blocked keys refreshed every 15 s. |
| `security.py` | Stdlib-only primitives: scrypt password hashing, strong-password rules, `ip_in`, tokens, constant-time compare, TOTP, `RateLimiter`, `safe_name`. |
| `db.py` | SQLite storage (WAL), schema, additive migrations, JSON column decoding, audit log and retention purge. `update_prefs` (1.18.2): one user's prefs read-modify-write in a single `BEGIN IMMEDIATE` transaction. |
| `prefsync.py` | 1.18.2: merge rules of a preferences save. Server-owned keys `_rev` (revision), `_keyRev` (revision of each key's last change) and `_hist` (short hashes of each key's last superseded values, never sent). PATCH: only the listed keys, a key changed after the client's `baseRev` is a conflict (409). PUT from an old front end: merge-only, no deletes, a stale echo (a superseded value) skipped. Caps: 100 client keys, 256 KB. |
| `useritems.py` | Spec 038 (1.27.0): providers given to one person (`user_items`): `rows`, `grants` (for `effective_policy`), `merge` (with the team's items, for `provision`), `refresh` (follows the administrator's profile), `clean_models`, `grant_provider_id`. |
| `profiles.py` | Profile layout, provisioning of isolated profiles from team items, team folders, hints composition (`.goose-web-hints.md`), cross-profile library and item export, profile archiving. |
| `winsec.py` | Windows token helpers: elevation and integrity checks, un-elevated relaunch (SAFER), file ownership reports. Safe no-ops on other platforms. |
| `hosttasks.py` | Admin view of Windows scheduled tasks with an elevation-risk flag; run/end/enable/disable actions. Returns nothing on other platforms. |

### Front end (`goose_web/static/`)

| File | Responsibility |
|---|---|
| `index.html` | Shell page: theme stylesheets, `modulepreload` of `js/app.js`, boot spinner. |
| `manifest.webmanifest` | PWA manifest. |
| `sw.js` | Service worker (`gw-shell-v26`): offline shell, network-first for app code, cache-first for vendor files. |
| `css/app.css` | All styles and themes. |
| `icons/` | `goose.svg`, `goose-maskable.svg`. |
| `vendor/` | Vendored libraries (marked, DOMPurify, highlight.js, qrcode-generator) with `README.md` and `SHA256SUMS`. |
| `js/app.js` | Entry point: boot and login flow, shell layout, route table, RPC event wiring, command palette, keyboard shortcuts, service worker registration. |
| `js/store.js` | `Emitter`, `Store`, the global `store` and `bus`, policy helpers. |
| `js/router.js` | Hash router (`#/view/arg?query`). |
| `js/rpc.js` | Reconnecting JSON-RPC client over `/ws`. |
| `js/api.js` | `fetch` wrapper for the REST API (CSRF header, errors), `qs`, the single-request `upload`, `linkUploads` (spec 040) and `csrfToken()` for requests sent without it. The chunked upload client is in `uploader.js` (since 1.28.0). |
| `js/uploader.js` | Specs 039/041: the chunked, resumable upload client shared by the message box and the Files page. `uploadFile(dir, file, opts)`: pieces from `File.slice` sent with `XMLHttpRequest` (progress) to `/api/fs/uploads`; 2 files at a time on the whole page; a failed piece is tried again 3 times after 1, 2, 4 s from the server's `received`; cancel through an `AbortSignal` + `DELETE`; `target: "folder"` puts the file into the folder itself instead of `Web_Uploads`; `keep` leaves the pieces of an upload that failed on the network on the server and `resume: {id, chunkBytes}` goes on from them (the Files page's Retry); injectable transport. Also `uploadLimits`, `abortUpload`, `isCancelled`, `retryable`. No DOM (Node runs it in the tests). |
| `js/images.js` | Spec 039: the copy of an image the model sees - `prepareInline` (decode with `createImageBitmap`, longest side 1600 px, PNG for small images with transparency, else JPEG 0.85 -> 0.55, then 3/4 size, until about 1 MB of base64; undecodable formats are links only) and `planInline` (10 MiB of inline images per message, in attachment order). |
| `js/prefs.js` | User preferences (server-stored, cached in `localStorage`, synced live between tabs), themes. |
| `js/providervis.js` | Spec 023 (1.17.0): which providers the chat pickers offer. The user's hidden list (`prefs.providerVisibility.hidden`, server-stored), applied after the policy; never hides the default provider or (in a chat header) the chat's own provider; leaves out providers Goose lists but that are not configured, and effort variants (`variantOf`, a spec 022 hook). Pure rules `pickerHidden` / `pickerProviders` / `cleanHidden` / `hideAllExcept`; default provider, unconfigured ids and variants remembered in `localStorage` `gw-provider-vis` (ids only, per user) so the chat header needs no request. |
| `js/providergroups.js` | Spec 024 (1.18.0): provider groups, a display alias for the chat pickers. `prefs.providerGroups = {groups: [{id, name, members: [{provider, prefix}]}], modelNames: {id: name}}` (server-cleaned, `api._clean_provider_groups`; a provider in one group only). Pure rules `groupPicker` (policy-filtered providers -> picker entries: ungrouped providers with display names, one `group:<id>` entry per group with the members that pass spec 023's `pickerHidden` - the chat's own and the default provider always - and models `{value: '<provider>\|<model>', label: '<prefix> - <name>'}` in the order of the group's providers, then by name). `groupsConfig()` = `mergeGroups(teamGroups(), ownGroups())` (1.25.0): the team's aliases (`policy.provider_groups` of `/api/me`) first, then the person's own groups for providers the team left alone, `headerPickers` (collapses Goose's provider option for the chat header), `groupDefault`, `labelIn`, `splitValue`. Picks always resolve to the REAL provider + model (header: `set_config_option provider`, then `model`). The members' model lists come from the `providers/list` New chat and Settings load (`localStorage` `gw-provider-models`, ids and names, per user; `loadInventoryOnce` fetches it at most once per page otherwise). |
| `js/chatoptions.js` | Per-chat options shared by the chat header and the New chat screen: `pillSelect`, Goose's approval `MODES`, the learned thinking-effort values (`localStorage` `gw-effort-options`), `loadNewChatOptions()` and `applyNewChatOptions()` (spec 008). |
| `js/chatsession.js` | `ChatSession`: per-session controller. Maps ACP updates to transcript calls. Handles send, queue, steer, cancel and modes. |
| `js/transcript.js` | `Transcript`: incremental, windowed rendering of messages, thoughts, tool cards, plans, asks and inline MCP Apps. |
| `js/readonly.js` | The read-only copy of a chat Goose cannot load: `offerReadOnly` adds **Show a read-only copy** to the chat view's error card (and keeps an open copy in place when the card is redrawn); `renderReadOnly` shows `GET /api/sessions/{id}/transcript` pages under the banner "Read-only copy - Goose could not load this chat: <reason>", with **Load more** and **Try again** (the normal open). Goose's text and thinking go through `markdown.js` (marked, then DOMPurify); everything else is set as text. |
| `js/composer.js` | Message input: slash commands, @mentions, attachments (spec 039: chunked uploads through `uploader.js` with progress and cancel, at most 20 files, the inline image copy within the per-message budget and a "link only" note), send/stop/steer/queue. Spec 041: `attachPath` / `attachExisting(path)` - a chip for a file already on disk (a `resource_link` built with `fileUri`, nothing uploaded or linked to the chat; `GET /api/files/info` fills in the size, or removes the chip with the reason). |
| `js/asks.js` | Permission, elicitation and recipe-parameter cards and their answers. |
| `js/herd.js` | Herd store, status transitions, browser notifications, title and favicon badges. |
| `js/elsewhere.js` | Spec 020: the "Working elsewhere" list (administrators): `setElsewhere`, `elsewhereFor(sessionId)`, `runningElsewhere`, source labels; the sidebar group, the herd section and the chat's read-only banner read it. 1.18.1: `namePrefix` (the port of `elsewhere.name_prefix`), `jobPrefixes`, `groupJobRows` - the sidebar's folder list shows the sessions of one elsewhere job as one row. |
| `js/sessions.js` | Session list loading, paging, refresh, grouping by folder. |
| `js/markdown.js` | Markdown rendering (marked, then DOMPurify), code highlighting and copy buttons. |
| `js/cron.js` | Cron presets, validation, description, editor widget. |
| `js/ui.js` | DOM helpers (`h()`), buttons, modals, toasts, menus, dialogs, tables, tabs, formatting. |
| `js/icons.js` | Inline SVG icon set. |
| `js/views/files.js` | Spec 041: the Files page, `#/files?path=<folder>&file=<file>` (sidebar entry right under Herd when `policy('files')`; the palette and `g f` follow the same switch). Locations (`GET /api/files/locations`, with `manage` and `recycleDays`), breadcrumb up to the location's top, pages of `GET /api/files/list` (200, **Load more**; sort, filter, hidden; refreshed every 15 s while the page is visible, redrawn only when the answer changed), multi-select, **Upload** and drag-and-drop through `uploader.js` with `target: "folder"` (a module-level queue, so uploads go on while the person is on other pages; per-file progress, cancel, Retry; the tab asks before closing), details (`GET /api/files/info`, `POST /api/files/hash`, a Download link to `/api/files/download` - never fetched into the page), previews (`GET /api/files/preview`: text set with `textContent` in a `<pre>`, PNG/JPEG/GIF/WebP shown from a blob URL revoked when the preview closes), **Ask Goose about this** (`#/new?cwd=&attach=`), **Add to a chat** (`#/chat/<id>?attach=`, the sidebar's recent chats), rename / move (a chooser of writable folders) / delete (`POST /api/files/rename\|move\|delete`), the location's recycle bin (`GET /api/files/recycle`, `POST /api/files/restore`) and the folder's activity (`GET /api/files/activity`). Read-only folders and `manage: false` hide the changes; the server decides. |
| `js/views/*.js` | One module per screen: `home`, `chat`, `herd`, `files`, `recipes`, `skills`, `schedules`, `apps`, `extensions`, `settings`, `admin`, `login`, `sidebar`, `folderpicker`. `filesettings.js` (specs 039/040): Admin > Settings > Files and chats (largest upload, retention, Preview, Run now). |

### Packaging, deployment and tests

| Path | Responsibility |
|---|---|
| `pyproject.toml` | Package metadata (`goose-web`, Python >= 3.11), dependencies, `goose-web` console script, hatchling build, pytest settings. |
| `requirements.lock` | Hash-locked dependency set generated by `pip-compile --generate-hashes`. |
| `scripts/install.ps1` | Installer (current non-elevated Windows user). |
| `scripts/register-service.ps1`, `scripts/uninstall.ps1`, `scripts/start-gateway.cmd` | Windows logon task and firewall rule, removal, foreground start. |
| `.github/workflows/ci.yml`, `.github/dependabot.yml` | CI test matrix, dependency audit, dependency update automation. |
| `tests/` | pytest suite (see [section 15](#15-testing-layout)). |

---

## 3. Process model and worker lifecycle

### 3.1 Processes

| Process | Count | Runs as | Listens on |
|---|---|---|---|
| Gateway (`python -m goose_web serve`) | 1 | The operating-system user that installed Goose Web, never elevated | `server.host:server.port` (default `127.0.0.1:8710`) |
| `goose serve` worker | 0..1 per profile | Same user as the gateway | `127.0.0.1:<random port>`, path `/acp` |
| MCP extensions | Started by each worker | Same user | Whatever the extension uses (stdio children, HTTP) |

All Goose processes run under the gateway's own operating-system account.
Users are separated by Goose configuration root (`GOOSE_PATH_ROOT`), by the
policy firewall, and by path checks. They are not separated by
operating-system accounts. `docs/SECURITY-ASSESSMENT.md` discusses what this
means.

### 3.2 Registering and starting a worker

`Ctx.upstream_for(user)` (`context.py`) is the single entry point:

1. The key is the lower-cased username.
2. For an isolated profile, if `<profiles_root>/<username>/.goose-web/managed.json`
   is missing, the profile is provisioned first (see [section 11](#11-profiles-on-disk)).
3. `WorkerManager.register(key, username, path_root_env, native, recipe_dirs)`
   records the worker definition. `path_root_env` is `None` when the native
   profile is the Goose default location. `recipe_dirs` lists the team recipe
   library folders (isolated profiles only). If the root or the recipe folders
   change while the worker is `ready`, `restart_pending` is set.
4. `Hub.upstream(key, username)` returns, or creates, the `Upstream` for that
   profile.

The process starts lazily. `Upstream.ensure()` calls `WorkerManager.ensure(key)`,
which runs `_start()` under the worker's lock:

```python
args = [binary, "serve", "--host", "127.0.0.1", "--port", str(port),
        "--platform", "desktop"]
if scheduler:
    args.append("--enable-scheduler")
```

- **Port.** The worker binds a socket to `127.0.0.1:0`, reads the assigned
  port and closes the socket.
- **Secret.** `secrets.token_urlsafe(32)`, passed to Goose as
  `GOOSE_SERVER__SECRET_KEY`. The hub sends it as `X-Secret-Key` when it
  connects.
- **Environment** (`_env`). A copy of the gateway environment, minus
  `GOOSE_WEB_UNELEVATED`. For isolated profiles, every `GOOSE_*` variable is
  removed except `GOOSE_DISABLE_KEYRING` and `GOOSE_TELEMETRY_ENABLED`. Then
  `GOOSE_DISABLE_KEYRING=1` is set, so secrets go to the profile's
  `secrets.yaml` and not to the shared OS keyring, and `GOOSE_RECIPE_PATH` is
  set to the team recipe folders. `GOOSE_PATH_ROOT` is set to the profile root,
  or removed for the default native root. `goose.extra_env` from the
  configuration is applied next. Finally, for isolated profiles,
  `CONTEXT_FILE_NAMES` is set to `[".goose-web-hints.md"]`, so Goose loads
  only the composed hints file and ignores `AGENTS.md` and `.goosehints` in
  working folders and the agents home folder (`extra_env` cannot override
  it).
- **Working directory.** `workers.start_dir` (every backend; `worker_start_dir` for this one): for an isolated
  profile the member's `workspace`, else the profile root; for the native profile its root, or the home
  directory. A workspace with Goose plugins (`.agents/plugins`) is used only when the member may use plugins
  (`Worker.plugins_allowed` = `allow_shell`, from `Ctx.plugins_allowed`; a change restarts the worker when quiet),
  because Goose also loads plugin hooks for every agent and plugin MCP servers for scheduled runs from this
  folder (the `session/new` rule, NEW-36/SD-2). Other things that follow it: relative paths (recipe search, an
  extension command configured with a relative path) and Windows' DLL search after the system folders. It matters because Goose 1.57 gives a scheduled run the worker process's own folder as the run's
  working folder (`scheduler/full.rs`: `create_session(std::env::current_dir()?, ...)`): a member's runs belong
  where the member may open them (1.27.1, FIX `scheduled-runs-in-members-history`; before, a member without the
  sandbox got runs in the profile root, next to the profile's config and secrets, and opening one was refused).
- **Process group.** On Windows the worker gets
  `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` and is added to a kill-on-close
  Job Object.
- **Readiness.** The gateway polls `GET http://127.0.0.1:<port>/status` every
  0.25 s until it returns 200, for up to `goose.start_timeout_seconds`
  (default 45 s). On timeout the process is killed and the state becomes
  `crashed`.

Worker states: `stopped`, `starting`, `ready`, `crashed`.

**Sandboxed workers (spec 012, spec 025).** For an isolated non-admin user `Ctx.sandbox_spec(user)` returns the
facts of both backends (container name, profile root, AppContainer grants and capabilities, relay specs, and for MXC:
`backend`, `config_problems`, `network`, `relay_targets`, `mxc_grants`, the protected folders). Every value is stable,
so a changed spec (team folders, network, backend) sets `restart_pending`. `_start_sandboxed` picks the backend:

1. invalid configuration -> `_fail_closed` (state `crashed`, `last_error` = the reason for administrators, the member
   gets `mxc.SANDBOX_UNAVAILABLE_MSG` through `SandboxUnavailable`, audit `sandbox.unavailable` once per reason);
2. `mxc` and `mxc.availability()` ok -> `_start_mxc`: undo AppContainer relay rewrites, `filter_grants`, ensure the
   member's `EgressProxy` (new credential), `build_policy` with the allow-listed `_sandbox_env`, write
   `<system_dir>/sandbox/mxc/<container>.json`, `mxc.launch` into the gateway job and a fresh worker job,
   `StdioChannel`, 0.3 s early-exit check (`explain_exit` on the log tail);
3. `mxc` unavailable -> `_fail_closed`, or with `sandbox.fallback: appcontainer` an audited `sandbox.fallback` and
   `_start_appcontainer` (the spec 012 path); the monitor's `_back_to_mxc` sets `restart_pending` once MXC is back;
4. `appcontainer` -> `_start_appcontainer`.

`_kill` of an MXC worker closes stdin first (up to 3 s), removes the policy file, then ends the worker job. The egress
proxies are closed at shutdown or when a member's worker starts without MXC; stale policy files are removed when the
`WorkerManager` is created.

### 3.3 Logs

| Log | Location | Rotation |
|---|---|---|
| Gateway | `<system_dir>/logs/gateway.log`, plus stderr | `RotatingFileHandler`, 5 MB x 5 |
| Worker | `<system_dir>/logs/worker-<key>.log` (worker stdout and stderr) | Rotated before each start at about 10 MB, 3 backups. A header line is written on every start. |

The level comes from `GOOSE_WEB_LOG_LEVEL`. The `httpx`, `httpcore`, `websockets`
and `uvicorn.access` loggers are held at WARNING. Admins can read the tail of
either log through `GET /api/admin/logs?worker=<key>&lines=<n>` (10 to 5000
lines).

### 3.4 Stopping

`_kill()` stops the whole process tree, so MCP children go with the worker:

- Windows: `taskkill /PID <pid> /T /F`.

On gateway shutdown `WorkerManager.shutdown()` stops every worker. On Windows
the Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) also guarantees that
workers die if the gateway process dies unexpectedly.

### 3.5 The monitor loop

`WorkerManager.start_monitor()` runs `_monitor()` every 15 seconds. For each
worker it asks the hub for `activity(key)`, a pair of counts (connected
clients, running sessions), and then applies these rules in order:

| Condition | Action |
|---|---|
| Process exited while `ready` | State becomes `crashed`, last error recorded, hub upstream reset (pending calls fail, running sessions become `error`). |
| `crashed` and (clients connected, or the profile has schedules and owns the scheduler) | Restart with exponential backoff: `min(300, 2 ** min(restarts, 8))` seconds. |
| `stopped`, the profile has jobs in `<root>/data/schedule.json`, and it owns the scheduler | Start it so schedules fire with nobody connected, then notify the hub (`on_restart`). |
| `ready` and (scheduler ownership changed, or `restart_pending`) and no running sessions | Restart. |
| `ready`, no clients, no running sessions, not needed for schedules, and unused longer than `goose.idle_minutes` (default 30) | Stop (reason `(idle)`). |

Running sessions are never interrupted by an idle stop or a pending restart.

### 3.6 Scheduler ownership

Only one process should run a profile's Goose schedules.

- **Isolated profiles** always run their own scheduler (`--enable-scheduler`).
- **The native profile** follows `goose.native_scheduler`:
  - `on`: the worker always runs the scheduler.
  - `off`: it never does.
  - `auto` (the default): the worker runs the scheduler only while Goose
    Desktop is not running.

`desktop_running()` scans processes (Toolhelp32 on Windows) for a `goose.exe`
that is the Desktop application. That means its image has `resources/app.asar`
next to it, and it is not the CLI under `resources\bin` or the configured
binary. The result is cached for 20 s. If the check fails, it assumes Desktop
is running, so two schedulers are never started. When Desktop starts or stops,
the monitor sees a scheduler mismatch and restarts the worker once it has no
running sessions. `GET /api/me` reports the result as
`scheduler {enabled, owner: gateway|desktop, reason}`.

### 3.7 Windows specifics (`winsec.py`)

Goose Web runs on Windows and, since 1.31.0, on Linux: `serve` refuses any other
system (`__main__.platform_supported()`: win32 or linux; macOS and others are told there
is no per-user sandbox there). On Windows the gateway must not run elevated (see
below); on Linux it refuses to run as root (`selfupdate.elevated()` is `geteuid() == 0`,
`__main__` / `winsec.ensure_unelevated` - it is installed as the unprivileged `goose`
user by `scripts/install.sh`).

Goose must not run elevated. Files written under an elevated token become owned
by `BUILTIN\Administrators`, and the normal user then loses access to their own
sessions and configuration.

- `ensure_unelevated(allow_elevated)` runs first in `cmd_serve`. If the process
  is elevated and `server.allow_elevated` is false:
  - Windows: set `GOOSE_WEB_UNELEVATED=1` and relaunch `python -m goose_web <args>`
    through `run_unelevated()`, then exit with the child's code. If the
    relaunched process is still elevated (the variable is already set), exit 3.
- `run_unelevated()` uses the same technique as `runas /trustlevel:0x20000`:
  `SaferCreateLevel(SAFER_LEVELID_NORMALUSER)`, then
  `SaferComputeTokenFromLevel`. It sets the token integrity to Medium
  (`S-1-16-8192`) and the token owner to the user SID, then calls
  `CreateProcessAsUserW`. On failure it raises `OSError` and never falls back
  to an elevated launch.
- `ensure_normal_priority()` runs in `cmd_serve` right after logging is set up
  (`_apply_priority`, unless `server.priority: inherit`). A process started by
  Task Scheduler without a task priority has CPU class BELOW_NORMAL, low I/O
  priority and low memory priority; the gateway raises each one that is below
  normal to normal (`SetPriorityClass`, `NtSetInformationProcess`
  `ProcessIoPriority`, `SetProcessInformation` `ProcessMemoryPriority`) before
  it starts anything, so its child processes get the same. A failure is a
  warning in the log, never fatal.
- `is_elevated()`, `integrity_level()`, `current_user()` and `file_owner()` feed
  `python -m goose_web check` and `GET /api/admin/system`.
  `ownership_report(root)` lists up to 200 files under a profile (scanning at
  most 20,000, skipping `node_modules`, `.git` and `__pycache__`) that are not
  owned by the current user (`GET /api/admin/ownership`).
- `hosttasks.py` lists Windows scheduled tasks with PowerShell `Get-ScheduledTask`
  (cached 15 s, `\Microsoft\*` always excluded, filter from
  `host_tasks.path_filter`). It flags elevation risk: SYSTEM, LOCAL SERVICE or
  NETWORK SERVICE accounts, `RunLevel Highest`, and Password, S4U or
  ServiceAccount logon types. Actions (`run`, `end`, `enable`, `disable`) pass
  the task path and action through environment variables, not by string
  interpolation. The path must start with `\`, must not be under
  `\Microsoft\`, and must not contain CR, LF or NUL. A task's principal is
  never changed.

---

## 4. Startup and shutdown

`create_app(settings)` builds the Starlette application. Its lifespan handler:

1. Creates `<system_dir>`.
2. Opens `Database(<system_dir>/goose-web.db)`. This runs migrations. (The
   audit retention is applied by the maintenance loop, section 10.4.) Spec 041:
   once, the Files switches are turned on for the teams that exist
   (`policy.apply_files_switches`).
3. Creates `WorkerManager`, `Hub(workers)`, `Profiles` and the `Ctx`, and reads
   the Goose version (`goose --version`, 20 s timeout).
4. Wires hub callbacks: `on_audit` (writes audit rows; spec 040: also a chat's
   last use, `retention.note_activity`), `on_event` (webhook notifications), and
   `profile_root_for` (used by the external-change watcher). Loads the
   administrator's upload limit for `BodyLimit` (`uploads.load_admin_limit`).
5. Starts the hub flush loop (`hub.start()`) and the worker monitor.
6. Calls `upstream_for(user)` for every user who is not disabled. This
   registers every profile, so profiles with schedules get their workers
   started by the monitor even when nobody is signed in.
7. Writes the audit record `system.start`.

On shutdown it stops all workers, writes `system.stop` and closes the
database.

`cmd_serve` then calls `uvicorn.run` with `proxy_headers=False` (forwarded
headers are handled by the gateway's own trusted-proxy logic),
`ws_max_size=64 MB`, `ws_ping_interval=25`, `ws_ping_timeout=60`,
`timeout_keep_alive=30`, `server_header=False` and
`timeout_graceful_shutdown=10`.

---

## 5. HTTP request flow

### 5.1 Middleware order

```
request -> SecurityHeaders -> GZipExceptDownloads(min 1024 B, level 5) -> HostGuard -> IPBlockGuard -> router
```

`HostGuard` and `IPBlockGuard` are the innermost middleware, so their `400 invalid host` and
`403 ip_blocked` responses still pass through `SecurityHeaders`.

`GZipExceptDownloads` (1.28.0) is `GZipMiddleware` for every answer except `/api/files/download` and
`/api/fs/download`: a file download keeps its `Content-Length` and is never compressed on the gateway.

**IPBlockGuard.** For HTTP and WebSocket scopes (except `GET`/`HEAD /healthz`) it takes the context from
`scope["app"].state.ctx`, computes `Ctx.client_ip` on an `HTTPConnection` and asks
`AuthService.ipblock.is_blocked`. A blocked address gets `403` (JSON `{"error":"ip_blocked"}` under `/api/`,
plain text otherwise) or a WebSocket denial response. Before the lifespan has created the context, it passes
everything through.

**HostGuard.** It normalises the `Host` header (`host_only()`: strips the port
and IPv6 brackets, lower-cases, removes a trailing dot) and refuses any host
that is not allowed. The allow-list is:

- `localhost`, `127.0.0.1`, `::1`;
- the host name of `server.public_url`;
- the bind address, unless it is a wildcard (`''`, `0.0.0.0`, `::`, `*`);
- every entry in `server.allowed_hosts`;
- a host passed with `serve --host`.

`X-Forwarded-Host` is checked only when the peer is a trusted proxy, and then
every value must be allowed. WebSocket requests are refused with a denial
response or close code 1008. `GET` and `HEAD` on `/healthz` are exempt, so
monitoring health checks work.

**SecurityHeaders.** Every response gets:

- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: same-origin`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- a `Permissions-Policy` that disables camera, geolocation, payment and USB,
  and allows the microphone for the page itself only.

It also adds the SPA Content Security Policy and `X-Frame-Options: DENY`, but
only when the handler has not set its own. The MCP App frame and file
download endpoints set their own. It adds `Cache-Control: no-store` on
`/api/*`, and HSTS (one year) when `public_url` is `https`.

```
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self';
frame-src 'self'; font-src 'self' data:; worker-src 'self'; manifest-src 'self';
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

### 5.2 Routes

| Route | Handler |
|---|---|
| `/`, `/index.html` | SPA shell, `Cache-Control: no-cache` |
| `/sw.js` | Service worker, `no-cache`, `Service-Worker-Allowed: /` |
| `/manifest.webmanifest` | PWA manifest |
| `/static/*` | Static files, `no-cache` (revalidated, served from cache when unchanged) |
| `/healthz` | Liveness |
| `/api/*` | `api.routes` (see `docs/API.md`) |
| `/ws` | WebSocket, `app.ws_endpoint` |

### 5.3 Authentication and CSRF in a handler

Every protected handler starts with `c.require(request, admin=..., allow_pw_change=...)`
(`context.py`):

1. `identity()`: an `Authorization: Bearer gwt_...` header resolves an API
   token. Otherwise the session cookie (`__Host-gw` when `public_url` is
   `https`, otherwise `gw`) resolves a cookie session. If neither resolves,
   the result is `401 unauthorized`.
2. For cookie sessions on methods other than GET, HEAD and OPTIONS:
   - If an `Origin` header is present, it must be one of the allowed origins,
     otherwise `403 bad_origin`.
   - The `X-CSRF-Token` header must match the session's CSRF token in
     constant time, otherwise `403 csrf`.
3. A user with `must_change_pw` gets `403 password_change_required`, except on
   endpoints that pass `allow_pw_change=True` (`GET /api/me` and
   `POST /api/me/password`).
4. `admin=True` requires `role == 'admin'`, otherwise `403 forbidden`.

Allowed origins come from `server.allowed_origins`. When `public_url` is set,
they also include `public_url` and its origin, and the request `Host` is
ignored. When `public_url` is not set, they include
`<scheme>://<Host header>`, plus the `X-Forwarded-Proto`/`X-Forwarded-Host`
variant, but only when the request comes from a trusted proxy.

The client IP (used for rate limits and audit) is the peer address. When the
peer is in `server.trusted_proxies`, it is the right-most `X-Forwarded-For`
entry instead.

### 5.4 Bodies and errors

- `body_json(request, limit=2 MB)` returns `413 too_large` for oversized
  bodies and `400 bad_json` when the body is not a JSON object. Some endpoints
  use smaller or larger limits (login 16 KB, preferences 64 KB, team items 8 MB).
- Handlers raise `HTTPError(status, code, message, **extra)`. It is rendered as
  `{"error": code, "message": ..., ...}`.
- App-level exception handlers: unknown `/api/*` paths return JSON 404,
  `ValueError` returns `400 bad_request`, and anything else returns
  `500 server_error`.
- `ok(data)` returns JSON with `Cache-Control: no-store`.

### 5.5 REST endpoints that reach the agent

Most agent features go over the WebSocket. Two REST paths call ACP directly
through `_acp_request()`. That helper runs `policy.check()` exactly like the
hub and audits denials as `acp.denied`:

- `GET /api/apps/frame?uri=ui://...&sessionId=...&ext=...` reads an MCP App
  resource (`_goose/unstable/resources/read`).
- `GET /api/apps/frame?name=...` exports a stored app (`_goose/unstable/apps/export`).

Both return the HTML with the app frame CSP described in
[section 12.8](#128-mcp-apps).

One REST path runs the same check without calling Goose:
`GET /api/sessions/{id}/transcript` (`api.session_transcript`, `transcript.py`),
the read-only copy of a chat Goose cannot load. It reads the profile's
`sessions.db` read-only and allows exactly what opening the chat allows: the
caller's own profile, `?profile=` for administrators only (the `/ws` rule,
audited as `transcript.view`), and for a member `policy.check("session/load",
{cwd: <the chat's folder>})` - a refusal is the same `403 forbidden: <reason>`,
audited as `acp.denied` (`via: transcript`). Requests are limited to 60 per
person and minute.

---

## 6. WebSocket flow and ACP relay

### 6.1 Handshake (`app.ws_endpoint`)

The browser opens `wss://<host>/ws`. The handshake is authenticated before
`accept()`:

| Credential | Requirement |
|---|---|
| API token | `Authorization: Bearer gwt_...` header **and no `Origin` header** (non-browser clients only). Tokens in the query string are not accepted. |
| Cookie session | `Origin` must be one of the allowed origins (cross-site WebSocket hijacking protection). |

The gateway refuses the handshake (close code 4401 before accept, which the
browser sees as HTTP 403) if neither credential resolves or the user still has
to change their password. An admin may add `?profile=<name>` to attach to
another user's profile. Non-admins get 4403, and an unknown profile gets 4404.
Every such impersonation is audited as `ws.impersonate`, and every ACP call
made on another user's profile is audited.

After accept, the endpoint creates a `Client` (send function, user, effective
policy, allowed roots, IP), attaches it to the profile's `Upstream` with
`hub.attach`, and loops:

- It reads a text frame. Frames over 64 MB end the loop.
- It parses the JSON and requires an object.
- It calls `await upstream.from_client(client, msg)`.
- Exceptions become a JSON-RPC error `-32603` for that message id.
- On exit it calls `hub.detach(client)`.

Detaching never cancels anything upstream.

Each `Client` has an outbound queue drained by a pump task, bounded by bytes
(`CLIENT_QUEUE_BYTES`, 64 MiB). Session notifications in it may be dropped;
responses, agent requests and gateway notices are kept. When a tab reads slower
than its chats stream (or not at all) and the queue passes the limit, the
gateway drops that tab's session notifications, logs a WARNING (profile, user,
session, frames, bytes), sends `_gw/resync {sessionId}` for each chat
affected, and stops queueing that chat for the tab until the tab loads it
again. Only kept frames beyond `CLIENT_QUEUE_HARD_BYTES` (128 MiB, a tab that
never reads its responses) end the socket (`ws.disconnect` reason
`queue-full`). A stuck tab therefore cannot block the profile, and opening a
long chat can no longer close the tab's own socket (before the FIX
chat-open-replay-overflow, a queue of 20,000 frames did).

### 6.2 The upstream connection

`Upstream.ensure()` starts the worker if needed, then connects:

```python
websockets.connect(worker.url,                     # ws://127.0.0.1:<port>/acp
                   additional_headers={"X-Secret-Key": worker.secret},
                   max_size=64 MB, ping_interval=20, ping_timeout=60,
                   open_timeout=20, compression=None)
```

It sends `initialize` once with the gateway's own capabilities and caches the
result:

```python
INIT_PARAMS = {
  "protocolVersion": 1,
  "clientCapabilities": {"elicitation": {"form": {}}, ...},
  "_meta": {"goose": {
      "mcpHostCapabilities": {"extensions": {"io.modelcontextprotocol/ui":
                              {"mimeTypes": ["text/html;profile=mcp-app"]}}},
      "customNotifications": True,
      "recipeParameterRequests": True}},
  "clientInfo": {"name": "goose-web", "version": ...},
}
```

State changes are broadcast to the profile's clients as
`_gw/upstream {state: starting|ready|down, error}`. When the connection drops
or the worker restarts, `_fail_all()` does the following:

- fails every pending request with `-32000`;
- resolves every open ask with `_gw/ask_resolved {by: "worker-restart"}`;
- marks running sessions `error`;
- clears the buffers.

### 6.3 Message routing from a tab (`Upstream.from_client`)

| Message from tab | Handling |
|---|---|
| Response (has `id`, no `method`) | An answer to an ask. Goes to `_answer_ask` (see [7.4](#74-asks-fan-out-first-answer-wins)). |
| `_gw/*` method | Handled by the gateway itself (`Hub.gw_method`). Never forwarded. |
| Any other method | `policy.check(method, params, is_admin, policy, roots)`. A denial is audited as `acp.denied` and answered with `{"code": -32003, "message": "forbidden: <reason>"}`. |
| `initialize` | Answered from the cached upstream `initialize` result. Tabs never re-initialise the shared agent. |
| `recipes/delete` (non-admin) | `_guard_recipe_delete`: team recipes that live outside the user's profile root are refused ("team recipes are managed by your administrator"). |
| `session/prompt` | `_check_concurrency`: refused when the user already has `max_concurrent_runs` sessions running (0 means unlimited). On success, `prompts` is incremented, the status becomes `working`, and each prompt block is echoed as a synthetic `user_message_chunk` (with `_meta.gw = {synthetic: true, by: <username>}`). The echo is buffered and sent to the other tabs watching the session, so they see the prompt immediately. |
| `session/load` | Replay logic (see [7.3](#73-buffering-and-replay)). |
| Other requests | Forwarded with a new upstream id. `pending[up_id] = (client, original_id, ...)` maps the response back. |
| Other notifications (for example `session/cancel`) | Forwarded as they are. |

Every forwarded call is passed to `audit_call`. Calls whose method starts with
one of the `AUDITED_PREFIXES` are written to the audit log, except quiet
read-only suffixes (`/list`, `/read`, `/get`, `/status`, `config/read-all`).
Audited prefixes include configuration writes, provider and secret changes,
recipe save/delete, schedule create/delete, app import/delete, source changes,
tool permission changes, `tools/call`, extension adds, defaults, and session
delete.

### 6.4 Gateway methods (`_gw/*`)

| Method | Direction | Purpose |
|---|---|---|
| `_gw/hello` | tab -> gateway | Returns `{user {username, role}, profile, agent (cached initialize result), asks (raw pending ask messages), herd, upstream {state, error}, queues {sessionId: items}, steers [pending]}`. The SPA calls it on every (re)connect; it is the per-user snapshot that rebuilds counters, status dots, approvals, queues and pending steers after a refresh or on another device (spec 019). |
| `_gw/watch {sessionIds}` | tab -> gateway | Replaces the set of sessions this tab receives updates for (max 200). |
| `_gw/herd {all}` | tab -> gateway | Returns the herd. `all: true` (admin only) returns every profile's agents and subscribes the tab to all herd updates. |
| `_gw/seen {sessionId}` | tab -> gateway | Acknowledges a `done` or `error` session, which goes back to `idle`. |
| `_gw/elsewhere` | tab -> gateway | Spec 020, administrators of the native profile only (anyone else gets `{enabled: false, items: []}`): returns `{enabled, items, at, pollSeconds}` and subscribes the tab to `_gw/elsewhere` pushes. |
| `_gw/elsewhere_clear {key?}` | tab -> gateway | Spec 020, administrators: clear one Done-elsewhere group, or all ("mark all read"). |
| `_gw/elsewhere {items, done, at}` | gateway -> tab | The "Working elsewhere" list or the Done-elsewhere groups (`{key, title, sessionId, latestTitle, count, last, first, source, scheduleId, sessions}`) changed. Items: `{key, title, sessionId (newest), latestTitle, count, running, status, last, first, source, scheduleId, scheduler, sessions [{sessionId, title, last, status}]}` - names, ids and times only. |
| `_gw/queue {sessionId, op, blocks?, id?, manual?}` | tab -> gateway | The chat's composer queue (1.15): `add`, `remove`, `take` (claim before sending; held items only with `manual`), `list`. |
| `_gw/queue_update {sessionId, items}` | gateway -> tab | The queue changed (any tab, a returned steer, a deleted chat). |
| `_gw/steer_update {sessionId, messageId, state, ...}` | gateway -> tab | A steer is `pending` (with its blocks), `delivered`, or `returned` (with `reason` and `note`). |
| `_gw/upstream` | gateway -> tab | Worker connection state. |
| `_gw/herd_update {agent}` | gateway -> tab | One agent changed (status, text, usage, ask). |
| `_gw/ask_resolved {id, by}` | gateway -> tab | An ask was answered in another tab, or cancelled by a worker restart. |
| `_gw/sessions_changed` | gateway -> tab | The profile's session database changed on disk. Refresh the list. |
| `_gw/prompt_created {sessionId, created}` | gateway -> tab | Sent only to the tab that sent a `session/prompt`: the server time (unix seconds) the gateway stamped on that prompt. The same value is in the prompt's echo (`_meta.goose.created`) for other tabs and replays. Needed to edit the prompt later (1.6.0). |
| `_gw/session_changed {sessionId, messageCount, updatedAt, title}` | gateway -> tab | A buffered session was changed by another client (for example Goose Desktop). With `reason: "truncated"` another tab edited it; with `reason: "unloaded"` the gateway closed the idle chat in Goose (section 7.3) and a tab reloads it when it shows it. |
| `_gw/resync {sessionId}` | gateway -> tab | The gateway dropped frames of this chat because the tab could not keep up (6.1). The tab loads the chat again (the open one at once, others when opened next). |

Unknown `_gw/*` methods return `-32601 unknown gateway method`. `_gw/notice
{level, kind, message}` is a toast (prompt guard, queue limits, and since 1.16.0
`kind: "restart"` when the gateway drains before a restart). `_gw/hello` also
carries `draining` (1.16.0).

Error codes the gateway itself returns to a tab besides the policy's `-32003`:
`-32010` (1.16.0) - a new prompt, direct tool call or "run now" while the
gateway drains before a restart; `-32011` (spec 020) - a prompt or an edit
(`conversation/truncate`) into a chat another program is running. The tab puts
the text back into the message box for both.

### 6.5 What the policy firewall checks

`policy.check()` is default-deny. Section [12.6](#126-policy-enforcement)
covers the full rules. In short:

- `session/new` always gets `_meta.client = "goose-web"`, and `_meta.hidden`
  is removed. Inline `mcpServers` require `allow_shell`, and
  `_meta.enabledExtensions` requires `extensions_edit`.
- `tools/call` must name a tool whose `<ext>__` prefix matches its
  `extensionName`. This applies to every user, including admins.
- Admins are allowed everything else.
- For other users:
  - `cwd`/`additionalDirectories` on session new, load, fork and resume, and
    `session/working-dir/update`, must be inside the user's roots.
  - For everyone (1.28.0): `additionalDirectories` is a list of at most 32 (`MAX_EXTRA_DIRS`), and a path
    longer than 4,096 characters or with more than 128 levels (`path_too_long`) is never resolved.
  - Modes, providers and models must be on the allow-lists.
  - A fixed `ALWAYS` set of read and session methods is allowed.
  - Other methods need the matching permission (`BY_PERMISSION`).
  - Anything not listed is denied.

---

## 7. The hub

`hub.py` is the core of the gateway. A `Hub` holds one `Upstream` per profile.
Each `Upstream` has its clients, the pending request map, pending asks, and a
`SessionState` per known session.

### 7.1 Per-session state

```python
class SessionState:
    sid, title, cwd
    status        # idle | working | needs_you | done | error
    since         # time of last status change
    run_id        # Goose activeRunId while a run is active
    last_text     # short preview for the herd (last 300 characters)
    usage         # {used, contextLimit, cost}
    buffer        # deque of raw session notifications
    buffer_bytes, truncated
    loaded, load_result, loading_client
    prompts       # in-flight session/prompt calls
    fp, fp_pending  # fingerprint (messageCount, updatedAt, title)
    error, last_touch
    steers        # accepted steers the agent has not read yet (1.15)
    cancel_requested, steer_seen
    queue         # the composer queue, persisted in chat_state (1.15)
```

**Steers (1.15, bug steer-lost-on-slow-turn).** Goose answers
`_goose/unstable/session/steer` as soon as it has queued the message
(`{runId, messageId}`, plus a `session_info_update` with `queuedSteer`). The
agent reads queued steers only between turns (after the model's reply or a tool
result, Goose `SteerOperation`), and `discard_pending_steers` drops the rest
when the run ends. The hub therefore records each steer (`sending`, then
`pending` with Goose's `messageId`), marks it delivered when a
`user_message_chunk` with that `messageId` passes, and when the run ends
(`activeRunId` cleared, the prompt response, or `_fail_all`) moves every
still-pending steer to the front of the chat's queue as a **held** item with a
reason. Every change is sent to the profile's tabs as
`_gw/steer_update {sessionId, messageId, state: pending|delivered|returned}`
(pending is not echoed to the sending tab). A steer goes through the prompt
guard like a prompt and is audited as `chat.steer` (length only).

**Queue (1.15, spec 019).** The queue lives in the hub, not in the page.
`_gw/queue {op: add|remove|take|list}` changes it and every change is
broadcast as `_gw/queue_update {sessionId, items}`. Tabs still send the
prompts (policy, guard and audit stay on the normal `session/prompt` path):
when a run ends, a tab claims the first item that is not held with
`op: take` (first claim wins, so two tabs never send it twice) and sends it.
Held items (returned steers, items restored after a gateway restart) are only
claimed with `manual: true`, i.e. by the user's click.

`running()` is true while `prompts > 0`, a `run_id` is set, or the status is
`working` or `needs_you`.

### 7.2 Notification routing (`_dispatch`)

| From the worker | Handling |
|---|---|
| Response | `_post_response()` updates state, then the response goes to the originating tab (original id restored) or to an internal future. |
| Agent request (`session/request_permission`, `elicitation/create`, `_goose/unstable/session/recipe/request-params`) | Stored as an ask keyed by its JSON id. The session status becomes `needs_you`, with `last_text` set to "Needs approval: <tool title>" or the message. The raw request is broadcast to all tabs of the profile, and a `needs_you` event is raised (webhook). |
| `session/update`, `_goose/unstable/session/update` | Herd derivation (7.5). Buffered if the session is loaded or being loaded. While Goose answers a `session/load` it goes only to the tabs waiting for that load, otherwise to every tab whose watch set contains the session. A tab that is being sent the chat holds it back until its catch-up and load result are out (7.3). After a load the watchdog gave up on, Goose's late history is dropped. |
| Other notifications | Broadcast to all tabs of the profile. |

`_post_response()` side effects by method:

| Method | Effect |
|---|---|
| `session/new` | State created and `loaded`, title "New chat", the creating tab watches it, fingerprint refreshed. |
| `session/load` | Marked `loaded`, load result cached for replays. |
| `session/prompt` | `prompts` decremented. `stopReason: cancelled` sets `idle`. Any other stop reason sets `done` and raises a `done` event. An error result sets `error` and raises an `error` event. |
| `session/set_mode`, `session/set_config_option` | Cached load result updated, so replays show the current mode and options. |
| `_goose/unstable/session/conversation/truncate` | Refused by the gateway while the chat runs (Goose does not check) and unless `truncateFrom` is a positive integer. On success the session's buffer and cached load result are dropped (the next load comes from Goose) and the other tabs get `_gw/session_changed {sessionId, reason: "truncated"}`. Used by **Edit > Rerun here** (1.6.0); **Branch** uses `session/fork` with `_meta.conversationBefore`. Both cut at `created >= T` in whole seconds. |
| `_goose/unstable/session/extensions/add`, `.../remove` | The start-up `_meta.extensionResults` in the cached load result follows the change (`apply_extension_change`): a successful add marks the extension loaded, a failed add records Goose's error, a remove drops the entry. Otherwise a reconnecting tab would be replayed the start-up status, and an extension started later with Retry would show as failed again (fixed in 1.5.1). |
| `session/delete`, `session/close` | State removed. The herd gets a `removed` update. |
| `_goose/unstable/session/rename` | Title updated. |
| `_goose/unstable/schedules/*` | `hub.schedules_changed()`, an optional hook for schedule changes. |

### 7.3 Buffering and replay

Every loaded session keeps the raw session notifications it has received in a
buffer. Consecutive `agent_message_chunk` / `agent_thought_chunk` text chunks
of one message (same session, kind and `messageId`, or both without one) are
merged into one frame: the last buffered frame is kept unserialized as a
`ChunkTail` (the message and its text pieces) and serialized once when the
next frame does not belong to it. A long run therefore buffers about one frame
per message or tool event, as Goose's own replay sends, instead of one per
streamed chunk. Limits:

- `SESSION_BUFFER_BYTES` = 12 MB and `SESSION_BUFFER_FRAMES` = 5,000 frames per
  session. Older entries are dropped and the buffer is marked `truncated` (an
  idle chat is then loaded from Goose again).
- `TOTAL_BUFFER_BYTES` = 256 MB across all sessions. `evict_buffers()` drops
  the buffers of the oldest idle, unwatched sessions (never one being loaded)
  until usage is at 70%.

When a tab sends `session/load`:

1. **Session loaded and running.** The gateway does not call the worker. It
   replays the buffer to that tab and answers with the cached load result
   (plus `_meta.gw.running`). A tab opened mid-run sees the whole run so far
   and then continues live.
2. **Session loaded and idle, fingerprint unchanged.** Same replay, which is
   cheaper than asking Goose to replay from its database.
3. **A load of this chat is in flight.** The tab waits for it: there is one
   upstream `session/load` per chat.
4. **Otherwise.** The buffer is cleared and the load is forwarded with an
   internal pending entry. Goose replays the history as `session/update`
   notifications. They are buffered and sent only to the tabs waiting for this
   load, and Goose's answer goes to each of them.

A replay runs as a task: the frames as JSON arrays of at most
`REPLAY_BATCH_BYTES` (256 KB), pausing while the tab still has more than
`REPLAY_QUEUE_BYTES` (4 MiB) to receive. Frames, then the load result as it was
when the frames were taken, then the frames that arrived meanwhile (held for
that tab). A tab joining a load in flight gets the frames so far the same way,
then the held ones, then Goose's answer. If the tab's queue overflowed during
this, the load is answered `-32000` with `data: {resync: true}` and the tab
retries.

**Watchdog.** When Goose does not answer a `session/load` within
`goose.session_load_timeout_seconds` (180), every waiting tab gets `-32000
"Goose did not answer within N s"`. Goose's late frames for that load are
dropped until its late answer arrives; a new load of the chat meanwhile is
refused at once with `-32000`. A worker restart answers every waiting tab too.

**External changes.** The same profile may also be used by Goose Desktop or
the CLI. Each `Upstream` runs a watcher that calls `stat()` on
`<root>/data/sessions/sessions.db` and its `-wal` file every 2 s (falling back
to 15 s). On a change it does the following:

1. It broadcasts `_gw/sessions_changed`.
2. It re-fingerprints up to 40 idle, buffered sessions with
   `_goose/unstable/session/info` (`_meta.messageCount`, `updatedAt`, `title`).
3. For a session whose content changed (message count, or `updatedAt` when no
   count is available), it invalidates the buffer and broadcasts
   `_gw/session_changed`. The open tab reloads, and other tabs mark the chat
   unloaded. A title-only change updates the herd.

**Unloading idle chats** (`unload.py`, FIX idle-sessions-keep-mcp-servers).
Goose keeps one agent, with a full set of the profile's stdio MCP servers, for
every chat created, opened, forked or prompted on a connection until the chat is
closed, deleted or archived or the connection ends; the gateway's connection
lives as long as the worker. Each `Upstream` therefore has an `Unloader`:

1. It tracks the chats Goose holds an agent for (`held`, from the answers to
   `session/new`, `session/load`, `session/fork` and the per-session methods for
   which Goose creates an agent: prompt, set_mode, set_config_option, steer,
   working-dir update, extensions, tools, live voice).
2. Every 60 s, when the worker's `initialize` result advertises
   `sessionCapabilities.close`, it sends `session/close` for chats idle longer than
   `goose.session_unload_minutes` (30) and, while more than
   `goose.max_loaded_sessions` (12) are held, for the least recently used idle
   ones (used at least 2 minutes ago). Never for a chat that runs, has a prompt,
   question or request in flight, queued messages or steers, is being loaded, or is
   the current chat of a connected tab (`current` in `_gw/watch`, or `_gw/seen`).
   A "method not found" answer turns unloading off for that worker.
3. The close is an internal request whose pending entry carries the
   pseudo-method `_gw/unload`, so the close/delete branch of `_post_response`
   (which forgets the chat's state, queue and herd mark) never runs for it. The
   buffer and cached load result go (the next load comes from Goose); queue,
   title, herd status and marks stay; tabs get `_gw/session_changed {sessionId,
   reason: "unloaded"}` (no "updated elsewhere" notice; a cached chat reloads when
   shown).
4. A per-session method for an unloaded chat first triggers a silent
   `session/load` (its replay goes into the buffer, to no tab), then is forwarded;
   a per-chat lock keeps a load or prompt from racing a close. A tab that still
   gets -32002 for a chat reported unloaded reloads it once and retries.
   `_prune_sessions` closes a held chat before forgetting its state.

Windows: the **orphan reaper** (`reaper.py`) ends what a release leaves behind.
Goose kills only a server's direct child, so a launcher's child (uvx, npx, a
virtual environment's python.exe) survives in the worker's job object. Every
60 s the reaper lists each running worker's job (`QueryInformationJobObject`),
classifies MCP server trees (a direct child of the worker's goose.exe whose
command line matches a configured stdio extension, plus its descendants, keyed by
pid and creation time) and ends a classified process whose tree root has ended
and whose ancestor chain no longer reaches goose.exe, after
`goose.orphan_grace_seconds` (120). Audited as `worker.orphan_ended`.

### 7.4 Asks fan-out, first answer wins

Permission requests, elicitations and recipe-parameter requests go to every tab
of the profile, so the user can answer from any device. `_gw/hello` also
returns all pending asks, so a tab opened later shows them too. When an answer
arrives (`_answer_ask`):

- The first answer is forwarded to the worker with the original request id,
  audited as `acp.answer`, and announced with
  `_gw/ask_resolved {id, by: <username>}`. Other tabs replace the card with
  "Answered by <user>".
- Later answers to the same id get `_gw/ask_resolved {by: "already-answered"}`.
- The session status goes back to `working`, or to `idle` if no run is active.

### 7.5 Herd status derivation

The herd is the gateway's summary of "what are my agents doing". It is derived
from the ACP stream in `_herd_from_update()` and `_post_response()`:

| Signal | Effect |
|---|---|
| `session/prompt` sent | `working` |
| Agent request (ask) | `needs_you`, ask `{id, kind, title}` attached |
| Ask answered | `working` (or `idle`) |
| `session_info_update` with `_meta.goose.activeRunId` | `working` while set. Cleared with no prompt in flight, it becomes `done`. Also used for scheduled runs started by the worker. |
| `session_info_update` with title | Title updated |
| `agent_message_chunk` | Text appended to `last_text` (last 300 characters) |
| `tool_call` | `last_text` = a tool marker plus the tool title |
| `usage_update` | `usage = {used, contextLimit: size, cost: amount}` |
| `_goose/unstable/session/update` with `contextLimit` | `usage = {used, contextLimit, cost: accumulatedCost}` |
| Goose status message | `last_text` |
| Prompt response | `done`, or `idle` if cancelled, or `error` |
| `_gw/seen` | `done`/`error` becomes `idle` |
| Worker crash or disconnect | Running sessions become `error` |
| Session deleted | `removed` |

Status changes are broadcast immediately as `_gw/herd_update`. Text and usage
changes mark the session dirty, and `Hub._flush_loop` sends them once per
second. `herd()` returns sessions whose status is not `idle`, or that are
loaded and running. Admin tabs that asked for `_gw/herd {all: true}` receive
updates for every profile. `GET /api/herd?all=1` additionally aggregates peer
gateways listed in the `peers` setting. They are fetched with a bearer token,
cached 5 s, available to cookie-authenticated admins only, and never fetched
recursively.

### 7.6 Events and notifications

`make_event_handler` (`app.py`) receives `needs_you`, `done` and `error`
events. It skips the event when a tab is currently watching the session (the
user is looking at it). Otherwise, if the user has a webhook in
`prefs._notify` and the `notify_webhook` permission, it sends the webhook
(section [12.10](#1210-ssrf-guard-for-webhooks)):

- ntfy URLs get `Title`, `Tags`, `Click` and `Priority` headers and a plain
  body.
- Other targets get JSON `{event, title, message, url, agent}`, where `url` is
  `<public_url>/#/chat/<sessionId>`.

Browser notifications and sounds are handled entirely in the SPA (`herd.js`).

### 7.7 Schedules

Schedules are Goose's own feature, stored in the profile's
`data/schedule.json`. The gateway does three things:

1. It relays the schedule methods. The `schedules` permission is required for
   create, update, delete, pause, unpause, run-now and killing a running job.
   Listing schedules, listing their sessions and inspecting a running job are
   always allowed.
2. It decides which process runs the scheduler (section
   [3.6](#36-scheduler-ownership)).
3. It keeps workers with schedules running when nobody is connected (section
   [3.5](#35-the-monitor-loop)).

Scheduled runs show up in the herd through `session_info_update`/`activeRunId`.
The session list includes them when `sidebar.includeScheduled` is on. A run is a chat of the profile that owns the
schedule, in that profile's worker and working folder (section 3.2), so a member reads and continues their own runs
like any chat. Goose's scheduler writes a run outside the gateway's sight; `Upstream._written_by_scheduler` (1.27.1)
asks the worker's scheduler which chats its running jobs write (`schedules/list`: `currentlyRunning`,
`currentSessionId`; only for a worker that runs a scheduler and is ready - the check never starts one; one question
at a time (`_ask_scheduler`), reused `SCHEDULED_CACHE_SECONDS` = 2 s; at most `SCHEDULED_ASK_SECONDS` = 3 s; a
scheduler that does not answer refuses nothing and is not asked for `SCHEDULED_FAIL_SECONDS` = 30 s) and refuses `session/prompt` and `conversation/truncate` on such a chat with
`-32011` - the same rule as for a chat running elsewhere (spec 020): two writers would corrupt it.

### 7.8 Deploy busy check and drain (`control.py`)

FIX deploy-interrupts-running-turns (1.16.0). Goose cancels a run when its
worker stops, so a restart of the gateway ends every running turn. Before 1.16
the deploy scripts judged "idle" by sampling the workers' CPU for 5 s; a turn
that waits for a long tool call or a sub-agent uses no CPU and was restarted
away (a long tool call was restarted mid-run). Only the gateway knows what runs:

- `Upstream.busy()` lists, per profile: sessions whose turn has not finished
  (`SessionState.running()`: a `session/prompt` in flight, an active run id, or
  status working / needs you - long tool calls and sub-agents run inside the
  turn), pending asks (permission, question, recipe parameters), direct
  `tools/call` requests in flight, and prompts between the drain check and
  Goose (`Upstream.starting`: prompt guard, worker start). `Upstream.
  running_jobs()` asks a worker that runs Goose's scheduler which jobs run
  (`schedules/list`, `currentlyRunning`; an error other than "method not
  found" counts as busy). `Hub.busy_report()` joins them for every worker.
- `Hub.set_draining(seconds, reason)` refuses `session/prompt`, `tools/call`
  and `schedules/run-now` with `-32010` (checked first in `Upstream.
  from_client`, before any await), tells every tab (`_gw/notice` kind
  `restart`) and ends by itself (`expire_drain`) or with `end_draining`.
- The channel: `ControlChannel` writes `<system_dir>/run/gateway.json` (pid,
  version, protocol) at start and removes it at a clean stop; once a second it
  lists `req-*.json`, answers each with `resp-<id>.json` (atomic replace) and
  cleans unread answers after 10 minutes. No listener, no credential: whoever
  can write the system folder can ask.
- The client (`goose-web gateway status|drain|undrain`; `status` exits 0 idle /
  3 busy or unknown, `drain`/`undrain` 0 done / 5 not done since 1.18.1,
  `control.exit_code`):
  a live `gateway.json` pid -> request and wait (default 20 s; no answer =
  unknown = busy). No `gateway.json` (a gateway older than 1.16) -> if
  something listens on the configured port, the herd marks in the database
  (`chat_state` kind `mark`, status working / needs_you) are the list; nothing
  listening = not running = idle.

### 7.9 Working elsewhere (`elsewhere.py`, spec 020)

The native profile is shared with Goose Desktop, the goose CLI and Goose's
scheduler; they write the same `sessions.db`. For administrators, the gateway
lists what they are running:

- **When it reads.** `Hub._elsewhere_loop` every `elsewhere.poll_seconds`
  (20), only for native profiles with a subscribed administrator tab. Each
  tick `stat()`s `sessions.db` and `-wal`; only a changed signature triggers
  `read_activity` in a thread: `mode=ro` URI, `PRAGMA query_only`, 0.5 s busy
  timeout, closed at once. A locked or unreadable database keeps the previous
  list.
- **What it reads.** `messages.timestamp >= horizon` grouped by session
  (index `idx_messages_timestamp`), sessions with `updated_at`/`created_at` in
  the horizon or with such messages (index `idx_sessions_updated`, max 300),
  their parents, and for each top-level candidate the role of its last message
  and whether an assistant message holds a `toolRequest` (index
  `idx_messages_session_created`, one row each).
- **Status** (`session_status`): assistant tool request -> running for up to
  `stale_minutes` without writes; a user message / tool result -> running for
  `active_minutes` (a cancelled run ends with a tool result); a sub-agent's
  recent write -> running; else finished (-> Done, below).
  Activity is the newest message's time (`updated_at` is bumped by merely
  opening a chat, so it only selects candidates). Excluded: chats Goose Web
  runs, or wrote at most 2 minutes before their last message
  (`SessionState.wrote_at`: prompt sent, turn ended, edit, restored herd mark;
  never a `session/load`, so viewing a chat read-only does not make it Goose
  Web's), sub-agent sessions (folded into the parent), hidden sessions,
  sessions without messages, quiet ones last written before the gateway
  started.
- **Grouping**: same `schedule_id`, else same name without its trailing date /
  number in the same working folder; up to 5 sessions per entry. The folder is
  used for grouping only and never sent.
- **Done markers** (`ElsewhereWatcher._update_done`): a finished session
  whose last message is newer than the stored watermark (minus 5 s) and than
  its acknowledged time joins its group's Done entry (same grouping; count of
  distinct ids, newest 20 kept, 10 sent; at most `max_items` groups). A session
  working again leaves Done. After every fresh read the watermark moves to
  now - 5 s; reads start at `min(window, watermark - 60 s)`, at most
  `done_hours` back, so what finished while nobody watched is caught up. One
  `chat_state` row per native profile (`~elsewhere` / `done`: watermark,
  groups, acked ids; written by the background flusher; `prune_chat_state`
  skips `~` rows). `_gw/seen {sessionId}` (a tab opened the chat) acks the
  whole group containing it; `_gw/elsewhere_clear {key?}` acks one group or
  all. Acked ids are remembered (max 5000, dropped after `done_hours` + 2 h).
  The front end adds these groups to the Herd's Done column and the done
  counter / badge (`herd.js counts()`).
- **Read-only**: `session/prompt` and `conversation/truncate` into a running
  one are refused with `-32011` (only while the list is fresh); the tab hides
  its message box and shows a banner; opening it is a normal `session/load`,
  and the session watcher reloads it as it changes.

---

## 8. Front end

### 8.1 Principles

- Plain ES modules served from `/static/js/`. There is no bundler, no
  transpiler and no build step. Vendored libraries are loaded from
  `/static/vendor/`, and nothing comes from a CDN.
- The CSP is `script-src 'self'`, so there are no inline scripts.
- DOM is built with the `h(tag, props, ...children)` helper in `ui.js`.
  Untrusted strings are never assigned to `innerHTML`. Markdown is the only
  HTML path, and it always passes through DOMPurify. `h()` checks URL
  attributes with `isSafeUrlAttr`.

### 8.2 Boot sequence (`app.js`)

1. `GET /api/auth/config` (brand, version, enabled sign-in methods).
2. `GET /api/me`. A 401 or 403 shows the login view. `mustChangePassword`
   shows the forced password change. A network failure shows "Gateway
   unreachable".
3. `startApp()`:
   - stores `me`, sets the CSRF token in `api.js`, and loads the preferences;
   - for admins, reads `?profile=` into `rpc.profileParam` (impersonation,
     shown with an "Admin view of <name>'s profile" bar);
   - builds the shell (sidebar, main area, upstream status bar) and starts
     `rpc`;
   - defaults the hash to `#/new`, starts the router, and registers the
     service worker (secure contexts only).

### 8.3 State, events and routing

| Module | Role |
|---|---|
| `store.js` | `Emitter` (`on`, `off`, `once`, `emit`, with listener errors caught) and `Store` (`get`, `set`, `update`, `watch`; `set` emits `change:<key>`). The global `store` holds `me`, `authConfig`, `prefs`, `conn` (`idle|connecting|open|reconnecting|down`), `upstream` (`starting|ready|down|unknown`), `route`, `herd` (Map), `asks` (Map) and `agentInfo`. `bus` is the app-wide event bus. `policy(key)`, `policyList()` and `allowedValue()` read the user's effective policy (admins always pass). |
| `router.js` | Parses `#/view/arg1/arg2?query` into `{view, args, query, path}`, `go(path, {replace})`, emits `route`. |
| `app.js` route table | `''`/`new` (home), `chat/<id>`, `herd`, `recipes[/edit/<id>]`, `skills`, `schedules`, `apps/<name>`, `extensions`, `settings/<tab>`, `admin/<tab>`. |

A view is a function that returns `{el, destroy?, canLeave?, focus?}`. On
navigation the router asks the current view's `canLeave()`, calls `destroy()`,
and mounts the new view. `beforeunload` warns when any chat still has queued
messages.

### 8.4 Transport

**`rpc.js`.** One WebSocket to `/ws`, with `?profile=` when an admin is
impersonating.

- **Requests.** `call()` has a 60 s timeout, except for long methods with no
  timeout: `session/prompt`, `session/new`, `session/load`,
  `schedules/run-now`, `providers/config/authenticate` and `session/steer`.
- **Notifications.** `notify()` sends them. `respond()` and `respondError()`
  answer agent requests.
- **Watch list.** `setWatched(ids)` sends `_gw/watch`.
- **Reconnect.** On open the client sends `_gw/hello`, updates the store and
  re-sends the watch list. On close all pending calls reject with
  `disconnected`. Reconnection uses backoff
  `min(30 s, 0.5 s * 1.8^(n-1))` with 25% jitter. The connection is shown as
  `down` after 6 failed attempts.
- **Incoming messages.** A method with an id emits `request`. A method without
  an id emits the method name and `*`.
- **Helper.** `G(m)` returns `'_goose/unstable/' + m`.

**`api.js`.** `fetch` with `credentials: 'same-origin'`.

- It sends `X-CSRF-Token` on every non-GET request and handles `FormData`.
- Errors throw `ApiError(status, code, message, data)`.
- A 401 outside `/api/auth/` emits `unauthorized` on the bus, and a 403
  `password_change_required` emits its own bus event.

**RPC wiring in `app.js`.**

| Event | Handling |
|---|---|
| `hello` | Resets asks from the hello payload, sets the herd, reloads the session list, and reloads the current chat. Other cached chats are marked unloaded. |
| `request` | Asks (`ASK_METHODS`) go to `addAsk`. Anything else gets `-32601`. |
| `session/update`, `_goose/unstable/session/update` | `routeNotification()` in `chatsession.js`. |
| `_gw/ask_resolved` | `resolvedElsewhere()`. |
| `_gw/session_changed` | `sessionChangedElsewhere()`. |
| `_gw/sessions_changed` | `refreshSessionsSoon()`. |
| `_gw/herd_update` | `upsertAgent()`. |
| `_gw/upstream` | Status bar ("Starting your Goose agent...", "not running", "Cannot reach the gateway") and toasts. |
| Provider device-code notification | Modal with the code and an `https`-only link. |

### 8.5 ChatSession (`chatsession.js`)

One `ChatSession` per open session, cached up to `MAX_CACHED = 10`. The cache
evicts chats that are not current, not running and have an empty queue. The
union of cached session ids is kept in sync with the gateway through
`rpc.setWatched`, so a tab receives live updates for every chat it has cached.
`setCurrentChat()` also sends `_gw/seen`.

Main fields: `id`, `title`, `cwd`, `modes`, `configOptions`,
`usage {used, size, cost, currency}`, `running`, `promptPending`,
`activeRunId`, `queue`, `commands`, `loaded`, `loading`, `progress`, `draft`,
and `transcript` (a `Transcript`).

**load().**

1. Calls `session/info` if the working directory is unknown.
2. Clears the transcript and starts bulk mode.
3. Sends `session/load {sessionId, cwd, mcpServers: []}` with `replaying = true`.
4. Ends bulk mode.
5. Applies the result: modes, config options, `_meta.workingDir`, recipe,
   extension results, and `_meta.gw.running`.
6. Re-inserts pending asks for this session and takes the running state from
   the herd.

Steps 1-6 are one attempt (`loadOnce()`). A dropped connection, `-32000` or a
time-out (`session/load` gives up after 180 s) is retried up to 4 times, after
0.5, 1, 2 and 4 s; `-32002`, `-32602` and `-32003` are not. `reload()` shares
a load in flight. `_gw/resync` reloads the open chat once (after the load in
flight, if any). Every reconnect's hello still reloads the open chat: the
gateway keeps no record of what a tab already received. `rpc.js` resets its
reconnect backoff only once a socket stayed up 10 s, so a socket that dies
right after hello backs off instead of reconnecting every 0.7 s.

**send(blocks).**

- If a run is active, the message is queued. Otherwise a pending user item is
  added locally and `session/prompt` is sent.
- The `stopReason` is shown as a system line ("Stopped", "Stopped: output
  token limit reached", "Stopped: maximum turns reached", "The model refused
  to continue").
- If the socket drops mid-prompt, the chat shows: "Connection lost. The agent
  keeps working on the server; the transcript will resync when reconnected."
- When the run ends, `setRunning(false)` finalises all transcript items,
  emits `run:end` and sends the next queued message.

**Other actions.**

| Action | ACP call |
|---|---|
| Cancel | `session/cancel` notification |
| Steer | `_goose/unstable/session/steer {expectedRunId}`. Falls back to the queue if the run already ended. |
| Set mode | `session/set_mode` |
| Set config option (provider, model, thought level) | `session/set_config_option` |
| Rename | `_goose/unstable/session/rename` |
| Change working folder | `session/working-dir/update` |

### 8.6 Mapping ACP updates to transcript items

`routeNotification(method, params)` first applies `session_info_update` to the
session list (title, `updatedAt`, `_meta.messageCount`). It then calls
`chat.onUpdate(update)` for `session/update` or `chat.onGooseUpdate(update)` for
`_goose/unstable/session/update`.

| `sessionUpdate` kind | ChatSession / Transcript | UI item |
|---|---|---|
| `user_message_chunk` | `transcript.addUser([content], {messageId, time})` | User bubble. The gateway's synthetic echo makes prompts from other tabs appear immediately. |
| `agent_message_chunk` | `transcript.agentChunk()`. When live (not replaying) it also sets `running`. | Agent message. Markdown is re-rendered once per animation frame while streaming and highlighted when final. |
| `agent_thought_chunk` | `transcript.thoughtChunk()` | **Thinking** block: a `<details class="thought">` with a "Thinking" summary and character count, Markdown body; open or folded per the `thinking` activity preference (8.7). |
| `tool_call` | `transcript.toolCall()` | **Tool card** (see below). A `tool_call` whose id belongs to a finished card starts a new card. |
| `tool_call_update` | `transcript.toolUpdate()` | Updates the card's status, output, live output, locations, or inline app. |
| `plan` | `transcript.plan(entries)` | One plan card per turn, updated in place: done/total count, per-entry status, high-priority badge. A new user message resets it. |
| `available_commands_update` | `chat.commands` | Slash command list in the composer. |
| `current_mode_update`, `config_option_update` | Header pills | Mode, provider, model and thought-level selectors. |
| `session_info_update` | Title. `_meta.goose.activeRunId` drives `running`. | Header and sidebar. |
| `usage_update` | `usage {used, size, cost}` | Context-usage ring in the header. |
| Goose `usage_update` | `contextLimit`, `accumulatedCost`, token totals | Header ring and cost. |
| Goose `message_usage` | `transcript.messageUsage()` | Footer under an agent message: input tokens, output tokens, cost, duration. |
| Goose `status_message` | `progress` (type `progress`) or a system line | Progress line under the transcript. |
| Agent requests | `asks.js` `askCard` | Ask card inserted directly after the matching tool card. |

**Tool cards.** A card has a header button and a body.

- **Header:** a status icon (spinner, check or cross), a kind icon (`read`,
  `edit`, `delete`, `move`, `search`, `execute`, `think`, `fetch`,
  `switch_mode`, `other`), the title (or `_meta.goose.toolCall.toolName`), an
  exit-code badge, the extension name, and, while collapsed, the last line of
  live output.
- **Body:**
  - the input, shown as `$ command` for shell tools, otherwise as JSON;
  - **live output**, streamed from `_meta.toolNotification` entries of type
    `live_output` (`params.chunks[].output`), capped at 200,000 characters
    with a truncation flag;
  - the final output: stdout/stderr with the exit code, or the content list
    (text, image, resource link, embedded resource, diff, terminal), or the
    raw result;
  - the locations.
- **Diffs** are rendered with three lines of context. Long text is clipped at
  20,000 characters behind "Show all".

When a card opens and folds by itself depends on the `tools` activity
preference; see 8.7.

**Inline MCP Apps.** When a tool result carries the trusted
`_meta.goose.mcpApp {resourceUri: "ui://...", extensionName, toolName, readError}`
and the call completes, the card mounts an iframe:

```html
<iframe sandbox="allow-scripts allow-forms allow-popups"
        src="/api/apps/frame?sessionId=...&ext=...&uri=ui://..."
        referrerpolicy="no-referrer" loading="lazy"></iframe>
```

`createAppBridge` (lazily imported from `views/apps.js`) then delivers the
tool input and the reconstructed `CallToolResult`. A `ui/message` from the app
becomes a chat prompt after the user confirms it. The bridge rules are listed
in [section 12.8](#128-mcp-apps).

**Windowing.** The transcript keeps about 80 items attached (`WINDOW`). When
more than twice that are attached, older items are detached behind a "Show
earlier messages" button, which restores them in pages of 60. During a replay
(`beginBulk`/`endBulk`) only the last window is built.

### 8.7 Live activity (per-turn tracking, activity preferences, activity bar)

This is display logic only. It does not change what the gateway buffers or replays, and it needs nothing new from Goose. All inputs are the updates listed in 8.6.

**Turns.** `ChatSession.setRunning(true)` calls `Transcript.startTurn()`. `setRunning(false)`, which runs on the prompt response, on cancel, on error, or when the herd reports the run finished, calls `Transcript.endTurn()`. A turn records:

```js
this.turn = { start, tools, phase, label, target, thoughts: Set }
```

`startTurn()` also starts a one-second timer that redraws the bar. Items created while a turn is live (outside a replay, `this.bulk === false`) are marked live: thoughts get `item.live`, tool cards get `item.liveTurn`. Only live items are opened automatically, so history never pops open.

**Phases.** `Transcript.setPhase(phase, label, target)` is called from the item builders:

| Phase | Set by | Bar text |
|---|---|---|
| `thinking` | `startTurn()`, `thoughtChunk()` | Thinking... |
| `tool` | `toolCall()` / `toolUpdate()` through `toolPhase()` while the call is pending or in progress | Running *tool title* |
| `waiting` | `addAsk()` (permission or elicitation) | Waiting for your approval: *title* |
| `working` | `toolPhase()` when the current tool completes or fails, or `askResolved()` | Working... |
| `writing` | `agentText()` when non-blank text arrives | Writing the reply... |
| `progress` | `ChatSession.onGooseUpdate()` for a `status_message` of type `progress` | Goose's text, e.g. compacting |

While the phase is `waiting`, tool updates do not change it. The `ask:resolved` bus event calls `Transcript.askResolved(id)`. That method moves to the next unanswered approval of the same turn if there is one. Otherwise it shows `tool` (the tool is still running) or `working` (it has already finished). `toolCall()` counts new live tool calls in `turn.tools`.

**Activity bar.** `Transcript` owns `activityEl`, a `.tr-activity-wrap` placed after the item list, so it always sits under the last message. `renderActivity()` draws a spinner (or an alert icon while waiting), the phase text, the tool-call count and the elapsed time (`fmtElapsed`). Clicking the bar scrolls `turn.target` into view. The bar is hidden when there is no turn or when `prefs.activity.statusBar` is false.

**Preferences.** `prefs.js` adds `DEFAULT_PREFS.activity` and `activityPrefs()`, which merges the stored values over the defaults and validates them. The preferences are stored server-side with the rest of `/api/me/prefs` and edited in Settings > Preferences > Chat. A change applies to items built after it, and to every item when a chat is reopened.

| Key | Values (default first) | Thinking blocks / tool cards |
|---|---|---|
| `thinking` | `auto`, `expanded`, `collapsed` | `auto`: `buildThought()` opens live thoughts, and `endTurn()` folds the thoughts of that turn (`turn.thoughts`). `expanded`: always open. `collapsed`: closed. |
| `tools` | `auto`, `detailed`, `concise` | `auto`: `buildTool()` opens a live card that is not yet complete, and `toolUpdate()` opens it on live output and folds an auto-opened card when it completes. `detailed`: always open. `concise`: never opened automatically. |
| `statusBar` | `true`, `false` | Show or hide the bar. |

A click on a Thinking summary or a tool header sets `item.userToggled`, and automatic opening and folding then leave that item alone. Thinking text is rendered with `setMarkdown()`, the same sanitised Markdown path as agent messages, inside `.thought-text.md`.

Goose sends each thinking block as one `agent_thought_chunk` once the model finishes it, so the block appears in one piece rather than word by word.

### 8.8 Other front-end modules

| Module | Notes |
|---|---|
| `composer.js` | Auto-sizing textarea (up to 360 px). Slash commands from `_goose/unstable/slash-commands/list` (cached 60 s) or the session's available commands. `@` mentions from `agent-mentions/list`. Attachments (1.25.0): every file is uploaded through `/api/fs/upload?dir=<cwd>`, which writes it to `<cwd>/Web_Uploads`, and sent as a `resource_link` `file://` URI; an image up to 8 MB is sent inline as a base64 image block as well. An upload that is refused (`read_only_folder`) attaches nothing. Enter to send (preference). Ctrl+Enter steers a running agent. Send, stop, steer and queue buttons. |
| `asks.js` | `ASK_METHODS` maps the three agent requests to `permission`, `elicitation` and `recipe_params`. Permission options are sorted (allow once, allow always, reject once, reject always). Elicitation renders a form from a restricted JSON schema. Recipe parameters open a modal. Answers use `rpc.respond`. |
| `herd.js` | Herd map keyed `profile:sessionId`. Status transitions raise browser notifications, toasts, or a WebAudio chime, depending on preferences. The page title gets an `(n)` prefix, and the favicon gets a dot (amber for needs-you, green for done). Sort order: needs_you, working, error, done, idle, offline. |
| `sessions.js` | `session/list` with `_meta {types, goose {includeLastMessageSnippet}, query}` and cursor paging. Debounced refresh merges. Sessions are grouped by working folder, using the same grouping rules as Goose Desktop. |
| `markdown.js` | marked (GFM), then DOMPurify. Forbidden tags: `style`, `form`, `input`, `button`, `textarea`, `select`, `iframe`, `object`, `embed`. The `style` attribute is forbidden. Links get `target=_blank` with `rel="noopener noreferrer nofollow"`. `javascript:` URLs are removed. Remote images are dropped (only `data:image/`, `blob:` and same-origin paths are kept). Final messages get highlight.js and copy buttons on code blocks. |
| `prefs.js` | `DEFAULT_PREFS`: `theme`, `accent`, `density`, `fontSize`, `codeTheme`, `enterToSend`, `showTimestamps`, `pinned`, `recentFolders`, `lastCwd`, `newChat {provider, model, effort, mode}`, `providerVisibility {hidden}` (spec 023; `PUT /api/me/prefs` keeps only a list of id strings), `providerGroups {groups, modelNames}` (spec 024; cleaned by `api._clean_provider_groups`), `notifications {browser, sound, events}`, `sidebar {collapsed, showArchived, includeScheduled, width}`, `herd {all}`. Since 1.18.2 a tab sends only the keys it changed (`PATCH /api/me/prefs {baseRev, set, unset, client}`, debounced 600 ms, one save in flight) and shows the server's merged answer; `removePref` is the only delete. The server broadcasts every save (`_gw/prefs`, `prefsChanged`) and a reconnect re-reads (`refreshPrefs`): a change still pending here for a key another tab changed after this tab's base is re-applied on the newer value when it was a `patchPref` sub-key edit, otherwise dropped with a notice (409 the same). Cached in `localStorage` (`gw.prefs`). `patchPref` merges nested objects with the defaults. `applyTheme` sets `data-theme`, `data-scheme`, `data-density`, `--accent` and `--fs`, and switches the highlight.js stylesheet. Nine themes. |
| `views/chat.js` | Chat header (rename, folder chip, mode/provider/model/thought-level selectors filtered by policy, context ring, extension status, run pill), scroller with stick-to-bottom, composer, queue row, and menu (fork, session extensions, tool permissions, system prompt, diagnostics, export, archive, delete). |
| `views/apps.js` | Apps gallery and `createAppBridge` (the MCP App host bridge). |
| `views/home.js` | New chat: `session/new {cwd, mcpServers: [], _meta}`, from a recipe or a deeplink. A missing provider is mapped to a setup hint. Option pickers (provider, model, thinking effort, approval mode; data from `_goose/unstable/providers/list`, `defaults/read`, `preferences/read`, filtered by policy, then by the user's Chat pickers choice (`providervis.js`), remembered in the `newChat` preference). After `session/new` and before the first `session/prompt`, `applyNewChatOptions()` sends `session/set_config_option` for `provider`, `model` and the `thought_level` option (in that order, each checked against the refreshed option list), then `session/set_mode`. These change only that session; the gateway enforces the policy on them (`policy.py`). |
| `views/herd.js` | Herd board (`_gw/herd`, `GET /api/herd` for peers). |
| `views/admin.js` | Users, teams, policy, team items, hints library, sign-in providers, settings, system, ownership, host tasks, audit, logs. |
| `views/settings.js` | Providers (incl. the Chat pickers section, spec 023), prompts, preferences, hints, tool permissions, advanced configuration, appearance, notifications, account (password, TOTP, API tokens, sign-ins). |
| Other views | `recipes`, `skills`, `schedules`, `extensions`, `folderpicker`, `login`, `sidebar` (navigation array `NAV`, session list grouped by folder, herd summary). |

---

## 9. Service worker

`static/sw.js` gives the app an offline-capable shell without ever caching user
data:

| Request | Strategy |
|---|---|
| Not same-origin, or not GET | Not handled |
| `/api/*`, `/ws` | Never handled (always network) |
| `/`, `/index.html`, `/manifest.webmanifest` | Network-first with `cache: 'no-cache'`. The cache is an offline fallback, and shell requests fall back to `/`. |
| `/static/js/*`, `/static/css/*` | Network-first, cache as fallback |
| Other `/static/*` (vendor, icons) | Cache-first |

- **Install** pre-caches the shell list on a best-effort basis and calls
  `skipWaiting()`.
- **Activate** deletes every cache whose name is not the current `VERSION`
  (`gw-shell-v26`) and claims open clients.
- **notificationclick** focuses an open window, or opens one, at
  `/#/chat/<sessionId>` or `/#/herd`.

Bump `VERSION` whenever the shell list or the vendored files change.

---

## 10. Data model

The gateway's own state lives in one SQLite database,
`<system_dir>/goose-web.db`. Goose's own state (sessions, configuration,
secrets, schedules) stays in each profile and is never copied into it.

### 10.1 Connection

- PRAGMAs: `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=NORMAL`,
  `busy_timeout=5000`.
- Autocommit mode (`isolation_level=None`), with explicit `transaction()`
  blocks where several statements must be atomic.
- One `RLock` serialises access, and the connection is shared across threads
  (`check_same_thread=False`).
- Helpers: `query`, `one`, `execute`, `execute_count`, `transaction`.

### 10.2 Tables

| Table | Purpose and notable columns |
|---|---|
| `meta` | `key`, `value`. Holds `schema_version` and `policy_model` (2 = least-privilege policies, written by the 1.5.0 migration). |
| `users` | `username` (unique, case-insensitive), `display_name`, `email`, `role` (`user`/`admin`), `auth_source` (`local`, `ldap`, `oidc`), `password_hash`, `must_change_pw`, `totp_secret`, `totp_enabled`, `totp_last_counter`, `disabled`, `profile_mode` (`isolated`/`native`), `profile_path`, `personal_hints`, `prefs` (JSON), `policy_overrides` (JSON), `has_schedules`, `failed_logins`, `locked_until`, `created_at`, `last_login_at`, `oidc_issuer`, `oidc_subject` |
| `teams` | `name` (unique, case-insensitive), `description`, `policy` (JSON: the policy keys plus `default_provider`, `default_model`, `share_folder`) |
| `team_members` | `(team_id, user_id)`, cascades on delete. Unique index `ux_team_members_user` on `user_id`: one team per user (schema version 4). `Database.set_user_team` replaces a membership. |
| `hints_docs` | Shared hints documents: `name`, `description`, `content` |
| `user_hints`, `team_hints` | Hints documents assigned to users or teams |
| `team_items` | Items provisioned into members' profiles: `kind` (`recipe`, `skill`, `extension`, `provider`), `name`, `payload` (JSON), `source`. Unique per `(team_id, kind, name)`. |
| `user_items` | Spec 038 (1.27.0): what an administrator gave ONE person: `user_id` (cascades on delete), `kind` (`provider`), `name`, `payload` (JSON: as a team provider item - `providerId`, `json`, `secretsFrom`, `secretKeys`, never a key value - plus `models`, the models allowed with it, `["*"]` = all), `source` (`<administrator>:<ref>`), `created_at`. Unique per `(user_id, kind, name)`. |
| `auth_sessions` | `token_hash` (primary key, SHA-256 of the cookie value), `user_id`, `csrf`, `created_at`, `expires_at`, `last_seen`, `ip`, `user_agent`, `method`, `remember` (1 = a "Keep me signed in" sign-in, its own lifetime; spec 037, 1.27.0) |
| `api_tokens` | `name`, `token_hash` (unique), `prefix` (first 10 characters, for display), `created_at`, `last_used`, `expires_at` |
| `audit` | `ts`, `user_id`, `username`, `ip`, `action`, `target`, `detail` (JSON), `ok`. Indexed on `ts`. |
| `settings` | `key`, `value` (JSON): `auth`, `brand`, `default_team_id`, `session_hours`, `remember_hours`, `idle_minutes`, `allow_self_totp`, `require_totp_admins`, `peers`, `native_root` |
| `oidc_states` | `state`, `verifier`, `nonce`, `created_at` (10-minute login handshakes) |
| `ip_blocks` | `ip` (address key: IPv4 or IPv6 /64), `failures` (JSON list of timestamps of the current run), `last_username`, `blocked_at` (0 = not blocked), `blocked_until` (0 = until unblocked), `updated_at` (schema version 3) |
| `chat_state` | Per-chat live state the hub keeps for each profile (spec 019, schema version 6): `(profile, session_id, kind)` primary key, `data` (JSON), `updated_at`. `kind = 'queue'`: the composer queue; `kind = 'mark'`: the herd status not yet seen (`working`, `needs_you`, `done`, `error` with title, folder, last text). Written on queue changes and status changes only; read when the profile's `Upstream` is created (`Upstream.restore_state`). Rows are deleted when the queue empties, the status becomes idle (`_gw/seen`), the chat is deleted, or the user is deleted; marks older than 30 days are dropped. |

| `uploads` | Spec 039: files uploaded through Goose Web. `id` (SHA-256 of the id the browser holds), `user_id`, `username`, `profile` (whose chats it belongs to), `session_id` (the chat named at the start), `dir` (`<chat folder>\Web_Uploads` as written) and `real_dir` (resolved at the start), `name`, `partial` (the hidden partial file while `open`), `path` (the final file), `size` (declared), `received`, `mime`, `state` (`open`, `done`, `aborted`, `abandoned`, `deleted`, `gone`, `kept`), `file_id` (volume:file index of the file written), `note`, `created_at`, `updated_at`, `completed_at`. Ended rows are dropped after 30 days; `done` rows stay for retention. Spec 041 adds `target` (`chat`: an attachment in `Web_Uploads`; `folder`: uploaded on the Files page into the folder itself - in no chat, never deleted by retention) and `sha256` (of a `folder` upload, computed while it arrived). A `folder` row's `path` follows the file when it is renamed, moved, recycled or restored on the Files page (a chat attachment's does not: retention must not find it at its new place). |
| `upload_links` | Spec 040: `(upload_id, session_id)` primary key, `profile`, `linked_at` - the chats a file belongs to (set at completion, by New chat after `session/new`, copied to a fork or branch). |
| `chat_access` | Spec 040: `(profile, session_id)` primary key, `last_access` - when Goose Web last saw the chat used (at most one write a minute per chat). |
| `file_hashes` | Spec 041: `path` (normcase'd absolute path, primary key), `size`, `mtime`, `mtime_ns`, `sha256`, `at` - SHA-256 computed on the Files page; given only while the file has exactly that size and modification time (`mtime_ns`); follows renames and moves; rows older than a year are dropped by the maintenance loop. |
| `file_recycle` | Spec 041: `id` (20 hex characters), `location` (the location's top folder), `original_path`, `recycle_path` (`<location>\.goose-web-recycle\<id>\<name>`), `name`, `is_dir`, `size`, `sha256`, `deleted_by`, `deleted_at`, `tries` / `last_try` (failed purges: retried an hour later, after the others) - items deleted on the Files page until they are restored or purged after `files.recycle_days`. |

**JSON columns.** `prefs`, `policy_overrides`, `policy`, `payload`, `detail` and
`value` are decoded automatically in `_row()`, so callers always get Python
objects.

**Guards.**

- `create_user` rejects the reserved names `appdata`, `workspace`, `_system`,
  `_deleted`, `_teams`, `library`, `backups` and `logs`, because user names become
  folder names under `<profiles_root>`.
- Dynamic user updates check column names against `PRAGMA table_info`
  (`_check_user_columns`). Link-table updates use a fixed allow-list
  (`_LINK_TABLES`).

### 10.3 Schema version and migrations

`SCHEMA_VERSION = 6` (6: the `chat_state` table, 1.15.0; 5: the `guard_rulesets` table and its seeded defaults, 1.14.0; 3: the `ip_blocks` table, 1.3.0; 4: one team per user and
least-privilege policies, 1.5.0). Column migrations are additive and
idempotent:

```python
MIGRATIONS = [
    ("users", "totp_last_counter INTEGER"),
    ("users", "oidc_issuer TEXT"),
    ("users", "oidc_subject TEXT"),
]
POST_MIGRATION_SQL = [
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_oidc "
    "ON users(oidc_issuer, oidc_subject) WHERE oidc_subject IS NOT NULL",
]
```

On open:

1. `CREATE TABLE IF NOT EXISTS` runs for every table.
2. Each migration column is added if it is missing.
3. The post-migration SQL runs.
4. `_migrate_policy_model` runs (one-shot, see below).
5. `meta.schema_version` is raised if it is lower than `SCHEMA_VERSION`.

Columns are never dropped or renamed, so an older gateway can still open a
newer database. To change the schema, append to `MIGRATIONS` and bump
`SCHEMA_VERSION`.

1.27.0 added the column `auth_sessions.remember` (`INTEGER DEFAULT 0`, through
`MIGRATIONS`; rows from before count as normal sign-ins) and the table
`user_items` (`CREATE TABLE IF NOT EXISTS`). Both are created on every open,
whatever `meta.schema_version` says.

Spec 041 (1.28.0) adds the columns `uploads.target` (`TEXT NOT NULL DEFAULT
'chat'`) and `uploads.sha256` (`TEXT NOT NULL DEFAULT ''`) through `MIGRATIONS`
(rows from before are chat attachments) and the tables `file_hashes` and
`file_recycle`, the same way. The one-time switch-on of the two Files switches
for existing teams is not a schema migration: it runs at the gateway's start
(`policy.apply_files_switches`, settings key `files_switches_applied`).

**Policy model migration** (`_migrate_policy_model`, `POLICY_MODEL = 2`). It
runs in one transaction when `meta.policy_model` is missing or lower than 2,
so existing teams keep their 1.4 behaviour under the new least-privilege
rules:

- each team policy is laid over `LEGACY_DEFAULT_POLICY` (the 1.4 defaults),
  and its empty `allowed_modes`, `allowed_providers` and `allowed_models`
  (which meant unrestricted) become `["*"]`;
- the same three lists become `["*"]` where they are empty in a user's
  `policy_overrides`;
- a user in several teams keeps the lowest team id; every dropped membership
  is audited as `team.migrate.membership`;
- the unique index `ux_team_members_user` is created and `meta.policy_model`
  is set to 2.

New databases run it too (there is nothing to convert) and only get the
index.

### 10.4 Audit retention

Retention is `logs.audit_days` (default 365), applied by the maintenance loop (`logjanitor.prune_audit`, at start-up
and every `logs.check_minutes`). Since 1.20.0 opening the database purges nothing: the fixed 365 days at every open
deleted rows a longer `logs.audit_days` was meant to keep. Before 1.20.0 `purge_audit()` deleted older rows each time the
database is opened. Admins read the log through
`GET /api/admin/audit?before=&user=&action=&limit=` (at most 500 rows per page).

### 10.5 Chat and attachment retention (`retention.py`, spec 040)

A chat and the files uploaded to it are deleted after `retention_days` (Admin > Settings, over
`retention.chat_days`, default 180; 0 = never) without use.

- **Last use** = max(Goose's `updated_at` / `created_at` of the session in the profile's `sessions.db`, read
  read-only like `elsewhere.read_activity`; Goose bumps `updated_at` when a chat is opened, in Desktop and the CLI
  too) and `chat_access.last_access`. The latter is written from the hub's audit hook
  (`app.make_audit_handler` -> `retention.note_activity`): `chat.open`, `chat.prompt`, `chat.cancel`, `chat.fork`,
  `chat.mode`, `chat.steer` (session id in `target`, `detail.profile`) and audited `acp.*` calls with
  `detail.sessionId`; throttled to one write a minute per chat, ids checked (`^[A-Za-z0-9_.:-]{1,128}$`); rows
  of chats Goose no longer has are removed by the sweep. `chat.new` has no id yet: Goose's own time and the
  link call that follows cover a new chat. `hub.py` is not involved beyond the existing hook.
- **Files of a chat**: `uploads` rows in state `done` joined through `upload_links`. Rows older than the account
  (a deleted account of the same name) are ignored.
- **Sweep** (`maybe_sweep` from the maintenance loop: retention on, an administrator confirmed the period
  (`retention.confirm` sets `retention_armed_at` when the period is saved in Admin > Settings; never by itself, M-3),
  a day (`FIRST_RUN_DELAY`) after that, an hour after `retention_last.at`, one at a time): enabled users grouped by
  Goose profile folder; per profile the
  top-level sessions of type `user`, `scheduled` or `acp` whose last use is older than the period, oldest first, at
  most `CHATS_PER_SWEEP` (200) in total. Right before each: `sessions_in_use(hub, key)` (running, `loading` / `abandoned`,
  queue, steers, prompts, a tab's `watch`, asks, pending requests naming it), `hub.elsewhere_running`, and the
  scheduler jobs of `hub.busy_report()` (asked once). Deletion: `ctx.upstream_for(user).request("session/delete")`
  (starts the worker if needed; the hub's `_post_response` drops the chat's state), then its `sub_agent` sessions,
  then its files (`file_problem`: parent folder `Web_Uploads` as written and resolved, `path_ok(owner, write=True)`,
  a regular file and no link, the recorded `file_id`, no link to a chat that is kept). A failed `session/delete`
  (unless the session is gone from `sessions.db`) stops that profile for this sweep; files go only after their chat.
  Then files with no link to an existing chat whose upload is older than the period. A `sessions.db` that cannot
  be read skips the profile; a missing one allows only files linked to no chat. Audit: `retention.chat_deleted`,
  `retention.files_deleted`, `retention.run`; summary in `retention_last`.
- **Admin API**: `GET /api/admin/retention`, `GET /api/admin/retention/preview?days=` (the same code with
  `dry_run`, no cap), `POST /api/admin/retention/run` (409 while one runs).

---

## 11. Profiles on disk

### 11.1 Roots

| Path | Contents |
|---|---|
| `<profiles_root>` | `paths.profiles_root`. One folder per isolated user. |
| `<system_dir>` | `paths.system_dir`, default `<profiles_root>/_system`: the database, `logs/`, `library/`, `backups/`, and (by default) `config.yaml`. |
| `<profiles_root>/_deleted/<name>-<timestamp>` | Archived profiles of deleted users, unless the profile was purged. |
| `<profiles_root>/_teams/<team id>` | A team's shared folder (`Profiles.team_folder`), unless the team sets an absolute `share_folder`. Created by `ensure_team_folder`; kept when the team is deleted. |
| `<profiles_root>/appdata` | Fresh native Goose root created by `init --native-root fresh` (contains `config/`, `data/`, `state/`). |

### 11.2 Isolated profile layout

The worker runs with `GOOSE_PATH_ROOT=<profiles_root>/<username>`:

```
<profiles_root>/alice/
  config/
    config.yaml          provider, model, mode, extensions
    secrets.yaml         API keys (keyring disabled)
    .goose-web-hints.md  composed hints, the only context file Goose loads
    custom_providers/    provider definitions provisioned from teams
    recipes/             the user's own recipes
    skills/              user skills and team skills (marked .goose-web-managed)
    agents/              skill bridges <skill>.md (1.18.3), so Summon's load(<skill>) works
  data/
    sessions/sessions.db Goose session database (watched by the hub)
    schedule.json        Goose schedules
    logs/
  state/
  workspace/             default chat folder
  .goose-web/managed.json  record of what the gateway provisioned
```

### 11.3 Provisioning (`Profiles.provision`)

Provisioning runs on first login, on admin request
(`POST /api/admin/users/{id}/provision`), and whenever teams, team items, hints
or memberships change (`_reprovision`).

1. It creates the layout.
2. **First time only:** it copies the base extensions (`todo`, `skills`,
   `apps`, `chatrecall`, `summarize`, `extensionmanager`, `analyze`, `memory`,
   `summon`, `tom`) from the native admin configuration, if they are
   platform or built-in extensions. It sets `GOOSE_MODE` to `approve`.
   Shell-capable extensions (`developer`, `computercontroller`,
   `code_execution`, `orchestrator`) stay disabled unless the policy has
   `allow_shell`.
3. **Team items, and the person's own (spec 038, 1.27.0).** `useritems.merge`
   adds the providers given to this person alone (`user_items`) to the team's
   items, one per kind and name, the person's row winning. They are written
   like the team's, so only that person's profile gets the provider file and
   its key, and the manifest removes both when the row goes. The policy used
   here is `effective_policy(user, teams, grants=useritems.grants(...))`.
   - **Extensions.** Shell or stdio extensions are disabled without
     `allow_shell`. `secretsFrom` copies the named environment secrets from
     the source profile.
   - **Providers.** Written to `custom_providers/<id>.json`, plus their
     secrets.
   - **Skills.** Written as files under `skills/<name>/` with a
     `.goose-web-managed` marker. Skill folders the user owns are never
     overwritten. Entries with `..` or absolute paths are skipped.
   - **Skill bridges (1.18.3).** After every provisioning (so before every
     worker start) each `skills/<dir>/SKILL.md` of the profile, team or the
     user's own, gets `config/agents/<name>.md` with the same text and a
     `<!-- skill-bridge: managed by Goose Web` marker. Goose 1.57's Summon
     `load(source=...)` resolves only recipes and agents (it reads
     `<config_dir>/agents`), and in Code Mode `load_skill` is reachable only
     inside `execute_javascript`, so without a bridge a chat's first
     `load("<skill>")` failed. Unmarked agent files are never written or
     deleted; bridges of removed skills are deleted. Nothing is read or written
     through a junction or link, and a hard-linked or oversized SKILL.md is
     skipped. A bridge error is logged and never blocks the worker start, and
     bridges are not in the change list (no restart: Summon re-reads sources on
     each call). Native profiles are not touched.
   - **Recipes.** Not copied. They stay in
     `<system_dir>/library/teams/<team_id>/recipes/` and are exposed through
     `GOOSE_RECIPE_PATH`.
4. Managed items that are no longer assigned are removed. Only items the
   gateway created are touched.
5. It creates the team folder (`ensure_team_folder`).
6. **Team default model.** If the team's `default_provider` (and
   `default_model`) are allowed, they are written on first provisioning,
   when the profile has no provider, or when the team default changed and
   the profile still used the previous one (stored as `teamDefault` in the
   manifest). A provider that is not allowed is reset to the team default
   or the first explicitly allowed provider; a model that is not allowed is
   reset to the default model or removed; a mode that is not allowed becomes
   `approve` if allowed, otherwise the first allowed mode.
7. It writes `config.yaml`, `secrets.yaml`, `config/.goose-web-hints.md` and the manifest
   atomically: a temporary file followed by `os.replace`, with LF line endings.

If provisioning changes anything while the worker is running,
`restart_pending` is set and the worker restarts once it has no running
sessions.

It also removes the `config/.goosehints` that 1.4 composed, if the file
starts with the Goose Web header (`_drop_legacy_hints`).

**Hints composition** (`hint_sections`, `compose_hints`). The file lists its
parts from lowest to highest precedence: the header and a precedence note
(a managed native `.goosehints` has no header and starts with the note, see
11.4), the personal hints (only for admins or when the policy has `hints_edit`;
otherwise `personalDropped` is reported), the documents assigned to the user
(minus any that are also team documents), and the team's documents last
under `Team: <name> (final: these take precedence)`. `write_hints` rewrites
only this file, which is safe while Goose runs. Non-admins cannot create a
file or folder named `AGENTS.md`, `.goosehints` or `.goose-web-hints.md`
through the file endpoints (`api._refuse_hint_name`, `HINT_FILE_NAMES`).

### 11.4 Native profile

The user with `profile_mode = native`, normally the first admin, uses the
operating-system user's own Goose root, so the web UI and Goose Desktop share
sessions and configuration. The gateway **never provisions** a native profile.
The one exception is that an admin saving their own hints through the web UI
writes `.goosehints`. The previous file is first backed up to
`<system_dir>/backups/native-hints/.goosehints.<timestamp>`. A native profile
must belong to an admin. Its worker gets no `CONTEXT_FILE_NAMES`, so Goose
loads `AGENTS.md` and `.goosehints` as usual.

With managed native hints (setting `native_hints_owner`, ADMINISTRATION 10.1)
`write_hints` also writes the owner's composed hints into that `.goosehints`,
only when the text changed and after the same backup. Since 1.28.2 (spec 042)
that text has no header: Goose hands the file to the model in every session
on the account, so it starts with the precedence note
(`NATIVE_HINTS_START`), and the UI says that the file is managed. The
lifespan calls `Profiles.refresh_native_hints` once, before the workers
start (`app._refresh_native_hints`: one log line, any error only a warning),
so a file an earlier version wrote with its header is rewritten without a
manual step. `written_by_goose_web` recognises both starts (the header of
1.7.0 - 1.28.1, kept as `LEGACY_NATIVE_HINTS_HEADER`, and the note) for
`native-hints enable --adopt` and its "replaced, not adopted" warning.

### 11.5 Library and export

`Profiles.library(user, kind)` lists recipes, skills, extensions and providers
in a profile. Admins use it to promote an item into a team.
`export_item` copies the item:

- skills are limited to 2 MB;
- secrets are never copied, only referenced through `secretsFrom`, and are
  resolved at provisioning time.

---

## 12. Security layers

`docs/SECURITY-ASSESSMENT.md` contains the threat model and findings. Finding
ids (`GW-nn`, `NEW-nn`) appear in code comments and test names. This section
lists the mechanisms.

| Layer | Mechanism | Code |
|---|---|---|
| Network exposure | Binds `127.0.0.1` by default. Workers are always loopback with a secret. | `config.py`, `workers.py` |
| Host header | `HostGuard` allow-list | `app.py` |
| Response headers | CSP, frame denial, nosniff, COOP/CORP, HSTS, `no-store` on API | `app.py` |
| Authentication | Local, LDAP, OIDC, TOTP, lockout, rate limits | `auth.py`, `security.py` |
| Sessions | HttpOnly SameSite=Strict cookie, hashed at rest, fixed expiry | `auth.py`, `api.py` |
| CSRF and origin | `X-CSRF-Token` plus `Origin` check, WebSocket origin check | `context.py`, `app.py` |
| Authorisation | Roles, effective policy, default-deny ACP firewall | `policy.py`, `hub.py`, `api.py` |
| File system | Roots and containment checks, safe uploads, sandboxed downloads | `policy.py`, `api.py` |
| Untrusted content | DOMPurify, sandboxed MCP App frames with their own CSP, restricted app bridge | `markdown.js`, `api.py`, `views/apps.js` |
| Outbound requests | Webhook SSRF guard | `app.py` |
| Process privilege | Refuses elevated operation, Windows de-elevation | `winsec.py` |
| Supply chain | Hash-locked dependencies, vendored JS checksums, SHA-pinned actions | `requirements.lock`, `static/vendor/SHA256SUMS`, `.github/` |
| Accountability | Audit log of sign-ins, admin actions, denied and sensitive ACP calls | `db.py`, `hub.py`, `api.py` |

### 12.1 Passwords, lockout and rate limits

- **Hashing.** scrypt with `N=2^15, r=8, p=1`, a 32-byte key and a 16-byte
  salt, stored as `scrypt$N$r$p$salt$hash`. Hashes are upgraded on login when
  the parameters change (`needs_rehash`). Unknown users are verified against a
  dummy hash, so response timing does not reveal which accounts exist.
- **Password rules** (`password_problems`, version 1.3.0). Minimum length
  `max(auth.min_password_length, PASSWORD_MIN_LENGTH)` = 12 by default; a
  lower-case letter, an upper-case letter, a digit and a symbol; must not
  contain the username (3+ characters); not a common password and not a common
  word once leading/trailing digits and symbols are stripped and leet swaps
  undone (`_common_base`); no character 4 times in a row (case-insensitive).
  `temp_password()` and `generate_admin_password()` loop until they comply.
  At a successful local sign-in, a password that fails the rules sets
  `must_change_pw` (audit `auth.password.weak`). Passwords set by an admin
  (create, PATCH, reset) always set `must_change_pw`.
- **Rate limits.**
  - 40 attempts per 300 s per IP and 10 per 300 s per IP and user, returning
    `429`.
  - `auth.lockout_threshold` (8) failures lock the account for
    `auth.lockout_minutes` (15), returning `423`.
  - The sliding-window `RateLimiter` holds at most 50,000 keys.
  - **Address block** (`ipblock.py`). Failed sign-ins (wrong password,
    unknown user, disabled, local sign-in off, locked, wrong TOTP) append a
    timestamp to the address's row in `ip_blocks` (`AuthService._fail`);
    timestamps older than `auth.ip_block_window_days` (30) are dropped and
    at most `auth.ip_block_threshold` (10) kept. When that many remain, the
    row gets `blocked_at` and `blocked_until` (`ip_block_days`, 30; 0 = no
    expiry), the response becomes `403 ip_blocked` and `auth.ip.blocked` is
    audited. A successful sign-in deletes the row (failures must be
    consecutive). Trusted proxies and `auth.ip_block_exempt` are never
    counted. IPv6 is keyed by /64, IPv4-mapped IPv6 by the IPv4 address.
- **Initial admin password.** `init` generates a random 20-character password
  (or accepts one from `--password-file` or stdin) and prints it once.

### 12.2 Sessions and cookies

- **Login.** `POST /api/auth/login` checks `Origin` and creates a session.
- **Token storage.** The cookie value is a random token. Only its SHA-256 is
  stored (`auth_sessions.token_hash`). The session also has a random CSRF
  token, returned to the SPA in the login and `/api/me` responses.
- **Cookie.** `__Host-gw` when `public_url` is `https`, otherwise `gw`. It is
  `HttpOnly`, `SameSite=Strict`, `Secure` on https, and `Path=/`. It is
  a session cookie (no `Max-Age`), except for a "Keep me signed in" sign-in
  (spec 037, 1.27.0): `remember: true` in the login body, while
  `remember_hours` is not 0, gives `Max-Age`/`Expires` = `remember_hours`
  and marks the row `auth_sessions.remember = 1`. Single sign-on sign-ins
  are never kept.
- **Lifetime.** `session_hours`, 1 to 8 (`auth.SESSION_HOURS_MAX`; default 8);
  a kept sign-in `remember_hours`, 0 to 24 (`auth.REMEMBER_HOURS_MAX`;
  default 24; 0 = off), with its database setting likewise. The
  `session_hours` database setting overrides the configuration. Expiry is
  fixed, not sliding. `clamp_sessions` cuts stored sign-ins to the lifetime of
  their kind at start-up and when an administrator lowers either (with
  `remember_hours` 0 the kept ones are deleted). `last_seen` is updated at most
  once a minute - by requests and by the 30-second re-check of an open socket
  (`session_alive`). With `idle_minutes` (off by default) a sign-in whose
  `last_seen` is older than that is deleted when it is next presented.
- **Revocation.**
  - A password change revokes all other sessions and all API tokens.
  - An admin password reset, disabling the account, or `python -m goose_web
    user reset` revokes all sessions and API tokens.
  - Users can list and end their own sign-ins (`/api/me/logins`).

### 12.3 API tokens

- **Format.** `gwt_` followed by a random token. Only the SHA-256 is stored,
  and the first 10 characters are kept for display.
- **Usage.** Accepted only in an `Authorization: Bearer` header, on REST and
  on `/ws` (where no `Origin` may be present).
- **Expiry.** Optional. `last_used` is updated at most every 5 minutes.
- **Restrictions.** Tokens of users who are disabled or must change their
  password are rejected. A token cannot be used to create another token.

### 12.4 TOTP

- RFC 6238: SHA-1, 6 digits, 30 s steps, a window of plus or minus one step,
  and constant work per check.
- **Replay protection.** Each accepted step is claimed with a conditional
  `UPDATE ... SET totp_last_counter = ? WHERE totp_last_counter < ?`, so a
  code (including the enrolment code) can be used only once.
- **Lockout.** A wrong or replayed code counts toward the same lockout as a
  wrong password. A missing code (the `totp_required` response) does not.
- **Settings.**
  - `allow_self_totp` lets non-admins enrol.
  - `require_totp_admins` forces admins to enrol, and the SPA reports
    `totpEnrolmentRequired`. An admin can only turn it on after enrolling
    themselves (`409 totp_needed_first`).
- **Admin reset (lost authenticator).** `api.admin_user_reset_totp`
  (`POST /api/admin/users/{id}/reset-totp`) and the CLI `user reset-totp`
  clear `totp_enabled`, `totp_secret`, `totp_last_counter`, the failure
  counter and the lock, delete the user's sessions and API tokens, and audit
  `user.totp.reset`. It is refused for the caller's own account (`400 self`),
  so a stolen admin session cannot drop its owner's second factor without the
  password (self-disable checks it).

### 12.5 External identity

**LDAP / Active Directory** (`ldap3`):

- service bind, then search with escaped filters, then user bind;
- the admin role comes from `adminGroupDn` membership, and the team from
  `groupTeamMap`: the mapped team replaces the previous one, and when
  several groups match the first wins (audited as `user.team.directory`);
  OIDC team claims follow the same rule (`_upsert_external`);
- users are created automatically as isolated profiles;
- plain `ldap://` without StartTLS is refused at save time and at login
  (`503 ldap_insecure`) unless `allowInsecure` is set.

**OIDC:**

- authorization code flow with PKCE S256 and discovery cached for one hour;
- it requires `server.public_url`, because the redirect URI is
  `<public_url>/api/auth/oidc/<id>/callback`;
- the ID token's `iss`, `aud`, `exp` and `nonce` are validated (the token comes
  directly from the token endpoint over TLS);
- accounts are bound by `(issuer, subject)`. An existing local or LDAP user
  cannot be taken over by an OIDC login with the same name (`409
  oidc_conflict`).

**Admin protection.** A native admin is never demoted by an external
sign-in.

### 12.6 Policy enforcement

**Building the policy** (`effective_policy`, spec 009 "least privilege"):

- Admins get `ADMIN_POLICY` (everything, `"*"` lists, no limits).
- Everyone else starts from `DEFAULT_POLICY`: every switch off, every list
  empty, `max_concurrent_runs` 3. An empty `allowed_modes`,
  `allowed_providers` or `allowed_models` allows nothing; `"*"` (`ANY`)
  allows every value (`allows`).
- A user without a team gets `no_team` and stays at the base.
- A user's one team (`teams[0]`; the database allows only one) is laid over
  the base: switches, lists, `max_concurrent_runs`, `default_provider`,
  `default_model`, plus `team: {id, name}`. `Ctx.policy_for` adds
  `team_folder`.
- The user's `policy_overrides` are applied next.
- Then the providers given to this person alone (spec 038, `grants`,
  `add_user_grants`): each joins `allowed_providers` unless that is `"*"`,
  and `granted_models` (`{provider: [models]}`) keeps the models given with
  it. `model_allowed(policy, model, provider)` allows a model of
  `allowed_models` with any provider, and one of `granted_models[provider]`
  with that provider only. The prompt check (`check_session_choice`),
  `defaults/save`, recipe settings and provisioning pass the provider;
  `set_config_option` and `config/upsert` of a model cannot know it and
  accept a given model for its providers (the prompt holds the pair).
  `chat_block` counts given models as models; the browser filters its
  pickers the same way (`store.allowedValue(listKey, value, provider)`).
- `chat_blocked` is the reason text from `chat_block` when the user has no
  team or the team allows no providers, models or modes, otherwise empty.

| Permission | New team | Allows |
|---|---|---|
| `recipes_edit` | off | Saving and deleting recipes, recipe sources |
| `skills_edit` | off | Skill, agent and project sources |
| `extensions_edit` | off | Adding, removing and configuring extensions |
| `providers_edit` | off | Provider configuration, custom providers, secrets |
| `schedules` | off | Creating and changing schedules |
| `apps` | off | Importing and deleting apps, `tools/call` from apps |
| `prompts_edit` | off | Editing system prompt templates |
| `hints_edit` | on (1.27.0; off before) | Personal hints (included in the composed hints only when on) |
| `tools_permissions` | off | Per-tool permission settings |
| `config_edit` | off | Writing Goose configuration keys (never `CONTEXT_FILE_NAMES`) |
| `allow_shell` | off | Shell-capable extensions (`developer`, `computercontroller`, `code_execution`, `orchestrator`), stdio extensions, inline `mcpServers` |
| `notify_webhook` | off | Personal webhook notifications |
| `allowed_modes`, `allowed_providers`, `allowed_models` | `[]` (none) | Allow-lists for session mode and model selection; `["*"]` = any |
| `allowed_roots` | `[]` | Extra absolute folders beyond the workspace and the team folder (no `"*"`): read and write |
| `read_roots` | `[]` | Extra absolute folders the members may only read (1.25.0) |
| `provider_groups` | not set | Provider aliases for the members' chat pickers (1.25.0; a display rule) |
| `max_concurrent_runs` | 3 | Running sessions per user (0 = unlimited) |

`team_warnings(policy, hints, members)` returns the Experience page warnings
(`err`: a chat list is empty; `warn`: default not allowed, Shell on, raw
config on, members can add providers; `info`: no default model, no team
hints, personal hints allowed, no members).

**Firewall** (`check`). Any ACP method that is not in `ALWAYS`, in
`SOURCE_METHODS` (checked by source type), in the readable configuration keys
(`GOOSE_PROVIDER`, `GOOSE_MODEL`, `GOOSE_MODE`, `GOOSE_THINKING_EFFORT`,
`GOOSE_MAX_TURNS`), or in `BY_PERMISSION` for a permission the user holds is
denied with "method not available to your account". Extra argument checks:

- enabling, adding or calling a shell extension needs `allow_shell`;
- `session/new`, `session/fork` and `session/prompt` are refused while
  `chat_block` returns a reason (no team, or an empty chat list);
- `session/prompt` is refused when the chat's current provider, model or
  mode is no longer allowed (`check_session_choice`, called by the hub with
  the cached `session/load` / `session/new` result);
- `session/set_mode` and `session/set_config_option` (`provider`, `model`,
  `mode`) are checked against the lists;
- `config/upsert` of `GOOSE_PROVIDER`, `GOOSE_MODEL` and `GOOSE_MODE` is
  checked against the matching list, and `defaults/save` against
  `allowed_providers` and `allowed_models`;
- `config/upsert` and `config/remove` of `CONTEXT_FILE_NAMES`
  (`MANAGED_CONFIG_KEYS`) are refused for every non-admin;
- project directories for sources must be inside the roots.

**Path checks** (`path_allowed(path, roots)`):

- The path must be absolute, non-empty and contain no NUL.
- A path longer than `MAX_PATH_CHARS` (4,096) or with more than `MAX_PATH_PARTS` (128) separators
  (`path_too_long`) is refused before anything resolves it: `_real` gives None, `path_allowed` False,
  `has_agents_component` and `project_plugins` fail closed, `api._check_path` answers `400 bad_path`
  (1.28.0; `realpath` walks a long missing path part by part, on the event loop).
- It must be inside a root both lexically (`normpath`/`abspath`) and after
  resolving symlinks and junctions (`realpath`).
- Comparison is case-insensitive on Windows.
- A user's roots are `[workspace, team folder, *allowed_roots, *read_roots]`
  (`user_roots`); what may be written is `user_write_roots`. Read-only wins
  (`_split_roots`): a team folder or extra folder that is, or contains, a
  read-only folder is itself only read. The file API writes (`fs/mkdir`,
  `fs/upload`) only inside the writable roots, checked on the resolved path;
  the sandbox gets `modify` for the writable roots and `read` for the others.
  Admins may use any absolute path.

The REST file endpoints (`/api/fs/*`) use the same check through
`Ctx.path_ok`.

### 12.7 Uploads and downloads

**Uploads** (`POST /api/fs/upload?dir=`):

- the directory must pass the path check;
- non-admins cannot upload a file named `AGENTS.md`, `.goosehints` or
  `.goose-web-hints.md` (`403 hint_file_refused`);
- size is limited to `server.max_upload_mb` (25), or the administrator's lower
  upload limit (spec 039: `uploads.single_request_mb`; a higher one is for the
  chunked upload only - this body is spooled to the temp folder), checked
  against `Content-Length` first and again while streaming in 1 MB chunks;
- at most 20 files and 20 fields per request.

`safe_upload_name` sanitises file names:

- removes any path part and characters that are unsafe on Windows;
- trims trailing dots and spaces;
- limits the name to 180 characters and 200 bytes;
- prefixes Windows device names with `_`;
- falls back to `upload.bin`.

Files are created exclusively (`open(..., 'xb')`). An existing file is never
overwritten. A collision becomes `name (2).ext`, up to 1000 attempts. Uploads
are audited.

**Chunked uploads** (`uploads.py`, spec 039; the message box uses them):

- `POST /api/fs/uploads {dir, name, size, mime?, session?, profile?}`: the checks above on the resolved
  `<dir>\Web_Uploads`, the declared size against the limit (`max_upload_mb` setting over `server.max_upload_mb`,
  1..5120), at most 20 unfinished uploads per person (idle ones beyond 24 h do not count), free disk space >=
  size + what other open uploads on that drive still need + 1 GiB (`507 disk_full`). Then `mkdir`, the folder
  checked again, and a partial file created with `O_CREAT|O_EXCL` and a random name
  (`.goose-web-upload-<hex>.partial`, hidden on Windows); its volume:file index is stored, and it must be the file
  in the folder resolved at the start (else removed, `403`). The id (32 random bytes) is returned; the row stores
  its SHA-256. `profile` is honoured for administrators only (a member's chat they work in).
- `PUT /api/fs/uploads/{id}?offset=N`: only the owner (others get 404); `offset` must equal `received`; at most
  `MAX_CHUNK_BYTES` (32 MiB, also `app.BodyLimit` for this route) and never past the declared size; 4 pieces per
  person at once, one per upload. The folder is checked again; the partial file is opened only if `lstat` shows a
  regular file and `fstat` of the opened handle has the stored identity; a longer file is cut back, a shorter one
  ends the upload. The body is written while it arrives (at most 1 MiB gathered, writes in a thread), `fsync`,
  then `received` stored - a piece is all or nothing (cut back on any error, a disconnect, or 120 s without a byte:
  `408`; the page stops a piece itself after 90 s without progress and tries again). At the last byte:
  checked again, renamed without replacing (`MoveFileEx` without replace; `link`+`unlink` elsewhere) to
  `name`, `name (1).ext`, ...; afterwards it must still be the same file in the same resolved folder (else deleted,
  `409 upload_moved`, audited); hidden attribute removed, row `done`, link to `session_id`, audit `fs.upload`
  `{files: [name], size, chunked: true}`.
- `GET /api/fs/uploads/{id}` -> `{received, size, state, done, file?}` (resume); `DELETE` -> abort (the partial
  file is deleted at once, or by the piece being received); `GET /api/fs/uploads` -> the limits;
  `POST /api/fs/uploads/link {session, ids?, from?, profile?}` (spec 040).
- `uploads.cleanup` (maintenance loop): `open` rows idle 24 h -> partial file deleted (only if still ours),
  `abandoned`; ended rows dropped after 30 days. `fs_upload` records its files too (`record_saved`, `id` in its
  answer); its limit never exceeds `server.max_upload_mb`.

**Downloads** (`/api/fs/download`):

- served as `application/octet-stream` with `Content-Disposition: attachment`;
- `Content-Security-Policy: sandbox; default-src 'none'` and `no-store`, so a
  downloaded HTML file can never run in the gateway's origin.

`/api/fs/read` returns at most 1 MB of text with a `truncated` flag. Since spec 041 both need the Files permission
and are audited (`files.download`, `files.read`).

**The Files page** (`files.py`, spec 041; routes in [API.md](API.md#files-spec-041)):

- **Permission.** `policy.files_allowed` / `files_manage_allowed`: administrators always; members by the team
  switches `files` and `files_manage` (in `BOOL_KEYS`, so per-person overrides apply; `NEW_TEAM_POLICY` turns both
  on for new teams; `policy.apply_files_switches` turns them on once for the teams that existed, at the gateway's
  start, setting `files_switches_applied`, each change audited `team.update` by the system). `files.gate` raises
  `403 files_off`. The folder picker (`/api/fs/roots|list|mkdir`) does not need it.
- **Locations.** Members: `Ctx.roots_for` (workspace, team folder, extra folders, read-only folders) with their
  access; administrators: workspace and drives like `/api/fs/roots`. For protection and the recycle folder the
  "tops" (`_tops`) are, for everyone (assessment 2026-11-25 F-3), the person's locations, every team's folder and
  extra folders (read and write), every person's workspace and extra folders, the system folder and the profiles
  root - compared as written and resolved; a member's are only compared, never shown. What is deleted inside a top
  lands in the recycle folder of the deepest one (the one its team or person sees), and none of them - nor a folder
  holding one - can be renamed, moved or deleted from the Files page.
- **Paths.** Every path through `api._check_path` (read, or write for anything that changes something) - the path
  as written and resolved must lie in the person's (writable) folders. `_check_path` also answers `404` for anything
  with a `.goose-web-recycle` component (as written or resolved), so the recycle folder is reached by no route but
  restore; `fs_list` and the Files listing leave it out. New names: `safe_upload_name` after removing `:`
  (it also drops Unicode format characters, category Cf); `_refuse_hint_name` (hints files and `.gooseignore`) /
  `_refuse_agents_dir` (`policy.has_agent_config_component`: `.agents`, `.goose`, `.claude`) for members on the new
  name, and on the source of a rename, move or delete - its name as written and expanded from an 8.3 short name
  (`_long_name`); for members also no folder holding a hints file or an `.agents` folder (`_holds_protected`, a
  bounded walk in a thread). A top folder, or a folder holding one, is never renamed, moved or deleted.
- **Changes never replace anything, and hold what they change** (assessment 2026-11-25 F-1, F-2, F-10). `_pin`
  takes, right after the checks, the item's identity (volume:file index) and both folders resolved, each checked
  once more. `_move_item` (in Files' own threads) then opens the item (`CreateFileW`: the link itself, delete
  access, no `FILE_SHARE_DELETE`) and the target folder: while those handles are open nobody can rename or delete
  either, and NTFS refuses to rename any folder above an open item - so no path the move uses can be swapped for a
  link while it runs. The item must be the one that was checked, in the folder that was checked, and the target
  folder must resolve to the one checked (`_Changed` -> `403 denied`, nothing moved); the rename is
  `SetFileInformationByHandle(FileRenameInfo)` on the item's handle, never replacing. Across volumes
  (`ERROR_NOT_SAME_DEVICE`): a folder holding a link (junction, symbolic link, mount point; `_find_link`) is
  refused whole (`409 has_link`, nothing copied); else each entry is opened, found to be exactly where it should be
  (no link on the way) and held while it is copied under a hidden `.goose-web-move-<hex>` name next to the target,
  which is then renamed into place; the original is deleted the same way, entry by entry through its handle (a
  link: the link itself). What could not be deleted is answered as a warning and audited (`sourceLeft`) - by a move, a
  delete and a restore; a restore that leaves something keeps its `file_recycle` row, so the rest is purged with it. Where
  such handles do not exist (not Windows) the item is looked at before and after and put back on a mismatch.
- **Recycle.** Delete moves an item to `<location top>\.goose-web-recycle\<id>\<name>` (the recycle folder made when
  needed, hidden, and refused when it is a link or does not resolve right inside the location) and writes a
  `file_recycle` row. Restore checks the recycle folder, the id folder and the item are no links and resolve where
  Goose Web put them, recreates the original folder when needed and picks `name (restored).ext` when the name is
  taken. `purge_recycle` (maintenance loop) removes items older than `files.recycle_days` (1..365, default 30),
  at most 500 a run, with the same checks; an item it cannot remove waits an hour (`tries`, `last_try`) and goes
  behind the others; audit `files.purge` by the system. `POST /api/files/recycle/empty` does the same for one
  location at once for an administrator (`early`). Something else under the recycle folder's name is moved aside
  (`.goose-web-recycle.conflict-<id>`, `files.recycle_conflict`).
- **What is known about a file.** `uploads` rows (`done`, same path, size and volume:file index) give
  `uploadedBy`/`uploadedAt`, and the SHA-256 of a Files upload while the file's modification time is exactly
  `uploads.mtime_ns` (taken when the finished file was read); otherwise `file_hashes` (same size and `mtime_ns`).
  Each comes with `sha256Source` (`upload` / `computed`) and `recordedAt` (assessment F-5). `POST
  /api/files/hash` computes it in Files' own threads (2 at a time per person; one `force` per file per 10 s).
- **Type and preview.** `detect_type` looks at the first 4 KB: a magic-number table (images, PDF, archives,
  executables, pcap/pcapng, EVTX, registry hives, LNK, E01, SQLite, OLE), RIFF containers, else text (no NUL, at most
  1% control characters) or data. Preview sends text as JSON (256 KB, shown with `textContent` by the page) and only
  PNG/JPEG/GIF/WebP by their bytes (never SVG) with `nosniff`, `inline` and a sandbox CSP; anything else `415`.
- **Uploads.** `uploads.py` with `target: "folder"`: the folder itself (must exist), the same checks as
  `Web_Uploads`; the SHA-256 state is fed by the writer thread per piece, kept in memory only when a piece is kept
  whole, and rebuilt from the partial file (read once) when it is missing (a restart). At the finish the placed
  file is read once through a handle nobody may write meanwhile (`_hash_finished`); a SHA-256 that differs from the
  bytes received means the file was changed on the server - it is removed and the upload refused (`409
  upload_changed`, `files.upload` with `ok=false`). The Files switch is checked for every piece and at the finish. `uploads.target = 'folder'`,
  `uploads.sha256`; never linked to a chat; retention's sweep only takes `target = 'chat'`.
- **Audit.** `files.upload`, `files.download`, `files.read`, `files.preview`, `files.mkdir`, `files.rename`,
  `files.move`, `files.delete`, `files.restore`, `files.purge`, `files.recycle_conflict` - target the path, detail
  size / SHA-256 / from-to; they reach `activity.jsonl` (the SIEM) like every audit row. Downloads are audited by
  `_SentFile` when the body has gone out, with the SHA-256 of exactly the bytes sent (whole file) or
  `sha256Omitted`; `HEAD` is not audited; previews and `/api/fs/read` hash what they read. Every route is wrapped
  by `_audited`: a 403 answer is recorded as `files.refused` (`ok=false`, once a minute per person, route, refusal
  and path). `GET /api/files/activity` shows the successful rows of a folder and everything in it (and moves out
  of it).
- **Load.** `heavy()`: SHA-256 computations, moves and the final read of an upload run in a pool of
  `HEAVY_THREADS` (8) threads of their own, at most `HEAVY_PER_PERSON` (2) of them per person at a time (a semaphore
  per person and event loop, given back when the thread has finished - not when the request went away); `_limited` allows a person 2 move/delete requests and 2 previews at a
  time (`429 busy`).

### 12.8 MCP Apps

MCP Apps are untrusted HTML supplied by extensions. They are isolated in four
layers.

1. **Policy.** `/api/apps/frame` fetches the resource through the same ACP
   policy check as the WebSocket, and audits denials.
2. **Frame response headers:**

   ```
   Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups;
     default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'
   X-Frame-Options: SAMEORIGIN
   Referrer-Policy: no-referrer
   Cache-Control: no-store
   ```

   The CSP `sandbox` directive gives the document an opaque origin even if it
   is opened directly, so it cannot read the gateway's cookies or call its
   API. `allow-same-origin` and `allow-popups-to-escape-sandbox` are
   deliberately absent, and a test asserts this.
3. **iframe.** `sandbox="allow-scripts allow-forms allow-popups"` and
   `referrerpolicy="no-referrer"`.
4. **Bridge** (`createAppBridge` in `views/apps.js`, protocol `2025-06-18`):
   - Messages are accepted only when `event.source === iframe.contentWindow`.
     Origin cannot be used because the frame's origin is opaque.
   - `tools/call` may only call tools of the app's own extension. A
     `<ext>__` prefix is stripped. Any other prefix, or `__` in the bare name,
     is refused. The call goes out as `_goose/unstable/tools/call` with the
     name `<ext>__<tool>`. The server checks again that the prefix matches
     `extensionName` (`check_tool_call_target`, for every user including
     admins) and that `allow_shell` covers shell extensions.
   - Tools of the sensitive extensions (`developer`, `computercontroller`,
     `code_execution`, `orchestrator`) need per-call confirmation where the
     host enables it.
   - `ui/message` always asks the user to confirm. It is limited to 8 KB and
     one message per 5 s.
   - `ui/open-link` accepts only `http`, `https` and `mailto` and opens with
     `noopener`.
   - Display mode is always `inline`. Reported height is clamped to
     80-4000 px.

### 12.9 Untrusted Markdown

Agent output is rendered by marked and sanitised by DOMPurify (section
8.8). Remote images are removed, which prevents tracking-pixel exfiltration.
Links open in a new tab with `noopener noreferrer nofollow`.

### 12.10 SSRF guard for webhooks

User-configured webhooks are outbound requests from the gateway's network
position, so they are guarded:

- **Who can set one.** Users need `notify_webhook`. The URL must be `http(s)`
  and at most 500 characters. It is validated when saved and again when sent.
- **Address check.** `webhook_target()` resolves every address of the host
  (`getaddrinfo`), and **all** of them must pass `address_blocked()`. That
  function rejects:
  - loopback, private, link-local, reserved, multicast, unspecified and other
    non-global addresses;
  - addresses embedded in IPv4-mapped, 6to4, Teredo and NAT64 (`64:ff9b::/96`)
    forms;
  - unparseable addresses.

  `notify.allow_private_targets` turns this off for LAN-only setups.
- **DNS pinning.** The request is sent to the first resolved address, with the
  original `Host` header and TLS SNI, so a second DNS lookup cannot
  redirect it.
- **Client settings.** `httpx` uses `follow_redirects=False` and
  `trust_env=False` (no environment proxies), with an 8 s timeout.

---

### 12.11 Prompt guard (`guard.py`, `guardmodel.py`, spec 018)

- **Where it runs.** `Upstream.from_client` checks a `session/prompt` against the typing user's guard
  (`Hub.guard_ctx(username)` -> `GuardService.context_for`: the team's `guard` policy or the `guard_admin` setting,
  cached 10 s and invalidated by every team, user, rule-set or admin-guard write) after the policy firewall and before
  the prompt is echoed or forwarded. `Upstream._dispatch` hands a `session/request_permission` of a guarded profile
  (the profile owner's guard) to `_guarded_permission` (a task: the read loop never waits for the classifier); an
  unguarded profile keeps the old path (`_register_ask`). The tool and extension names come from the `tool_call`
  notification with the same `toolCallId` (`Upstream.tool_meta`, bounded, filled only while a guard is in use), else
  from the title.
- **Decisions.** Rules first (`evaluate_rules` / `evaluate_tool_rules`), then `GuardService.classify` (single worker
  thread, `wait_for(timeout)`). Block -> prompt: RPC error `-32003` or `{stopReason: "refusal"}`; tool: the gateway
  answers `reject_once` and sends `_gw/notice`. Pass -> guarded auto: `allow_once`; otherwise the ask is registered with
  `guarded=True`, its `allow_always` option removed, and `_answer_ask` turns an `allow_always` answer into `allow_once`.
- **Admins.** An Auto chat (`session_mode(load_result)`) skips the prompt check; a Smart approve chat is refused.
- **Policy.** `effective_policy` copies `clean_team_guard(team.guard)` into `policy["guard"]` and, when on, filters
  `allowed_modes` (`guarded_modes`) after user overrides; `check` refuses `tools/permissions/set` with `always_allow`;
  `Profiles.provision` strips `user.always_allow` from `permission.yaml` (`strip_always_allow`).
- **Health and audit.** `GuardService.state` (`idle`, `loading`, `ok`, `not_installed`, `error`); transitions call
  `on_health` (app: `_gw/guard` to admin sockets) and `on_unavailable` (app: `db.audit("guard.unavailable")`).
  `Hub.audit_guard` writes `guard.blocked` through `on_audit` (no content).
- **Model.** `<system_dir>/models/prompt-guard-2-22m/`: `model.onnx`, `tokenizer.json`, `config.json`
  (`malicious_index`), LICENSE, NOTICE, USE_POLICY.md, README.md, `export.json` (per-file SHA-256). `verify_dir`
  checks sizes at load and hashes at install/status. Built by `scripts/export-prompt-guard.py`.
- **Distribution (1.14.2).** The package is the asset of the GitHub release `MODEL_RELEASE`
  (`prompt-guard-2-22m-onnx-1`, not tied to app versions); `MODEL_PIN` holds its URL, SHA-256, size and Meta's
  revision. `guardmodel.download` (httpx, `trust_env` for `HTTPS_PROXY`/`NO_PROXY`, redirects followed but https
  only, 60 s read timeout, 3 attempts on transport errors / 5xx / 429 / a short transfer, progress through `log`,
  capped at the pinned size) runs only from `goose-web guard install-model` and the installers, never in the
  gateway. Tests inject `guardmodel._TRANSPORT` (an `httpx.MockTransport`); `tests/conftest.py` makes any other
  download fail the test.

### 12.12 Goose-native security (`goosesec.py`, `classifyapi.py`, spec 026)

Goose's own prompt injection detection and adversary mode run inside the agent, so they also cover chats that never
pass through the gateway. Goose Web writes their settings; it does not implement them.

- **Settings.** `goosesec.load(db)`: the `goose_security` setting over `DEFAULTS` (detection on, threshold 0.8,
  classifier on, adversary mode off). `clean` validates; `summary` is what an audit row holds (never the rules).
- **Plan.** `profile_plan(cfg, native, token, endpoint)` returns the config keys to set and to remove, the secret,
  the `adversary.md` text and the worker environment. `endpoint` is `ClassifyService.endpoint`, which is `None` unless
  the gateway holds the port; then the plan has `SECURITY_PROMPT_CLASSIFIER_ENABLED: false` and no token.
- **Isolated profiles.** `Profiles.provision` -> `_apply_security`: keys into `config.yaml`, the token into
  `secrets.yaml` (never `config.yaml`), `config/adversary.md` (not through a link; its hash in the manifest; removed
  when off if the gateway ever wrote one). An exception here is logged and leaves the profile as it was instead of
  failing the provisioning. `pre_start` (app.py) sets `Worker.security_env` from the same plan; `_env` and
  `_sandbox_env` add it last, after `goose.extra_env`. Goose ranks the environment above `config.yaml` and the secret
  store. For the AppContainer backend the endpoint is left out of the environment: `config.yaml` carries the relay
  forwarder's address.
- **Firewall.** `policy.check` refuses a non-admin's `config/upsert` / `config/remove` of a key starting with
  `SECURITY_` (`MANAGED_CONFIG_PREFIXES`). `adversary.md` is in `HINT_FILE_NAMES` (file endpoints).
- **Native profile.** `sync_native(ctx)` (start-up task after 5 s, every settings change, *Apply now*): `native_drift`
  compares the plan with the native `config.yaml` (read only), the recorded token fingerprint and the
  `adversary.md` hash; without drift nothing is asked. Otherwise `apply_native` uses `Upstream.request` with
  `_goose/unstable/config/read|upsert|remove` (`isSecret` for the token; a read that fails counts as "unknown", so
  a Goose that answers a missing key with an error still works) and `apply_adversary_file` (a file with another hash
  than the one recorded is `foreign` and kept unless `adopt`; backups in `<system_dir>/backups/native-security/`).
  The outcome goes to `goose_security_state`, the audit (`goosesec.native`, only on a change or a failure) and, on
  failure, a `_gw/notice` to administrators. A change marks the native worker `restart_pending`.
- **Classification endpoint.** `ClassifyService.start()` binds the socket itself, then runs a `uvicorn.Server`
  subclass without signal handling on it (`log_config=None`, `lifespan="off"`, `access_log=False`); a start-up that
  ends in `SystemExit` is caught in `_serve`. `classify()`: token (`goosesec.verify_token`, constant time, user not
  disabled, cached 15 s) -> rate limit -> body cap while reading -> `{"inputs": str | [str]}` ->
  `GuardService.score_external(text, budget, max_pieces)` -> `[[{label, score}, ...]]`, highest first.
  `score_external` splits a long text into pieces of `max_input_chars` (overlap 256), halves a piece the classifier
  refuses as too long (three times at most), and returns `busy` at the deadline while the work goes on in the
  classifier thread (shielded), so the cache answers Goose's next request. `busy` does not call `_unavailable`.
  `GuardService.extra_in_use = ClassifyService.in_use` makes the model warm up at start.
- **Sandbox.** `Ctx.sandbox_spec` adds `127.0.0.1:<port>` to the relay targets while the endpoint listens and is in
  use: MXC members reach it through their egress proxy at the real address, AppContainer members through a relay.
- **Tests.** `tests/test_goosesec.py`, `tests/test_classifyapi.py`; `tests/test_goosesec_e2e.py` runs the real goose
  binary against a fake provider (`GOOSE_WEB_TEST_GOOSE`), including `apply_native` over `goose acp`.

## 13. Configuration loading

`docs/CONFIGURATION.md` lists every key. This section covers the mechanism
only.

1. **Defaults.** `DEFAULTS` in `config.py`. The sections are `server`, `paths`,
   `goose`, `auth`, `notify` and `host_tasks`.
2. **Configuration file.** The first file that exists among:
   - `--config FILE`;
   - `$GOOSE_WEB_CONFIG`;
   - `<default profiles root>/_system/config.yaml`.

   It is YAML and is merged over the defaults section by section.
3. **Environment.** `GOOSE_WEB__<SECTION>__<KEY>=value` overrides a single key.
   Only two levels are supported. Values are coerced: `true/yes/on` and
   `false/no/off` become booleans, digits become integers, and values starting
   with `[` or `{` are parsed as YAML. For example:

   ```
   GOOSE_WEB__SERVER__PUBLIC_URL=https://goose.example.org
   GOOSE_WEB__SERVER__TRUSTED_PROXIES=["127.0.0.1"]
   ```

4. **Command line.** `serve --host/--port` override the bind address. A
   `--host` value is also added to the Host allow-list.
5. **Database settings.** Settings changed at run time in the admin UI
   (brand, default team, session hours, TOTP rules, sign-in providers, peers)
   live in the `settings` table, not in `config.yaml`. `session_hours` in the
   database overrides `auth.session_hours`.

Derived values:

- `profiles_root` defaults to `C:\Goose_Web_Profiles`.
- `system_dir` defaults to `<profiles_root>/_system`.
- `goose_binary` is `goose.binary`, otherwise `goose` on `PATH`, otherwise
  known install locations.
- `public_url` has its trailing slash removed.

The default native Goose root is `%APPDATA%\Block\goose`.

---

## 14. Packaging, deployment and CI

### 14.1 Python package

**`pyproject.toml`:**

- name `goose-web`, version 1.0.0, Python >= 3.11, Apache-2.0;
- built with hatchling;
- console script `goose-web = goose_web.__main__:main`;
- runtime dependencies: `starlette`, `uvicorn`, `websockets`, `httpx`,
  `pyyaml`, `ldap3`, `python-multipart`;
- the `dev` extra adds `pytest` and `pytest-asyncio`.

**`requirements.lock`** is generated with:

```
pip-compile --generate-hashes --output-file=requirements.lock --strip-extras pyproject.toml
```

The installer and CI install with `--require-hashes` from
this file, then install the package itself with `--no-deps`. A test checks
that the lock file is hashed and covers every dependency in `pyproject.toml`.

**Vendored front-end libraries.**

| File | Library | Version | License |
|---|---|---|---|
| `marked.esm.js` | marked | 15.0.12 | MIT |
| `purify.es.mjs` | DOMPurify | 3.4.17 | Apache-2.0 or MPL-2.0 |
| `highlight.min.js`, `hljs-dark.css`, `hljs-light.css` | highlight.js | 11.12.0 | BSD-3-Clause |
| `qrcode.esm.js` | qrcode-generator (with an `export default` appended) | 1.4.4 | MIT |

`static/vendor/SHA256SUMS` lists their hashes, and a test fails on any
mismatch. `.gitattributes` marks `goose_web/static/vendor/*` as `-text`, so
line endings are never converted.

### 14.2 Installers

| Script | Behaviour |
|---|---|
| `scripts/install.ps1` | Installs for the current non-elevated Windows user (refuses elevation). Creates `.venv` (with uv, or venv and pip), installs from `requirements.lock` with `--require-hashes`, then the package with `--no-deps`. |
| `scripts/register-service.ps1` | Run elevated once. Registers a logon task that runs the gateway as the given user with `RunLevel Limited`, plus a firewall rule (default scope `LocalSubnet`). |
| `scripts/start-gateway.cmd` | Runs the gateway in the foreground from `.venv`. |
| `scripts/uninstall.ps1` | Removes the task and the firewall rule. Data is kept. |

### 14.3 CI

`.github/workflows/ci.yml` runs on push and pull request with
`permissions: contents: read`.

- **test job.**
  - Matrix: `windows-latest` with Python 3.11 and 3.13 (`fail-fast: false`).
  - Git is set to `core.autocrlf false` and `eol lf`, because vendored files
    are checked byte for byte.
  - Actions are pinned by commit SHA, and checkout uses
    `persist-credentials: false`.
  - Install: `pip install --require-hashes -r requirements.lock`, then
    `pip install --no-deps -e .`, then pytest and pytest-asyncio.
  - Run: `python -m pytest -q`.
- **audit job.** `pip-audit -r requirements.lock` on Python 3.13.

`.github/dependabot.yml` checks pip and GitHub Actions weekly. pip updates
must regenerate `requirements.lock` in the same
pull request.

---

## 15. Testing layout

Tests use pytest with `asyncio_mode = auto`. No Goose binary is needed: the hub
tests start a fake ACP agent, and the API tests use Starlette's `TestClient`
with fake profile services. `pyproject.toml` sets `--basetemp=.pytest_tmp`
(a project-local temp folder, because some Windows hosts deny the default temp
location) and disables the cache plugin.

| File | Covers |
|---|---|
| `tests/test_security.py` | Password hashing round trip, password rules, tokens, TOTP (RFC 6238 test vector), rate limiter, `safe_name`, `winsec` reports. |
| `tests/test_policy.py` | Admin bypass, forced `session/new` client metadata, cwd outside roots, unknown method denied, extension permissions, mode/model allow-lists, sources by type, config read allow-list, one-team policy, shell tool calls by name prefix, reserved usernames. |
| `tests/test_profiles.py` | Isolated layout and base extensions, team items and secrets, library listing, native scheduler yielding to Goose Desktop. |
| `tests/test_team_profiles.py` | Spec 009: new teams allow nothing, no team cannot chat, Any and explicit lists, config writes and the locked `CONTEXT_FILE_NAMES`, prompts refused in chats with a disallowed model, team warnings, roots, the 1.4 migration, hints order and dropped personal hints, the hints file and worker environment, team folder and default model, one team per user (moves), effective hints view and upload refusal. |
| `tests/test_hub.py` | A `FakeAgent` WebSocket server (`initialize`, `session/new`, `session/load`, `session/prompt`). Tests: a run survives a tab disconnect and is replayed, policy denial, the second answer to an ask loses, idle replay only while unchanged elsewhere, the watcher announces external changes, Retry/add/remove of an extension updates the replayed start-up status. `tests/test_edit_and_paths.py`: prompt stamping (`_gw/prompt_created` + echo), truncate guard and buffer invalidation, `native-root`, `GOOSE_PATH_ROOT` auto-detection, no author-specific goose path. |
| `tests/test_chat_open.py` | FIX chat-open-replay-overflow, against a fake Goose and tabs that can stop reading: a replay of 25,000 buffered frames keeps the tab open and sends the result between the replay and later live frames, 30,000 thought chunks of one message coalesce into one frame with identical text, the 5,000-frame cap, two tabs share one upstream load, a worker restart answers every waiting tab, a dead stdio channel answers `-32000` without a leaked pending entry and `ensure()` reconnects, the load watchdog and its dropped late frames, queue overflow sends `_gw/resync` without closing, the hard cap closes with `queue-full`, an overflow during a replay answers `{resync: true}`, the `ws.disconnect` reason, and the front-end wiring (backoff reset, retries per error code, 180 s timeout, error texts). |
| `tests/test_guard.py` | Spec 018: Splunk/shell default rules (pipelines, quotes, subsearches, macros), words/regex/globs, rule validation, team guard policy and mode filtering, `always_allow` refused, provisioning resets mode and `permission.yaml`, rule-set seeding and migration, classifier windows/cache with the tiny test model (`tests/data/guard_tiny`), fail open and health, model install checks (hash, zip slip, 86M, tamper), CLI, admin API. |
| `tests/test_live_state.py` | 1.15: a `SteerAgent` that queues steers and drops them when the run ends, like Goose. Steer tracked to delivery (pending not echoed to the sender, in the hello snapshot, `chat.steer` audited without text); steer + Stop returned held to the queue, persisted and restored, claimed once and only manually; refused steer not tracked; worker restart returns steers; steers pass the prompt guard (refused openly); queue ops, limits and per-user isolation; herd marks survive a restart (running -> *Interrupted*, queue held), `_gw/seen` clears them. |
| `tests/test_guard_hub.py` | Spec 018 against a fake agent that asks permission: prompt blocked (error / silent), unguarded member untouched, tool call blocked with notice and audit, card without *Always allow* and the downgrade, guarded auto, admin Auto bypass / Smart approve refused / Approve checked, classifier down = fail open with health for admins. |
| `tests/test_auth_hardening.py` | TOTP replay and lockout, TOTP settings, OIDC subject binding and takeover protection, LDAP plaintext refusal, token revocation on reset, disable and password change, admin and CLI two-factor reset, column and link-table allow-lists, audit purge, additive migration of a legacy database. |
| `tests/test_platform_hardening.py` | Generated admin password and one-time printing, `init` password options, path containment including symlink escapes, `address_blocked`, webhook pinning and no redirects, log rotation, vendored file checksums, hashed lock file covering `pyproject.toml`, SHA-pinned actions. |
| `tests/test_release_fixes.py` | Regression tests for the `NEW-nn` findings: WebSocket token only in the header and never with `Origin`, Host allow-list and `HostGuard` (including WebSockets and forwarded hosts), allowed origins with and without `public_url`, OIDC requires `public_url`, `tools/call` prefix matching, upload name sanitising and exclusive create, download headers, app frame CSP and policy check, webhook validation at save time, `trust_env=False`, CLI reset revokes tokens, vendored files not EOL-converted. |
| `tests/test_signin_hardening.py` | Strong-password rules and generated passwords, address keys, the address block (threshold, reset on success, 30-day window, expiry, permanent block, threshold 0, trusted proxies and exempt networks, IPv6 /64, restart), `IPBlockGuard` for HTTP and WebSocket and forwarded addresses, admin list/unblock API, login `403 ip_blocked`, forced change of admin-set passwords, weak existing password forces a change, `ip` CLI. |
| `tests/test_api.py` | Helpers of the apps frame endpoint (HTML extraction from resource contents). |

Run the suite with:

```
python -m pytest -q
```

---

## 16. Extension points: adding a feature

### 16.1 A new REST endpoint

1. Write a handler in `api.py`:

   ```python
   async def my_thing(request):
       c = ctx(request)
       ident = c.require(request)              # admin=True for admin endpoints
       body = await body_json(request)         # for POST/PUT/PATCH
       if not body.get("name"):
           raise HTTPError(400, "bad_request", "name is required")
       c.audit(request, "my.thing", ident.user, target=body["name"])
       return ok({"done": True})
   ```

2. Add `Route("/api/my/thing", my_thing, methods=["POST"])` to `routes`.
3. Any file system path from the client must go through `c.path_ok(user, path)`.
   Never trust a path from the browser.
4. Call it from the SPA with `POST('/api/my/thing', {...})` from `api.js`. The
   CSRF header is added automatically.
5. Document it in `docs/API.md` and add a `TestClient` test. The
   `tests/test_auth_hardening.py` fixtures show how to sign in.

### 16.2 Using a new ACP method

The firewall denies unknown methods, so a new Goose method used by the UI
needs a policy decision:

1. Add it to `ALWAYS` (safe for every user), or to `BY_PERMISSION` under the
   right permission in `policy.py`. Add argument checks if it takes paths,
   extensions, providers or models.
2. If it changes state, add it to `AUDITED_PREFIXES` in `hub.py`.
3. If it affects herd or session state, extend `_post_response()` or
   `_herd_from_update()`.
4. Add cases to `tests/test_policy.py`.
5. Call it from the SPA with `rpc.call(G('my/method'), params)`.

### 16.3 A new gateway (`_gw/*`) method

Add a branch to `Hub.gw_method()` and handle any server-to-client notification
with `rpc.on('_gw/...', ...)` in `app.js`. Document it in the real-time channel
section of `docs/API.md`.

### 16.4 A new view

1. Create `static/js/views/myview.js`:

   ```js
   import { h } from '../ui.js';
   export function renderMyView(ctx, ...args) {
     const el = h('div', { class: 'view' }, h('h1', {}, 'My view'));
     return { el, destroy() {}, canLeave: () => true, focus() {} };
   }
   ```

2. Add it to `ROUTES` in `app.js`, next to entries such as
   `herd: () => renderHerd(ctx)`. The key is the first hash segment
   (`#/myview/...`).
3. Add a navigation entry to `NAV` in `views/sidebar.js`, gated by `policy()`
   if needed.
4. Build DOM with `h()`. Use `markdown.js` for any HTML from the agent.
5. If the shell file list changes, update `SHELL` in `sw.js` and bump
   `VERSION`. Normal JS files are network-first, so no bump is needed for code
   changes.

### 16.5 Other changes

| Change | Where |
|---|---|
| New user preference | `DEFAULT_PREFS` in `prefs.js`. Nested objects are merged with defaults by `patchPref`. |
| New team permission | `BOOL_KEYS`/`LIST_KEYS` and `DEFAULT_POLICY` in `policy.py`, `_clean_policy` in `api.py`, the team editor in `views/admin.js`. |
| New database column | Append to `MIGRATIONS` and bump `SCHEMA_VERSION` in `db.py`. Add it to JSON columns if needed. Add a migration test. |
| New configuration key | `DEFAULTS` in `config.py` (the environment override works automatically), plus `docs/CONFIGURATION.md`. |
| New provisioned item kind | `Profiles.provision` and `export_item` in `profiles.py`, team item validation in `api.py`. |
| New vendored library | Add it to `static/vendor/`, `SHA256SUMS` and `vendor/README.md`. Add it to `SHELL` in `sw.js` and bump `VERSION`. |
