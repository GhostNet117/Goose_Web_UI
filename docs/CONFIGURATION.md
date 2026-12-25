# Configuration reference

This page covers every setting goose-web reads, where it comes from, and the scripts that install it. The REST and
WebSocket contract is in [API.md](API.md). The security implications (threat model, findings GW-01 to GW-38 and
NEW-01 to NEW-10, hardening checklist) are in [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md).

## 1. Precedence

From lowest to highest (`goose_web/config.py: load_settings`):

1. **Built-in defaults**: `DEFAULTS` in `goose_web/config.py` (section 2).
2. **One `config.yaml` file**. The first of these that exists is used. They are not merged with each other:
   1. `--config <file>` on the command line
   2. the `GOOSE_WEB_CONFIG` environment variable
   3. `<default profiles root>/_system/config.yaml`, where the default profiles root is `C:\Goose_Web_Profiles`.
      This lookup always uses the **built-in** default root, not a `paths.profiles_root` you configured. If your
      root is somewhere else, pass `--config` (the installer and the logon task do).

   A `--config` or `GOOSE_WEB_CONFIG` that names a file that does not exist is a fatal error (1.12): the gateway
   and every command stop with `config file not found` instead of quietly using another file.

   The file is deep-merged over the defaults.
3. **Environment variables** `GOOSE_WEB__<SECTION>__<KEY>=<value>`, for example
   `GOOSE_WEB__SERVER__PUBLIC_URL=https://goose.example.org`. Names are case-insensitive and must have exactly two
   parts. Since 1.23.0 the gateway log (at start) and `goose-web check` list every setting that comes from the
   environment, and name every section or key - in the file or in a variable - that no setting answers to (`[!!]`
   in `check`): a mistyped name is a setting that silently keeps its default. `check` sees the environment of
   whoever runs it; the gateway logs its own. Values are converted like this (`_coerce`):
   - `true`/`yes`/`on` become true, and `false`/`no`/`off` become false
   - whole numbers become integers
   - values that start with `[` or `{` are parsed as YAML (for example `'["127.0.0.1", "192.168.1.10"]'`)
   - anything else stays a string

`goose-web check` prints which config file was used (`config file: ... (defaults)` when none was found).

Other environment variables:

| Variable | Used by | Meaning |
|---|---|---|
| `GOOSE_WEB_CONFIG` | `config.py` | config file path (see above) |
| `GOOSE_WEB_LOG_LEVEL` | `__main__.py: _setup_logging` | log level, default `INFO` |
| `GOOSE_WEB_UNELEVATED` | `winsec.py` | internal guard set during the de-elevation relaunch; do not set it |

## 2. config.yaml keys and defaults

```yaml
server:
  host: 127.0.0.1
  port: 8710
  public_url: ""
  trusted_proxies: ["127.0.0.1", "::1"]
  allowed_origins: []
  allowed_hosts: []
  max_upload_mb: 25                         # 1 to 5120 MB per file; Admin > Settings overrides it
  allow_elevated: false
  priority: normal                          # normal | inherit (process priority, ADMINISTRATION 5.1)
  tls: auto                                 # auto | self-signed | files | off (ADMINISTRATION 6.3)
  tls_cert_file: ""
  tls_key_file: ""
  tls_names: []
paths:
  profiles_root: C:\Goose_Web_Profiles
  system_dir: ""                            # "" = <profiles_root>/_system
goose:
  binary: ""                                # "" = auto-detect
  idle_minutes: 30
  start_timeout_seconds: 45
  session_load_timeout_seconds: 180         # 0 = wait for Goose forever
  native_scheduler: auto                    # auto | on | off
  extra_env: {}
  default_workdir_native: ""                # "" = home folder
  session_unload_minutes: 30                # close idle chats in Goose (their MCP servers stop); 0 = never
  max_loaded_sessions: 12                   # per worker; 0 = no limit
  orphan_reaper: true                       # Windows: end MCP server processes Goose let go but did not end
  orphan_grace_seconds: 120
auth:
  session_hours: 8                          # 1 to 8; a sign-in never lasts longer
  remember_hours: 24                        # "Keep me signed in": 1 to 24; 0 = no such box
  idle_minutes: 0                           # 0 = off; 5 to 480: end a sign-in no browser has used this long
  lockout_threshold: 8
  lockout_minutes: 15
  min_password_length: 12                   # never below 12
  ip_block_threshold: 10                    # failed sign-ins in a row that block an address; 0 = off
  ip_block_window_days: 30
  ip_block_days: 30                         # 0 = until an admin unblocks it
  ip_block_exempt: []                       # addresses/CIDR networks never blocked
notify:
  allow_private_targets: false
retention:
  chat_days: 180                            # 0 = keep forever; 1 to 3650; Admin > Settings overrides it
files:
  recycle_days: 30                          # deleted on the Files page: kept in the recycle folder; 1 to 365
host_tasks:
  enabled: true
  path_filter: "\\*"
```

| Key | Default | Meaning |
|---|---|---|
| `server.host` | `127.0.0.1` | Listen address. Use the LAN IP when a reverse proxy on another host connects. |
| `server.port` | `8710` | Listen port. |
| `server.public_url` | `""` | External URL, for example `https://goose.example.org`. When it is set, the allowed Origins are its origin plus `server.allowed_origins`, and the request's own Host is **not** used. Its host name is always on the Host allow-list. When it starts with `https://` the session cookie becomes `__Host-gw` with Secure, and HSTS is sent. It is the OIDC redirect base (**OIDC sign-in is refused without it**, `oidc_needs_public_url`) and the link in webhook messages. |
| `server.trusted_proxies` | `["127.0.0.1", "::1"]` | IPs or CIDRs whose `X-Forwarded-For` (rightmost entry), `X-Forwarded-Proto` and `X-Forwarded-Host` are trusted. A trusted `X-Forwarded-Host` must also be on the Host allow-list. |
| `server.allowed_origins` | `[]` | Extra Origins (`scheme://host[:port]`) accepted for the WebSocket and for cookie-authenticated writes. Without `public_url`, the request's own `scheme://Host` is accepted as well (its Host has passed the allow-list). With `public_url` set, direct access under another address, for example `http://192.168.1.10:8710` or `http://127.0.0.1:8710`, works only if that origin is listed here. |
| `server.allowed_hosts` | `[]` | Extra host names or IPs (no ports, no wildcards) accepted in the `Host` header. This guards against DNS rebinding (`app.py: HostGuard`). Always allowed: the `public_url` host, `localhost`, `127.0.0.1`, `::1`, and `server.host` unless it is `0.0.0.0` or `::`. Other Host values get `400 invalid host`, and `GET /healthz` is exempt. Environment: `GOOSE_WEB__SERVER__ALLOWED_HOSTS=goose,192.168.1.10` (comma separated) or a YAML list. |
| `server.max_upload_mb` | `25` | Size limit per uploaded file, 1 to 5120 (5 GB; a larger value counts as 5120 and `goose-web check` reports it). **Admin > Settings > Files and chats > Largest file upload** overrides it once saved (setting `max_upload_mb`, section 4) for the chunked upload (`/api/fs/uploads`, what the message box uses). The single-request `/api/fs/upload` (at most 20 files per request) never goes above this configured value. |
| `retention.chat_days` | `180` | Chats unused for this many days are deleted, with the files uploaded to them (spec 040, ADMINISTRATION 9.9d); 0 = keep forever; 1 to 3650 (larger counts as 3650). **Admin > Settings > Files and chats** overrides it once saved (setting `retention_days`). Files uploaded on the **Files** page (spec 041) are never deleted by retention. |
| `files.recycle_days` | `30` | Spec 041: what is deleted on the **Files** page waits this many days in the hidden recycle folder of its location (`<location>\.goose-web-recycle`), where anyone who may write there can restore it; then the maintenance loop removes it for good (audit `files.purge`). 1 to 365: less counts as 1, more as 365, anything that is not a number as 30 (`goose-web check` reports such a value). Shown to the page as `recycleDays`. |
| `server.allow_elevated` | `false` | If true, the gateway runs with an elevated token instead of refusing. Leave it false. |
| `server.priority` | `normal` | `normal`: at start the gateway raises its own CPU priority class, I/O priority and memory priority to normal when they are lower (Task Scheduler starts a task below normal unless the task has a priority), never higher. `inherit`: leave the process as it was started. Any other value means `normal`. |
| `paths.profiles_root` | `C:\Goose_Web_Profiles` | Parent of all isolated profiles and of `_system`. |
| `paths.system_dir` | `""` (= `<profiles_root>/_system`) | Database, logs, team library, backups, built-in TLS files (`tls/`). |
| `server.tls` | `auto` | HTTPS: `self-signed` (built-in local CA + server certificate, renewed automatically), `files` (your PEM certificate and key), `off` (plain HTTP behind a reverse proxy). `auto` = `self-signed` unless `public_url` is set. Admin > System > HTTPS overrides it (stored in the database). Applies at the next start (ADMINISTRATION 6.3). |
| `server.tls_cert_file`, `server.tls_key_file` | `""` | PEM certificate (chain) and private key for `tls: files`. |
| `server.tls_names` | `[]` | Extra DNS names or IP addresses for the built-in certificate (it already covers localhost, 127.0.0.1, ::1, the host name, FQDN, the machine's addresses, the bind address, the public_url host and `allowed_hosts`). |
| `logs.max_disk_percent` | `0.5` | All Goose Web logs (gateway, activity, workers, isolated profiles' Goose logs) stay under this share of the disk volume; the oldest unused files are deleted (ADMINISTRATION 18). |
| `logs.check_minutes` | `30` | How often the log budget, the audit retention and the built-in certificate are checked; also when partial upload files idle for 24 hours are removed, whether the hourly chat-retention sweep is due, and when recycled items older than `files.recycle_days` are removed (spec 041). |
| `logs.activity` | `true` | User activity log `<system_dir>/logs/activity.jsonl` (JSON lines). |
| `logs.activity_file_mb`, `logs.activity_files` | `20`, `10` | Rotation of the activity log. |
| `logs.gateway_file_mb`, `logs.gateway_files` | `10`, `5` | Rotation of `gateway.log`. |
| `logs.include_native_goose_logs` | `false` | Also trim the native profile's Goose logs (shared with Goose Desktop and the CLI). |
| `logs.audit_days`, `logs.audit_max_rows` | `365`, `500000` | Audit table retention in the database. |
| `sandbox.enabled` | `auto` | `auto` (also when not set) = on; `true` / `false` (also `yes`/`no`, `on`/`off`, `1`/`0`). Any other value counts as on and is a configuration error: members' agents do not start until it is corrected (fail closed, 1.19.1). Runs every isolated non-admin user's worker in a sandbox of its own (`sandbox.backend`), connected over stdio; file access only to the user's profile, the team folder and the team's extra folders (ADMINISTRATION 11.6). |
| `sandbox.backend` | `mxc` | `mxc` = Microsoft Execution Containers (since 1.19.0; Windows: needs Windows build 26100.9278+ and `goose-web sandbox install-mxc`, the `wxc-exec.exe` executor; Linux since 1.31.0: the same package's `lxc-exec` with its bubblewrap backend) or `appcontainer` = Goose Web's own AppContainer backend (1.8.0 - 1.18, **Windows only**; on Linux it is a configuration problem). Any other value: sandboxed workers do not start (fail closed). |
| `sandbox.fallback` | `none` | When MXC cannot run: `none` = sandboxed workers do not start (fail closed, the reason in Admin > System and `goose-web sandbox status`); `appcontainer` = they start in the AppContainer backend (logged and audited as `sandbox.fallback`) and return to MXC when it is available. Never unsandboxed. **Windows only** (on Linux `appcontainer` is a configuration problem). |
| `sandbox.network` | `internet` | Network of sandboxed workers: `none`, `internet` (outbound internet) or `internet+lan` (also the local network). Loopback is never reachable. With MXC all of it goes through the member's egress proxy: HTTP/HTTPS only (ADMINISTRATION 11.6). |
| `sandbox.desktop` | `private` | Where somebody is signed in to the gateway's Windows account: `private` = members' agents are started on a desktop of the gateway's own, on a window station without a screen and with its own clipboard, so they cannot read that account's screen or clipboard by ordinary means (ADMINISTRATION 11.3 says what remains); if it cannot be made, they do not start. `shared` = on the account's desktop, as before 1.23.0. No effect for a gateway nobody is signed in to. |
| `sandbox.relays` | `[]` | Local services (`host:port` on this machine, for example a model proxy on `127.0.0.1:4000`) sandboxed workers may reach; a relay forwards everything the service exposes on that port (every path, every virtual host). MXC: through the member's egress proxy, at their real address. AppContainer: through a per-user forwarder and a named pipe, with provider URLs rewritten to the forwarder. Everything else on loopback stays closed. A relay to the gateway's own port is ignored. An entry that is not `host:port` (an IPv4 address or a name, port 1 to 65535; no IPv6) is left out and named by `goose-web check`, `sandbox status` and the gateway log; the other relays and members' agents are not affected. AppContainer: two services on the same port each get a forward address of their own. |
| `sandbox.mxc_dir` | `""` | Where `goose-web sandbox install-mxc` puts the pinned executor (`wxc-exec.exe` on Windows, `lxc-exec` on Linux; `<dir>/1.0.1/`). Default `<install folder>/vendor/mxc`. Must not be (in or above) the system folder or the profiles root. |
| `sandbox.proxy_max_connections`, `sandbox.proxy_idle_seconds` | `64`, `900` | MXC egress proxy limits per member: open connections (more get HTTP 503) and seconds without traffic before a connection is closed. The first also limits each AppContainer relay (connections at once per member and service; more are closed at once). |
| `modelgw.enabled` | `false` | Since 1.30.0: the **model gateway** - one loopback endpoint that a sandboxed member reaches its external models through. Off = nothing changes: a sandboxed member uses only providers it can reach itself (a relayed local service). On = the gateway serves `modelgw.routes` **and every Provider library item of a team (or given to one person) as a route automatically** (see "Team providers are gateway routes automatically" below), is derived into `sandbox.relays` for a member who has a route, and every sandboxed member with a route gets a provider pointing at it (its key is the member's own token; no vendor credential enters the profile). Admin > System shows its state, per-route health and counters. |
| `modelgw.port` | `0` (OS-assigned) | The loopback port the gateway binds. Never reachable from the network; members reach it through the relay. |
| `modelgw.upstream_timeout_s` | `900` | How long one upstream call may take (10 to 3600). A member's turn fails with `upstream_timeout` after this. |
| `modelgw.rate_per_minute` | `240` | Per-member limit: requests a minute before `rate_limited` (10 to 100000). One member cannot starve the others. |
| `modelgw.routes` | `[]` | Hand-written upstreams (in addition to the routes derived from team Provider items, which need no entry here). Each entry: `id` (letters, digits, dot, dash, underscore), `base_url` (https, or http only to loopback), `credential` (an id in the settings store - **never a key**), `models` (the model ids this route serves), optional `timeout_s`, optional `map_model` (member-facing name -> upstream name), optional `engine` (`openai`, the default, or `anthropic`), optional `messages_path` (an anthropic route's messages path, default `/messages`; a local proxy may answer `/v1/messages` on a bare-host base_url). A route here is reached by a team only when granted with a `modelroute` item (and via the generic `/v1` URL). A malformed route is left out and named by `goose-web check` and the gateway log; the rest still serve. Nothing a member sends can change an upstream. |

**An anthropic-engine route.** The member's Goose always speaks OpenAI to the gateway. For `engine: anthropic` the
request is translated to Anthropic `/v1/messages` (`system` messages become the top-level `system`), the answer back
to an OpenAI completion, and a streamed answer event by event - so Claude through a local Anthropic-compatible proxy
(for example a local proxy on `127.0.0.1:8000`) is reachable from the same member-facing URL, with the same key custody.

**Team providers are gateway routes automatically (1.30.0, 2026-12-15).** Every Provider library item of a team
(`team_items` kind `provider`) - and every provider given to one person (`user_items`, spec 038) - becomes a route on
its own, with the provider's own id: no `modelgw.routes` entry and no grant to keep in step. The route takes the
definition's `base_url`, `engine` (`openai`, or `anthropic` translated; any other engine is left alone and delivered
the old way), `api_key_env` (the credential is read from the source profile's `secrets.yaml`, `secretsFrom`, at
request time - never from a member's profile), `models` (with each model's `request_params`, applied to the upstream
request by Goose's rule: a declared value replaces Goose's, except `messages`, `model`, `stream`, `stream_options`
which are never overridden), `headers`, `timeout_seconds` and `requires_auth`. A provider given to one person with
`models` offers only those models. An `anthropic` provider whose `base_url` is the bare host gets
`/v1/messages`; one ending in `/v1` gets `/v1/messages` under it; `base_path` is honoured. A provider the gateway
cannot route (no models, a bad `base_url`, an id that is not a usable route id) is named by `goose-web check` and on
Admin > System, and is delivered the old way.

- A member of the team reaches the route at the gateway's **route-scoped URL** `http://127.0.0.1:<port>/r/<route>/v1`
  (relayed like the rest of the gateway) and gets a provider file with **the same provider id** Goose already knows,
  pointing there, with the member's own gateway token (`GOOSE_WEB_MODEL_TOKEN`) as its key. The team policy keeps
  working unchanged: `allowed_providers`, `default_provider`, `provider_groups` aliases and the pickers all name the
  same id. Two providers that list the same model names (effort variants) stay separate: each has its own URL.
- **The team policy still decides what the member may use** (review 2026-12-15, CWE-863): the provider must be in
  the team's `allowed_providers`, and each model must pass the team's `allowed_models` (or be one given to this
  person with that provider, `granted_models`). The gateway refuses any other model on the route-scoped URL with
  `route_not_allowed`, and the member's provider file lists only the allowed models. Adding a provider to a team's
  library is not permission to use every model of it. (A hand-written `modelgw.routes` entry granted by a
  `modelroute` item stays grant-only: that grant is the administrator's explicit act for that route.)
- The library copy (which carries the vendor key) is **not** delivered to that member while the gateway serves the
  provider: the gateway holds the key. A provider the gateway does not route, or a provider without a key (a local
  model server), is still delivered as before.
- A route id that collides with another (a second team's provider of the same name, or a config.yaml route) gets a
  suffix (`_t<team id>` / `_u<user id>`); the config.yaml route is never shadowed.
- The generic `/v1` endpoint serves only config.yaml routes granted by a `modelroute` item (and an administrator); a
  derived route's models are not served there.

**Granting a config.yaml route to a team.** `POST /api/admin/teams/{id}/items` with
`{"kind": "modelroute", "route": "<id>"}` (Admin > Teams > Library items). The route id must exist in
`modelgw.routes`. Once a member has a granted route, a library item of kind `provider` that declares an
`api_key_env` is **not** delivered to that member: the gateway holds the key. A provider without a key (a local model
server) is still delivered. (A team's Provider library items no longer need this: they are routes on their own.)

**Credentials.** `PUT /api/admin/modelgw/credential` `{"credential": "<id>", "value": "<secret>"}` writes one into
Goose Web's settings store (`modelgw_credentials`); the value is never returned by any endpoint. `POST
/api/admin/modelgw/rotate` revokes every member's gateway token (their next provisioning writes the new ones).

| `sandbox.python_socketpair` | `true` | Since 1.26.2 (MXC): Python programs in a member's sandbox get `socket.socketpair()` - the wake-up channel of every asyncio, anyio or trio event loop, otherwise a loopback connection the sandbox may not make - through the member's egress proxy. Goose Web writes a `sitecustomize.py` into `<profile>\.goose-web\python`, puts that folder first on the member's `PYTHONPATH` and sets `GOOSE_WEB_SOCKETPAIR=proxy`. `false` = off: then every asyncio program, any Python MCP server among them, hangs in a member's MXC sandbox (ADMINISTRATION 11.6). Members without an egress proxy (network `none`, no relays) cannot use it. |
| `sandbox.extension_start_seconds` | `120` | Since 1.26.1: a team's stdio extensions start through Goose Web's start-up guard (`stdio_guard.py`, written into each member's profile and run on the members' Python from `sandbox.read_dirs`), which answers Goose's `server/discover` itself so a slow server never meets Goose 1.57's 10-second start-up race, and gives the server this many seconds to answer `initialize` before it ends it and reports the extension as failed. `0` = no guard (entries start directly). A value that is not a whole number from 0 to 3600 is reported by `check` and 120 is used. Without a members' Python there is no guard either (ADMINISTRATION 11.6). |
| `sandbox.read_dirs` | `[]` | Extra folders sandboxed workers may read and run (Python, node, uv, git installs outside `C:\Program Files`). The goose CLI folder is always included. An entry naming the system folder, the profiles root, a member's profile or the native profile (in any spelling), or a network/device path, is left out and reported by `goose-web sandbox status` / `check`. Since 1.26.0 the goose CLI folder and these folders come first on a sandboxed member's `PATH`, and uv there never downloads a Python (`UV_PYTHON_DOWNLOADS=never`, `UV_LINK_MODE=copy`; `goose.extra_env` can override both): give members a Python here and uvx-based extensions and skills work (ADMINISTRATION 11.6). `check` lists the Python and Node it finds here, with versions. |
| `goose.binary` | `""` | Path to `goose`. When empty: `goose` on `PATH`, then `%LOCALAPPDATA%\Programs\Goose\resources\bin\goose.exe`, `%ProgramFiles%\Goose\resources\bin\goose.exe`, `%USERPROFILE%\.local\bin\goose.exe`. Set it for any other location (for example `C:\AI\Goose\resources\bin\goose.exe`); `install.ps1 -GooseBinary` writes it. |
| `goose.idle_minutes` | `30` | A worker is stopped after this long with no browser clients, no active runs and no scheduler duty. |
| `goose.start_timeout_seconds` | `45` | How long `goose serve` may take to answer `/status`. |
| `goose.session_load_timeout_seconds` | `180` | How long Goose may take to open a chat (`session/load`). After that every tab waiting for it gets `-32000 "Goose did not answer within N s"`, and a new attempt is refused at once until Goose's late answer arrives. `0` = wait forever (the earlier behaviour). The browser gives up after 180 s too. |
| `goose.native_scheduler` | `auto` | Who runs the scheduler for the admin's native profile (section 7). |
| `goose.extra_env` | `{}` | Extra environment variables for **every** worker, isolated ones included. |
| `goose.default_workdir_native` | `""` | Default folder for new chats of native-profile users (home folder when empty). |
| `goose.session_unload_minutes` | `30` | Goose keeps a chat's agent, with all of the profile's stdio MCP servers, until the chat is closed, and the gateway's connection to a worker lasts as long as the worker. Every minute the gateway closes (`session/close`) chats idle longer than this, so Goose ends their servers; never a running chat, one with a question, a request in flight, queued messages or steers, one being loaded, or the chat a tab shows. Opening the chat again loads it (its extensions start again); a message or setting sent to it waits until it is loaded. Only for a Goose whose `initialize` result offers `session/close` (1.57 does); a "method not found" answer turns it off for that worker. `0` = never. A value that is not a whole number from 0 to 10080 is reported by `check` and 30 is used. Admin > System shows each worker's loaded chats. |
| `goose.max_loaded_sessions` | `12` | While a worker holds more chats than this, the least recently used idle ones (used at least 2 minutes ago, same rules as above) are closed at once, without waiting for `session_unload_minutes`. `0` = no limit. Whole number from 0 to 1000. |
| `goose.orphan_reaper` | `true` | Windows: Goose ends only a released MCP server's direct child process, so a launcher's child (uvx, npx, a virtual environment's python.exe) can survive in the worker's job. Every minute the gateway lists each running worker's job and ends a process it earlier saw as part of a configured stdio extension's tree (a direct child of the worker's goose.exe whose command line matches the extension, and its descendants) once that tree's root has ended and the process has been cut off from goose.exe for `orphan_grace_seconds`. Nothing outside the job and nothing it never classified is touched; each end is audited as `worker.orphan_ended`. `false` = off. No effect elsewhere. |
| `goose.orphan_grace_seconds` | `120` | How long a classified MCP server process must have been cut off from its worker's goose.exe before the reaper ends it. Whole number from 30 to 86400. |
| `auth.session_hours` | `8` | How long a sign-in lasts, counted from signing in and never extended. 1 to 8; a value above 8 counts as 8 (`check` says so). Overridden by the DB setting `session_hours` (Admin > Settings). A "Keep me signed in" sign-in lasts `auth.remember_hours` instead. |
| `auth.remember_hours` | `24` | Since 1.27.0: how long a sign-in made with **Keep me signed in** ticked lasts, counted from signing in and never extended; its cookie is kept by the browser (`Max-Age`), so closing the browser does not sign out. 0 = the sign-in page has no such box. 1 to 24; a value above 24 counts as 24 and `check` says so. Overridden by the DB setting `remember_hours` (Admin > Settings). Lowering it, or 0, shortens or ends the kept sign-ins that exist (at once and at every start). |
| `auth.idle_minutes` | `0` | 0 = off. 5 to 480: a sign-in that no browser has used for this long ends on the server. "Used" is any request and the 30-second re-check of an open tab's connection, so an open tab counts as use: this ends forgotten sign-ins, not open ones. Overridden by the DB setting `idle_minutes`. Applies to kept sign-ins too. `auth.remember_days` no longer exists (1.25.0); a file that still has it is reported by `check`, which points to `auth.remember_hours`. |
| `auth.lockout_threshold` | `8` | Failed passwords before a lockout. |
| `auth.lockout_minutes` | `15` | Lockout duration. |
| `auth.min_password_length` | `12` | Minimum length for new passwords. Values below 12 are raised to 12. New passwords also need a lower-case letter, an upper-case letter, a number and a symbol, must not contain the user name, must not be (or be built from) a common password and must not repeat a character 4 times in a row ([ADMINISTRATION.md](ADMINISTRATION.md#72-creating-accounts)). |
| `auth.ip_block_threshold` | `10` | Failed sign-ins in a row from one client address (IPv6: per /64) that block it. A successful sign-in from the address resets the count. `0` turns address blocking off. |
| `auth.ip_block_window_days` | `30` | Only failures from the last N days count toward `ip_block_threshold`. |
| `auth.ip_block_days` | `30` | How long a block lasts. `0` = until an administrator unblocks it (Admin > Blocked addresses or `ip unblock`). |
| `auth.ip_block_exempt` | `[]` | Addresses or CIDR networks that are never counted or blocked. `server.trusted_proxies` are always exempt. |
| `notify.allow_private_targets` | `false` | Personal notification webhooks may only reach public internet addresses. Every resolved address is checked. Loopback, private, link-local, CGNAT, reserved, multicast and unspecified targets (including IPv4 embedded in IPv6) are refused, both when the webhook is saved (`400 webhook_blocked`) and when it is sent. Requests go to the checked IP, never follow redirects and ignore proxy environment variables. Set `true` only if users really need internal targets, such as a self-hosted ntfy on the LAN. |
| `host_tasks.enabled` | `true` | Turns the admin host-task view on or off (Windows only). |
| `host_tasks.path_filter` | `\*` | Task Scheduler folder filter. `\Microsoft\*` is always excluded. |

Fixed limits (not configurable): 2 MiB JSON bodies, 64 MiB WebSocket frames, 12 MiB live buffer per session,
256 MiB total, login limits of 40 attempts per 5 minutes per IP and 10 per 5 minutes per IP+username (wrong TOTP
codes count toward the account lockout and the address block like wrong passwords), worker logs rotated at 10 MiB with 3 backups (checked
before each worker start), audit rows kept for 365 days (older rows are deleted at startup).

API tokens (Settings > Account > API tokens) are sent as `Authorization: Bearer gwt_...`, for REST calls and for
the `/ws` handshake of non-browser clients. They are never accepted in a URL. A user's tokens are revoked when the
password is changed, set or reset, and when the account is disabled. See [API.md](API.md).


### `guard` keys (prompt guard, since 1.14.0)

| Key | Default | Meaning |
|---|---|---|
| `guard.threshold` | `0.5` | Block when the classifier's malicious probability is at least this. A team can have its own (team policy `guard.threshold`, 0.5-0.99, since 1.18.1); the administrators' guard always uses this one. |
| `guard.min_chars` | `16` | Shorter text is not classified (rules still apply). |
| `guard.window_tokens` | `128` | Tokens per classifier window (the model reads at most 512; shorter windows are much cheaper on a CPU). |
| `guard.window_overlap` | `16` | Tokens shared by consecutive windows. |
| `guard.max_windows` | `48` | Windows scored per text (every window since 1.15.1); a text needing more is not inspected (guarded messages refused, tool calls asked). |
| `guard.max_input_chars` | `16000` | Longer text is not classified: a guarded message is refused before any work, a tool call is never auto-approved (1.15.1). |
| `guard.timeout_ms` | `10000` | Slower = unavailable: allowed (fail open) and audited (was 3000 before 1.15.1). |
| `guard.rules_timeout_ms` | `1500` | Deadline for the rule sets (run in child processes since 1.15.1); slower = blocked (fail closed). Since 1.28.1 it covers the matching only: starting a matcher process is bounded separately (`rulematch.READY_SECONDS`, 20 s) and is never counted against it. |
| `guard.rule_matchers` | `2` | Matcher processes (since 1.28.1; more = more concurrent rule checks). Each is kept warm, so a check does not pay a process start-up; a change needs a gateway restart. |
| `guard.load_timeout_s` | `60` | Longest wait for the model to load on first use. |
| `guard.threads` | `4` | ONNX Runtime threads per inference (capped at the CPU count). |
| `guard.cache_size` | `2048` | Scores remembered by content hash. |
| `guard.warm_up` | `true` | Load the model at start-up (and after a settings change) when some guard is on. |
| `guard.model_dir` | `<system_dir>/models/prompt-guard-2-22m` | Where the model package is installed. |
| `guard.model_url` / `guard.model_sha256` | empty | Override of the pinned package (the GitHub release asset `prompt-guard-2-22m-onnx-1`, see ADMINISTRATION 9.10), for example an internal https mirror; set both. |

Classification endpoint (since 1.20.0, ADMINISTRATION 9.11). Goose's own prompt injection detection asks it:

| Key | Default | Meaning |
|---|---|---|
| `guard.classifier_port` | `8711` | Loopback port of the classification endpoint (`http://127.0.0.1:<port>/classify`). `0` = no endpoint: Goose-native detection then uses its patterns only. The address is always `127.0.0.1`. |
| `guard.native_profile` | `true` | Whether Goose Web applies Goose-native security to the administrator's own (native) Goose profile, the one Goose Desktop, the CLI and scheduled recipes share. `false` = that profile is never changed; members' profiles are still managed. The project's test suite sets it to `false` (`GOOSE_WEB__GUARD__NATIVE_PROFILE=false`), so a gateway started by a test never touches a real Goose profile; do the same for any throwaway gateway whose administrator uses your real Goose folder. |
| `guard.classifier_timeout_ms` | `4000` | The endpoint answers within this or with `503` (Goose waits 5 s and does not retry; 200 to 4900). A slow answer does not mark the classifier unavailable; the score is cached for Goose's next request. |
| `guard.classifier_max_pieces` | `4` | A text longer than `guard.max_input_chars` is scored in this many consecutive pieces at most. A text that needs more is refused (`413`) and never reported safe; Goose then uses its patterns for that call. |
| `guard.classifier_max_body_kb` | `256` | Larger request bodies get `413`. |
| `guard.classifier_rate_per_minute` | `600` | Requests per profile per minute; beyond it `429`. |
| `guard.native_env` | `true` | Since 1.29.0 (spec 043). Whether Goose Web pins Goose's master switch `SECURITY_PROMPT_ENABLED_OVERRIDE=true` in the Windows user environment of the gateway's account while prompt injection detection is on (Admin > Security, *Pin the switch in the environment*), so Goose Desktop, the CLI and scheduled tasks started afterwards cannot be switched off by an edit of `config.yaml`. `false` = the user environment is never touched (workers still get the switch in their own environment). The test suite sets it to `false` (`GOOSE_WEB__GUARD__NATIVE_ENV=false`). The pin goes to the gateway account's user environment even when the native profile is not that account's own Goose profile (a custom native root, a throwaway or test gateway); it then forces detection on for every Goose that account starts. Set `false` for such gateways. |
| `guard.native_check_minutes` | `5` | Since 1.29.0. How often the administrator's Goose profile (settings, the environment pin, Code Mode) is compared with Admin > Security and put back when changed elsewhere. A check that finds nothing does not start Goose. `0` = only at start and when the settings change. |
| `guard.result_max_pieces` | `4` | Since 1.29.0. Guards with *Check tool results* on score a tool result in at most this many pieces of up to 8,000 characters (the first ones and the last one); the middle of a longer result is not inspected (audited `guard.not_inspected`). |

### `update` keys (updating from the browser, since 1.29.0)

| Key | Default | Meaning |
|---|---|---|
| `update.enabled` | `true` | Admin > Settings > Updates may start an update. `false` = the page only shows the version. |
| `update.repository` | `GhostNet117/Goose_Web_UI` | `owner/name` of the repository releases come from. The install folder's git `origin` must be this repository, or the page refuses. Only config.yaml sets it - nothing typed in the browser changes where code comes from. |
| `update.host` | `github.com` | The host the repository must be on: the origin's host must be this one. Only `https://`, `ssh://` and `user@alias:path` origins name a host; for the ssh forms it is the `HostName` a plain `~/.ssh/config` gives the alias - a file with anything else (quotes, `Match`, `Include`, proxies, options outside a short list) names none and the update is refused (ADMINISTRATION 20.1). A configuration check, not a boundary against someone who can write the gateway account's files. `*` = any host or a local path (private mirrors, tests). |
| `update.wait_hours` | `12` | `upgrade.ps1 -WaitHours`: how long the update waits for nothing to run in Goose Web before it gives up (0 to 72). It never interrupts running chats. |
| `update.require_signed_tags` | `false` | `true` = a release tag must pass `git verify-tag` (signed tags, with the signer's key known to git) before the update starts, and the signed tag must name exactly that release and commit. Any key in the gateway account's GnuPG keyring counts as a signer: keep only the release signer's key there. |

### `goose_update` keys (the Goose binary half of Updates, since 1.30.0; on Linux since 1.31.0)

| Key | Default | Meaning |
|---|---|---|
| `goose_update.script` | `""` | Windows: the box's own Goose installer script (PowerShell, `-Version X.Y.Z [-Force] -Log PATH`). Empty = not configured (the page says so). Linux ignores it: the root-owned worker `/usr/local/lib/goose-web/goose-update-worker.sh` (installed by `scripts/install.sh`) replaces `goose.binary`, or the gateway does when the binary's folder is writable by its account. |
| `goose_update.repository` | `block/goose` | `owner/name` the newest Goose release is read from (`api.github.com/repos/<repo>/releases/latest`). On Linux the release's `goose-<arch>-unknown-linux-gnu.tar.gz` asset is downloaded and its `digest` (SHA-256) must match. |

`goose.binary` (section `goose`): the goose CLI the gateway runs. On Linux the Goose half of Updates needs an
absolute path here (the binary's folder is where the replacement goes).

### `host_tools` keys (host tools, since 1.26.0)

Servers the gateway runs for sandboxed members, outside their sandbox, lent to the teams that have them, tool by tool
(ADMINISTRATION 11.9). Defined only here - never from the web page; Admin > Teams gives a defined host tool to a team.

| Key | Default | Meaning |
|---|---|---|
| `host_tools.idle_minutes` | `10` | A member's host-tool process stops after this long without a call (it starts again at the next one). |
| `host_tools.max_calls_per_minute` | `60` | Tool calls per member and host tool per minute; more are refused. A definition may set its own. |
| `host_tools.max_concurrent` | `4` | Tool calls at once per member and host tool. A definition may set its own. |
| `host_tools.servers` | `{}` | `<name>: {...}` per host tool. The name: 1-40 lower-case letters, digits or `-`; not the name of a Goose extension Goose Web manages. |

Each definition:

| Key | Meaning |
|---|---|
| `from_extension` | The key of one of the gateway administrator's own Goose extensions (a command extension of the native profile): its command, arguments and variables (`envs`; not `env_keys`) are used. The host tool follows that extension: a change there applies at the next start of a member's process. |
| `command` | Instead of `from_extension`: `[program, arguments...]`, the program with its full path. |
| `tools` | Required: the tools members may use. Every other tool of the server is hidden and refused. |
| `env` | Extra variables for the server; `{service_dir}` = `<system_dir>\host-tools\<name>\<member>` (its working folder). |
| `timeout` | Seconds per call (default: the extension's timeout, else 300). |
| `description` | What members see (default: the extension's description). |
| `max_calls_per_minute`, `max_concurrent` | Limits of this host tool. |

```yaml
host_tools:
  servers:
    docs:                                  # members see an extension "docs" with two tools
      from_extension: docs                 # your own Goose extension of that key
      tools: [docs_search, docs_page]
```

A host tool is not started (and the team page says why) when a folder of its program, scripts, interpreter or a path
in its variables can be changed by Everyone, Authenticated Users, Users or Interactive, or lies below a folder those
groups may rename or re-permission.

### `elsewhere` keys (Working elsewhere, since 1.16.0)

Administrators of the native profile see, read-only, the sessions Goose Desktop, the goose CLI or a scheduled job is
running in it (ADMINISTRATION 15.1). The native `sessions.db` is only read, only when it changed, and only while an
administrator has Goose Web open.

| Key | Default | Meaning |
|---|---|---|
| `elsewhere.enabled` | `true` | Show the list (false = never read the native sessions database for it). |
| `elsewhere.poll_seconds` | `20` | How often the database's size and time are checked (minimum 5); it is queried only when they changed. |
| `elsewhere.active_minutes` | `5` | A prompt or tool result the model has not answered for this long no longer counts as running. |
| `elsewhere.stale_minutes` | `30` | A tool call without any write for this long no longer counts as running. |
| `elsewhere.done_hours` | `24` | Sessions that finished elsewhere while nobody had Goose Web open are looked for this far back (they then join Done). |
| `elsewhere.max_items` | `40` | Entries (groups) in Working elsewhere, and Done-elsewhere groups kept (the oldest is marked read beyond that). |

### Thinking effort (since 1.16.1)

Goose Web has no key of its own for this; it uses Goose's `GOOSE_THINKING_EFFORT` and Goose's per-model settings.

- **New chats get the highest effort the model offers.** Without a pick on the New chat screen, Goose Web sets the
  new chat to `max`, or to the top of the list Goose offers for that provider and model when it has no `max`
  (ranking `off < none < minimal < low < medium < high < xhigh < max`). A level the user picks (New chat screen or the
  chat header) wins.
- **Isolated profiles** get `GOOSE_THINKING_EFFORT: max` at provisioning when they have no value. A value the member
  saved in **Settings > Preferences > Default thinking effort** is kept. This default applies to that profile's
  schedules and recipes too.
- **The native profile** (and Goose Desktop / the CLI on that Windows account) uses Goose's own config. Set its
  default with **Settings > Preferences > Default thinking effort** as an administrator, or with Goose's own tools;
  never by editing `config.yaml` while Goose runs. `max` is safe for every model: Goose clamps it per model
  (OpenAI catalog models: `max`, else `xhigh`, else `high`; xAI, Google and Ollama: `high`; Anthropic: adaptive
  effort `max`, or a 32,000-token thinking budget capped to fit `max_tokens`; models with a `low|high|max` menu,
  e.g. Kimi K3: `max`).

**Models that never receive an effort from Goose.** On the OpenAI engine (the built-in `openai` provider and custom
providers with `"engine": "openai"`), Goose 1.50 to 1.59 send `reasoning_effort` only for OpenAI reasoning models and
xAI Grok. Any other model behind an OpenAI-compatible endpoint - for example GLM or DeepSeek served by a LiteLLM-based
gateway - gets no effort field at all, whatever the picker says; the model runs at the gateway's or vendor's default.
Goose Web marks these models in the New chat picker ("Effort set by the provider configuration, not per chat"; the
gateway reads each custom provider's `engine` from `custom_providers/*.json` to decide).

To give such a model a fixed effort, add a static `request_params` object to its entry in the custom provider file
(`<profile>/config/custom_providers/<id>.json`; native: `%APPDATA%\Block\goose\config\custom_providers\`). Goose
merges it into every request body for that model (Goose 1.50 and later; `messages`, `model`, `stream` and
`stream_options` cannot be overridden). The picker does not change it. Field names and values are the model
vendor's, not Goose's:

```json
{
  "name": "custom_gateway",
  "engine": "openai",
  "base_url": "https://llm-gateway.example.com/v1",
  "models": [
    { "name": "deepseek-v4.1-flash", "context_limit": 1000000, "reasoning": true,
      "request_params": { "thinking": { "type": "enabled" }, "reasoning_effort": "max" } }
  ]
}
```

- DeepSeek (OpenAI format, vendor API): `thinking: {type: enabled|disabled}` and `reasoning_effort: low|high|max`.
  A self-hosted vLLM route usually takes the same switches inside `chat_template_kwargs` instead (for example
  `"chat_template_kwargs": {"thinking": true, "reasoning_effort": "max"}`); check the route's documentation. Other
  vendors use their own field names. Never add `thinking_effort`: Goose forwards unknown fields literally.
- **Output length.** A custom provider model entry has no max-output field in Goose 1.57. On the OpenAI engine Goose
  sends `max_tokens` (`max_completion_tokens` for OpenAI reasoning models) only when `GOOSE_MAX_TOKENS` or Goose's
  model catalog supplies a value, otherwise the server decides; a declared `request_params` value replaces Goose's.
  For an adversary review sent to the reviewer model (Admin > Security, spec 051), a declared `max_tokens` /
  `max_completion_tokens` is a cap: the review is sent with the smaller of Goose's limit and the declared one, in
  every limit key that is sent - the keys Goose sent or the route declares (1.32.0, security loop 2 round 3); with
  nothing declared Goose's limit stands. A declared `null` is no cap: it does not remove Goose's limit from a review -
  the review carries Goose's limit (or a smaller declared one) in every limit key the route declares, also one
  declared `null` (with no limit from Goose and no number declared, the `null` is sent as it is). A review the cap
  cuts short is no ALLOW: unless its first line already says BLOCK (which counts), the chat's own model reviews that
  tool call instead.
  On a vLLM-served model whose input and output share one window, `"max_tokens": null` and
  `"max_completion_tokens": null` remove a `GOOSE_MAX_TOKENS` cap for that model (not from a review, above), so a
  reply may use what the prompt leaves of the window; a fixed value as large as the window would be rejected (prompt
  plus `max_tokens` must fit).
- A LiteLLM-based gateway rejects or drops optional fields a route does not list in its `supported_openai_params`
  (see the gateway's model list); send only the fields the route supports, and check one small request (HTTP 200,
  and `usage.completion_tokens_details.reasoning_tokens` when the gateway reports it).
- Goose 1.57's custom provider editor (Goose Web Settings > Models & Providers, ACP `providers/custom/update`) keeps an existing `request_params` when it saves the provider but cannot add or change
  one. Edit the file while Goose is closed (Desktop, CLI and the Goose Web worker of that profile), keep a backup,
  and restart the worker afterwards (Admin > Workers). For isolated profiles, a team provider (ADMINISTRATION 9) can
  carry the same JSON.

## 3. Command line

`python -m goose_web [--config FILE] <command>` (or the `goose-web` script). With no command it runs `serve`.

| Command | Flags | What it does |
|---|---|---|
| `serve` | `--host`, `--port` (a `--host` value also joins the Host allow-list) | Runs the gateway. It first checks the token (`winsec.ensure_unelevated`): when elevated on Windows it relaunches itself with a normal-user, Medium-integrity token (exit 3 if it cannot); on Linux it refuses to run as root. On any system other than Windows or Linux it refuses to start (Goose Web runs on Windows and Linux since 1.31.0; macOS has no per-user sandbox). Logs go to `<system_dir>/logs/gateway.log` (5 MB x 5) and to stderr. |
| `init` | `--admin NAME` (default: current OS user), `--password PW`, `--password-file FILE` (first line of FILE, `-` = stdin), `--native-root auto\|fresh\|PATH` (default `auto`), `--force` | Creates the database and the first admin (local, `must_change_pw`, profile mode `native`), creates the team **Everyone** (with nothing allowed, like every new team) and makes it the default team. Without `--password`/`--password-file` it generates a **random 20-character initial password and prints it once**. Only its hash is stored and it is not shown again. If you lose it, run `user reset`. A given password that does not meet the password rules only triggers a warning, because it must be changed at first sign-in anyway. `auto` uses Goose's default profile folder if it has a `config` subfolder, otherwise `fresh` (`<profiles_root>/appdata` with `config/`, `data/`, `state/`). A path ending in `config` is accepted and its parent is used. Without `--force`, an existing database is left as it is. |
| `user list` | | Lists users. |
| `user add NAME` | `--password`, `--admin` | Creates a local user (temporary password printed if none is given, change forced). |
| `user reset NAME` | `--password` | Sets a temporary password (printed), forces a change, unlocks the account, switches it to local auth, signs it out everywhere and revokes its API tokens. Use it if the initial admin password is lost. |
| `user reset-totp NAME` | | Removes the user's two-factor (lost authenticator), unlocks the account, signs it out everywhere and revokes its API tokens; audited as `user.totp.reset`. Same as Admin > Users > Reset two-factor, and the way back in when the only admin lost their authenticator. |
| `ip list` | | Lists client addresses blocked after failed sign-ins and addresses that are collecting failures (count, last user name tried, end of the block). |
| `ip unblock ADDRESS` | `--all` | Ends the block of ADDRESS (an IPv6 address unblocks its /64) and clears its count, or with `--all` every block and count; audited as `auth.ip.unblocked`. Works while the gateway runs (it re-reads the blocks within 15 seconds), so it is the way back in when the admin's own address is blocked. |
| `check` | | Diagnostics: version, config file, goose binary and version, OS user and integrity (fails if elevated), profiles root, Goose Desktop running (Windows), whether the port is free, and (Windows, information only) the logon task that autostarts this install, and the sandbox (MXC available, or why sandboxed workers would not start). Exit code 1 if something is wrong. |
| `tls` | `status \| renew \| export-ca FILE \| trust` | Built-in HTTPS (ADMINISTRATION 6.3): show the mode, certificate, names and fingerprints (creates the certificate when the mode is self-signed); renew the server certificate now; copy the local CA certificate to FILE; trust the CA for the current Windows user. |
| `sandbox` | `status \| install-mxc [--if-missing] [--file TGZ] [--force] \| remove USER \| remove --all` | Sandbox (ADMINISTRATION 11.6): `status` shows the backend, fallback, MXC (executor, signature, Windows build, probe, availability) and every AppContainer with its SID and grants; exit 1 when sandboxed workers cannot start. `install-mxc` installs the pinned MXC executor (download or a local package; npm integrity, SHA-256 and signature checked; exit 3 when a check fails, 4 on a network or disk error). `remove` revokes one user's (or every) AppContainer grants and deletes the container; `--all` also deletes leftover MXC policy files. |
| `native-hints` | `status \| enable USER [--team NAME] [--adopt] [--doc-name NAME] \| disable` | Managed native hints (ADMINISTRATION 10.1): Goose Web writes the native admin's composed hints (personal, assigned, team documents) into the native profile's `config/.goosehints`, which Goose Desktop, the CLI and schedules on that account load too. The file starts with the precedence note, with no header (since 1.28.2), and the gateway brings it up to date at every start. `--team` puts the user in that team (created if missing); `--adopt` keeps the current file as a library document (not a file Goose Web wrote). Audit `hints.native.managed` / `hints.native.unmanaged`. |
| `native-root` | `[PATH]` | Without PATH: show the native Goose profile (Goose appdata folder). With PATH: move the native profile to that folder (must contain `config\`), update every native user that used the old one, audit `system.native_root`. Files are not copied. Restart the gateway afterwards. |
| `gateway` | `status \| drain \| undrain`, `--seconds N` (drain, default 120, max 900), `--reason TEXT`, `--timeout S` (default 20), `--json` | 1.16.0: asks the running gateway what is running (every turn in every worker, pending permission requests, direct tool calls, scheduler jobs inside a gateway worker), through files in `<system_dir>/run/`. `drain` also refuses new prompts for N seconds and tells every tab (before a restart); `undrain` ends it. Exit 0 = idle (or not running), 3 = busy or unknown (no answer). A gateway older than 1.16 is judged by its herd marks in the database. Used by `scripts\upgrade.ps1` (ADMINISTRATION 20.1). |
| `security` | `status \| on \| off \| rotate-tokens` | 1.20.0, Goose-native security (ADMINISTRATION 9.11): `status` shows Goose's prompt injection detection (threshold, classifier, endpoint), adversary mode and when the native profile was last brought in line (read-only, safe next to a running gateway). `on` / `off` store the choice (`off` also turns adversary mode off, so everything Goose Web wrote is removed); `rotate-tokens` replaces every classifier token. They take effect when the gateway starts (members: at the next start of their agent), or at once with Admin > Security > Apply now. Audited as `goosesec.update` / `goosesec.rotate`. |
| `version` | | Prints the version. |

## 4. Settings stored in the database

Admins change these in the UI (Admin > Settings / Sign-in). They are stored in the `settings` table of
`<system_dir>/goose-web.db` (`api.py: admin_settings`, `admin_auth`, and `auth.py: AuthService`).

| Setting | Default | Meaning |
|---|---|---|
| `native_root` | set by `init` | The admin's native Goose profile folder. |
| `default_team_id` | the Everyone team | The team a new user joins when none is given: users created in the admin UI or API without `team`, users created with `user add`, and users auto-created by LDAP/OIDC when no group or claim maps to a team. Empty = new users have no team (they can sign in but cannot chat). |
| `brand` | `{name: "Goose Web", tagline: ...}` | `name`, `tagline`, `machine` (shown in Herd). |
| `session_hours` | config `auth.session_hours` | 1 to 8 (more is stored as 8). Lowering it cuts the sign-ins that exist to the new lifetime. |
| `remember_hours` | config `auth.remember_hours` | 0 (no "Keep me signed in") or 1 to 24 (more is stored as 24). Lowering it cuts the kept sign-ins that exist; 0 ends them. |
| `idle_minutes` | config `auth.idle_minutes` | 0 (off) or 5 to 480. |
| `guard_admin` | off | The administrators' Goose Web guard (Admin > Security > Goose Web guard > Administrators): `enabled`, `check_input`, `rulesets`, `on_block`, and `fail_closed` / `check_results` (stored only when on). Prompt-guard rule sets are in the `guard_rulesets` table. |
| `goose_security` | not stored = the defaults | Goose-native security (1.20.0, Admin > Security and Admin > Adversary rules, `goose-web security`): `enabled` (default `true`), `threshold` (`0.8`, 0.01-1.0, lower = stricter), `classifier` (`true`), `adversary: {members: false, native: false, tools: ["shell"], rules: "", reviewer: {route: "", model: ""}}` (`reviewer`, 1.32.0: the model gateway route and model that answers sandboxed members' reviews where their team may use them; both empty = each chat's own model; a chosen one must be a route of the running model gateway that serves the model, else `400 bad_settings`), `pinEnvironment` (`true`) and `blockCodeMode` (`false`). Not stored until an administrator or the installer chooses; a stored choice survives upgrades. |
| `goose_security_key` | created on first use | Key the classifier tokens are derived from (HMAC-SHA256). It never leaves the database; `goose-web security rotate-tokens` replaces it. Treat a database copy as a secret, as before. |
| `goose_security_state` | - | Outcome of the last apply to the native profile: `{native: {ok, error, at, goose, changed, adversary, adversaryHash, tokenFp}}`. No token, no rules text. |
| `allow_self_totp` | `true` | When false, non-admins cannot set up or enable TOTP themselves (`403 totp_self_disabled`). Admins can always enrol. |
| `require_totp_admins` | `false` | Admins cannot turn off their TOTP. It can only be switched on by an admin who already uses TOTP (`409 totp_needed_first`). The login response and `/api/me` report `totpEnrolmentRequired` for an admin without TOTP. Enrolment is not yet forced at sign-in. |
| `peers` | `[]` | Herd peers: `{name, url, token, verifyTls}` (max 50). The gateway calls `<url>/api/herd` with `Bearer <token>`. Tokens are masked in reads. |
| `max_upload_mb` | not stored = `server.max_upload_mb` | Largest file upload in MB (Admin > Settings > Files and chats, spec 039), 1 to 5120; more is stored as 5120, less as 1. Saving an empty value goes back to the configuration. |
| `retention_days` | not stored = `retention.chat_days` | Days without use after which a chat and its uploads are deleted (spec 040); 0 = never, at most 3650. |
| `retention_armed_at` | not stored = automatic deletion not in force | Set when an administrator confirms the period (saves it in Admin > Settings, or **Start automatic deletion**); never set by itself, so an upgrade deletes nothing until then (M-3). The first automatic sweep runs a day later; a changed period sets it again (Run now does not wait). `retention_confirmed_by` holds who confirmed. |
| `retention_last` | - | Summary of the last retention sweep: `{at, days, chats, files, bytes, busy, more, manual, by, errors}`. |
| `files_switches_applied` | - | Spec 041: when the gateway turned the two Files switches (`files`, `files_manage`) on for the teams that existed before 1.28.0 (once; each team audited `team.update` by the system). Deleting it makes the next start do it again for teams that lack the keys (a switch an administrator turned off is kept). |
| `auth` | see below | Sign-in methods. |

`auth` (`auth.py: DEFAULT_AUTH`). Secrets are write-only: reads return `********`, and saving `********` keeps the
stored value.

| Key | Default | Meaning |
|---|---|---|
| `localEnabled` | `true` | Local passwords for non-admins. Local admins can always sign in. |
| `ldap.enabled` | `false` | LDAP/AD sign-in for unknown usernames and for users with `auth_source = ldap`. |
| `ldap.label` | `Active Directory` | Button label. |
| `ldap.url` | `""` | `ldap://host` or `ldaps://host`. |
| `ldap.bindDn`, `ldap.bindPassword` | `""` | Service account used for the search. |
| `ldap.userBase` | `""` | Search base. |
| `ldap.userFilter` | `(&(objectClass=user)(sAMAccountName={username}))` | `{username}` is escaped with `escape_filter_chars`. |
| `ldap.adminGroupDn` | `""` | `memberOf` value that makes the user an admin (native admins are never demoted). |
| `ldap.groupTeamMap` | `{}` | `{groupDn: teamId}`. One team per user: the mapped team replaces the previous one, and when several groups match the first one wins (audit `user.team.directory`). |
| `ldap.startTls` | `false` | StartTLS on `ldap://`. |
| `ldap.caFile` | `""` | CA bundle for a private CA. TLS uses certificate checking (`CERT_REQUIRED`). |
| `ldap.allowInsecure` | `false` | A plain `ldap://` URL without `startTls` is refused when the settings are saved (`400 bad_config`) and at sign-in (`503 ldap_insecure`, no bind is attempted), because it would send passwords in clear text. Setting this to `true` (admin UI checkbox "Allow unencrypted LDAP (not recommended)") allows it anyway. |
| `ldap.autoCreate` | `true` | Create users at their first sign-in. |
| `oidc[]` | `[]` | Providers: `id` (safe name), `label`, `issuer` (discovery at `<issuer>/.well-known/openid-configuration`), `clientId`, `clientSecret`, `scopes` (default `openid profile email`), `adminClaim`, `adminValue` (if empty, the claim must be `true`), `teamClaim` (matched against team names; the first match becomes the user's one team), `autoCreate` (default true), `stripDomain` (default true: `alice@x` becomes `alice`). Redirect URI: `<public_url>/api/auth/oidc/<id>/callback`. **Needs `server.public_url`.** An OIDC account is bound to the issuer + subject (`sub`) of its first sign-in. Existing unbound OIDC users are bound at their next sign-in. Another identity for the same name gets `oidc_conflict`, and local and LDAP accounts with that name are never taken over. |
| `oidc[].allowInsecure` | `false` | Since 1.23.0 a provider whose issuer or whose authorization, token or user-info address is not `https://` is refused when the settings are saved (`400 bad_config`) and at sign-in (`400 oidc_insecure`): the identity token is not signature-checked, the TLS check stands in for it. `http://` to this machine itself (`localhost`, `127.x`, `::1`) is allowed. `true` (a real boolean) accepts plain http for this provider - only on a network you trust. |

## 5. Policies and teams

Policies apply to non-admins only. Admins get every permission with no lists and no run limit (`ADMIN_POLICY`).
Since 1.5.0 policies follow least privilege: a missing or false switch is off, an empty `allowed_modes`,
`allowed_providers` or `allowed_models` list allows **nothing**, and the value `"*"` (shown as **Any** in the admin
UI) allows everything. Keys of a team's `policy` (`goose_web/policy.py`):

| Key | Type | New team | Allows |
|---|---|---|---|
| `recipes_edit` | bool | false | save/delete recipes, recipe and subrecipe sources |
| `skills_edit` | bool | false | create/update/delete/import skill, agent and project sources |
| `extensions_edit` | bool | false | add/remove/enable extensions, pick extensions for a new session |
| `providers_edit` | bool | false | custom providers, provider config and secrets, defaults, model downloads, onboarding import |
| `schedules` | bool | false | create/update/delete/pause/run schedules |
| `apps` | bool | false | import/delete MCP Apps, direct `tools/call` |
| `prompts_edit` | bool | false | system prompts |
| `hints_edit` | bool | false | personal goose hints ("Members may add personal hints"); when false, personal hints are left out of the composed hints |
| `tools_permissions` | bool | false | per-tool permission settings |
| `config_edit` | bool | false | raw config read/write (treat it like `allow_shell`); `CONTEXT_FILE_NAMES` stays locked |
| `allow_shell` | bool | false | shell/code extensions (`developer`, `computercontroller`, `code_execution`, `orchestrator`), stdio MCP extensions, per-session MCP servers |
| `notify_webhook` | bool | false | a personal notification webhook |
| `allowed_modes` | list | `[]` = none | Goose modes (`session/set_mode`, `mode` option, `GOOSE_MODE`); `["*"]` = any |
| `allowed_providers` | list | `[]` = none | providers (`provider` option, `GOOSE_PROVIDER`, `defaults/save`); `["*"]` = any |
| `allowed_models` | list | `[]` = none | models (`model` option, `GOOSE_MODEL`, `defaults/save`); `["*"]` = any |
| `allowed_roots` | list | `[]` | team locations (*Read & write*) besides the user's workspace and the team folder that members may read AND write; absolute paths only, no `"*"`, no device path (`400 bad_folder`). Since 1.32.0 a network share on Windows (`\\server\share[\folder]`, stored in that form) is accepted under the rules of ADMINISTRATION 9.9g (1.30.0 and 1.31.0 refused every network path); on Linux add a mounted share's mount point |
| `read_roots` | list | `[]` | extra folders members may only read (1.25.0): list, open, download, chat there, let the agent read; same rules as `allowed_roots`. Read-only wins: a folder in both lists, or a writable folder that contains a read-only one, is only read. A read-only folder inside a folder the same team can write is refused (`400 bad_folder`). Since 1.32.0 a network share on Windows is accepted as for `allowed_roots`, and a read-only location inside a writable one is found also when the two spell the same server differently |
| `root_labels` | object | not set | the names members see for the team locations (1.32.0, spec 051): `{folder: name}`, a name is 1 to 60 printable characters (white space collapsed); a network folder is keyed in its canonical form; a save keeps only the names of folders in the team's lists. Shown in the folder picker and on the Files page instead of the folder's own name |
| `provider_groups` | object | not set | provider aliases the members' chat pickers show (1.25.0): `{groups: [{id, name, members: [{provider, prefix}]}], modelNames: {model id: name}}`, cleaned like a person's own groups (50 groups, 100 providers each, a provider in one group only). A display rule: the allowed lists are still checked on the real provider and model |
| `max_concurrent_runs` | int | 3 | running agents per profile (0 = no limit; not set = 3) |
| `default_provider`, `default_model` | string | not set | the team default model, written into members' profiles (new members, and members still on the previous default) |
| `share_folder` | string | not set = `<profiles_root>/_teams/<team id>` | the team's shared folder; must be an absolute local path (`400 bad_folder`); a network (UNC) or device path is refused (1.30.0) and one already stored is left out of the members' folders; add a share as a team location instead (1.32.0) |
| `deny_roots` | list | `[]` | folders members may not reach at all (1.31.0, spec 048): **DENY WINS** over `allowed_roots`, `read_roots`, the team folder and the workspace - also for a sub-folder of a granted folder. Absolute paths only, no `"*"` (`400 bad_folder`); since 1.32.0 also a folder inside a network share on Windows (ADMINISTRATION 9.9g), never the share root; refused as a deny: a drive or share root, the profiles root or a folder above it, the system folder, a native Goose profile, the team's own folder. Enforced in the file API (hidden and refused), `policy.path_allowed`, and the MXC sandbox as `deniedPaths` (Windows and Linux). A folder both granted and denied is removed from the grants when saved. A folder that holds (or lies inside) a denied folder cannot be renamed, moved or deleted through the Files page. With `sandbox.backend: appcontainer` a member with denied folders fails closed (the AppContainer backend cannot enforce a deny); the team page and `goose-web check` warn |
| `network` | string | not set = `sandbox.network` | this team's sandbox network (1.31.0): `none`, `internet` or `internet+lan`; anything else is `400 bad_network`. Used for the member's egress proxy in `context.sandbox_spec` (and audited like `sandbox.network`) |

How the effective policy is built (`effective_policy`):

- **Admins**: `ADMIN_POLICY`; teams and overrides are ignored.
- **No team**: `DEFAULT_POLICY` (everything off, nothing allowed) and `chat_blocked` is set: the user can sign in
  and read chats but `session/new`, `session/fork` and `session/prompt` are refused.
- **One team** (a user has at most one): the team's policy laid over `DEFAULT_POLICY`. If the team allows no
  providers, models or modes, `chat_blocked` is set as well.
- **User overrides** (`policy_overrides`, Admin > Users) replace single keys last.

Every ACP method a non-admin sends goes through `policy.check`. Methods that are not on the list are denied. A
prompt in an existing chat is also refused when the chat's current provider, model or mode is not allowed
(`check_session_choice`).

Upgrading from 1.4 converts the stored policies once (schema version 4, `meta` key `policy_model` = 2): each team is
completed with the 1.4 defaults, empty mode/provider/model lists in teams and user overrides become `["*"]`, and a
user in several teams keeps the team with the lowest id (audit `team.migrate.membership`). See
[ADMINISTRATION.md](ADMINISTRATION.md#98-upgrading-from-14-the-policy-migration).

Since 1.14.0 a team policy may carry `guard` (prompt guard): `{enabled, check_input, rulesets: [id], trusted_extensions: [name], on_block: "notify"|"silent", auto_approve, threshold}` (`threshold` since 1.18.1: the team's classifier threshold, 0.5-0.99, `null` = `guard.threshold`). Missing = off. While it is on, `allowed_modes` loses `auto` and `smart_approve` (ADMINISTRATION 9.10). Command line: `goose-web guard status | install-model [--file ZIP [--sha256 HEX]] [--if-missing] [--force] | remove-model` (without `--file` it downloads the pinned package; `HTTPS_PROXY` / `NO_PROXY` apply; since 1.18.1 a running gateway notices a removed model at its next check and fails open, no restart needed).

## 6. Profile layout

`goose_web/profiles.py`:

```
<profiles_root>/
  _system/                      config.yaml, goose-web.db (+ -wal/-shm)
    logs/                       gateway.log, worker-<user>.log
    library/teams/<id>/recipes/ team recipes (on members' GOOSE_RECIPE_PATH)
    backups/native-hints/       copies of the admin's native .goosehints before each rewrite
  _teams/<team id>/             a team's shared folder (unless the team sets share_folder)
  <user>/                       one isolated profile = GOOSE_PATH_ROOT of that user's worker
    config/                     config.yaml, secrets.yaml, .goose-web-hints.md (composed), custom_providers/, recipes/, skills/
    data/                       sessions/sessions.db, logs/ (written by Goose)
    state/
    workspace/                  default folder for new chats
    .goose-web/managed.json     what the gateway provisioned
  _deleted/<user>-<timestamp>/  archived profiles of deleted users
  appdata/                      the admin's profile on a fresh install (init --native-root fresh)
```

- **Native profile** (`profile_mode = native`, admins only): the admin's existing Goose profile, used in place.
  The gateway never provisions it. It only writes there when the admin saves their own hints in the UI (after a
  backup). When the folder is Goose's default location, `GOOSE_PATH_ROOT` is not set for that worker.
- **Isolated profile**: created at the first sign-in. The first provisioning copies the base platform extensions
  (`todo`, `skills`, `apps`, `chatrecall`, `summarize`, `extensionmanager`, `analyze`, `memory`, `summon`, `tom`)
  from the admin's config and sets `GOOSE_MODE: approve`. Without `allow_shell`, `developer`, `computercontroller`,
  `code_execution`, `orchestrator`, `summon` and `scheduler` are written disabled and team command extensions are
  left out; `extensionmanager` needs `extensions_edit` and `allow_shell` (ADMINISTRATION 11.1).
  After that, team items (recipes, skills, extensions, providers, with secrets copied from the source profile when
  the item came from a profile library), hints and default models are applied on every reprovision. Items the user
  created are never overwritten.
- Isolated workers get `GOOSE_DISABLE_KEYRING=1` (secrets in the profile's `secrets.yaml`), `GOOSE_RECIPE_PATH` =
  their team recipe folders, and no inherited `GOOSE_*` variables except `GOOSE_DISABLE_KEYRING` and
  `GOOSE_TELEMETRY_ENABLED`. They also get `CONTEXT_FILE_NAMES=[".goose-web-hints.md"]` (set after
  `goose.extra_env`), so Goose loads only the composed hints file and ignores `AGENTS.md` and `.goosehints` in
  working folders. Composition order: personal hints (only with `hints_edit`), documents assigned to the user, then
  the team's documents last, as the final word. A `config/.goosehints` written by Goose Web 1.4 is removed.
- Not relocatable by `GOOSE_PATH_ROOT`: Goose's home-folder skill, recipe and agent folders (`~/.agents/skills`,
  `~/.agents/recipes`, `~/.agents/agents` and the `~/.claude`, `~/.goose`, `~/.config/agents` equivalents). They are
  the gateway account's. Sandboxed members' agents cannot read them; without the sandbox every profile's Goose
  loads them (ADMINISTRATION 11.3). Administrators offer skills and recipes from them per team (ADMINISTRATION 9.9).
- Usernames: letters, digits, `.`, `_`, `-`, starting with a letter or digit, up to 64 characters, no Windows device
  names. Reserved names are refused (case-insensitive): `appdata`, `workspace`, `_system`, `_deleted`, `_teams`,
  `library`, `backups`, `logs` (see [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md) GW-04).
- Uploaded file names are sanitised (last path component only, no Windows-invalid characters, no trailing dots or
  spaces, device names such as `CON` get a `_` prefix). An existing file is never overwritten: the upload is saved as
  `name (1).ext`, `name (2).ext` and so on.

## 7. Scheduler ownership

`workers.py: WorkerManager.wants_scheduler`. A worker gets `--enable-scheduler` when:

| Profile | `native_scheduler` | Scheduler runs in the gateway worker |
|---|---|---|
| isolated | (ignored) | always |
| native | `on` | always |
| native | `off` | never (schedules run in Goose Desktop or not at all) |
| native | `auto` | only while Goose Desktop is **not** running |

In `auto` mode the monitor checks every 15 seconds (Desktop detection is cached for 20 s). When Desktop starts or
stops, it restarts the native worker once no run is active, which hands the scheduler over. Desktop counts as
running when a `goose.exe` process exists that is not a CLI binary. A process counts as a CLI binary if its image
path ends in `\resources\bin\goose.exe`, if it is the configured `goose.binary`, or if there is no
`resources\app.asar` next to it. If the detection itself fails, the
gateway logs the error and treats Desktop as running, so the scheduler never runs twice.

Profiles that have jobs in `data/schedule.json` and own their scheduler are started even when nobody is connected,
are not stopped when idle, and are restarted with backoff (up to 5 minutes) after a crash.

## 8. Scripts

| Script | Run as | What it does |
|---|---|---|
| `scripts/install.ps1` | the normal Windows user, **not elevated** (it exits with code 3 when elevated unless `-AllowElevated`) | Creates `.venv` (uv, else `py -3`/`python -m venv`), installs the dependencies from `requirements.lock` with `--require-hashes`, then the package with `--no-deps`. Finds the Goose profile: `-GooseAppData`, else `%APPDATA%\Block\goose` if it has `config\`, else asks (Enter = fresh, `<ProfilesRoot>\appdata`). Writes `<ProfilesRoot>\_system\config.yaml` only if it is missing, and restricts the profiles root ACL to the installing user, SYSTEM and Administrators. Runs `init --admin <-Admin> --native-root <profile>` (random initial password, **shown once at the end of the installer output**, forced change at first sign-in; an existing installation keeps its password), then `check`, then `register-service.ps1` through one elevation prompt. Parameters: `-ProfilesRoot` (`C:\Goose_Web_Profiles`), `-GooseAppData`, `-BindHost` (`127.0.0.1`), `-Port` (8710), `-PublicUrl`, `-TrustedProxy` (added to loopback), `-FirewallRemoteAddress` (`LocalSubnet`), `-TaskPath` (`\GooseWeb\`), `-Admin` (`%USERNAME%`), `-NoService`, `-NonInteractive`, `-AllowElevated`. It never writes into the Goose profile folder. |
| `scripts/register-service.ps1` | elevated | Registers the logon task and the firewall rule (section 9). Parameters: `-User`, `-InstallDir`, `-ConfigPath` (required), `-Port`, `-TaskPath`, `-TaskName` (`GooseWeb_Gateway`), `-FirewallRemoteAddress` (comma separated, `LocalSubnet`), `-NoFirewall`, `-NoTask`. |
| `scripts/uninstall.ps1` | elevated | Stops and removes the task and the firewall rule (`-Port`, `-TaskPath`, `-TaskName`). Profiles, database and logs are kept. |
| `scripts/start-gateway.cmd` | the normal user | Runs `.venv\Scripts\python.exe -m goose_web <args> serve` in the foreground. Pass `--config FILE` or set `GOOSE_WEB_CONFIG`. |

## 9. Windows service model

goose-web does not install a Windows service. `register-service.ps1` creates:

- **A scheduled task** `\GooseWeb\GooseWeb_Gateway` that runs
  `.venv\Scripts\pythonw.exe -m goose_web --config "<config>" serve` in the install folder.
  - Trigger: at logon of that user. The gateway runs while the user is signed in.
  - Principal: that user, `LogonType Interactive`, `RunLevel Limited`, so it gets a normal non-elevated token. The
    script reads the task back and fails if the run level is not Limited.
  - Settings: restart on failure (`RestartCount 999`, every minute), no execution time limit, start when available,
    runs on battery, `MultipleInstances IgnoreNew`.
- **An inbound firewall rule** `GooseWeb-Gateway-TCP-<port>` that allows TCP `<port>` only from
  `-FirewallRemoteAddress` (default `LocalSubnet`). When a reverse proxy fronts the gateway, use only the proxy's IP.

Running as the user with a Limited token keeps every file the gateway and Goose create owned by that user. Elevated
or batch-logon tasks get the full admin token, and files they create become owned by Administrators. If the
gateway is started elevated anyway, it relaunches itself with a normal-user token (`winsec.run_unelevated`) or
refuses to run. Admin > System shows an ownership check of each profile's `config/` folder. Admin > Host tasks
lists the host's scheduled tasks with an elevation warning (`hosttasks.elevation_risk`).
