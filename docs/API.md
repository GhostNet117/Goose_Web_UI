# Goose Web gateway API

This is the contract between the browser SPA (or any API client) and the gateway. All bodies are JSON
(UTF-8). Timestamps are ISO-8601 strings, or Unix seconds where the field name ends in `At` and the value
is a number.

## Authentication

* **Browser:** `POST /api/auth/login` sets the cookie `__Host-gw`, which is HttpOnly, Secure and
  SameSite=Strict. When the gateway is served over plain HTTP on loopback during development, the cookie
  name is `gw` and it is not Secure. Every non-GET request must send the header `X-CSRF-Token: <csrf>`,
  using the `csrf` value from the login response or from `GET /api/me`.
* **Automation:** send the header `Authorization: Bearer gwt_<token>`. Users create tokens in Settings →
  Account → API tokens. Bearer requests need no CSRF header. The same header authenticates the `/ws`
  handshake for non-browser clients (see below). Tokens are never accepted in a URL (`?token=` is not
  supported). A user's tokens are revoked when their password is changed, set or reset, and when the
  account is disabled.
* **Error format:** `{ "error": "<code>", "message": "<human text>" }` with status 400/401/403/404/409/
  413/423/429/500/503. When `GET /api/me` returns 401, the SPA shows the login screen.
* **Host check:** every request (HTTP and WebSocket) must carry an allow-listed `Host` header: the
  `server.public_url` host, `localhost`, `127.0.0.1`, `::1`, the bind address, or a name in
  `server.allowed_hosts`. Other hosts get `400` with the plain-text body `invalid host`. A WebSocket is refused
  with an HTTP 400 denial response where the server supports it, otherwise it is closed with code 1008.
  `GET /healthz` is exempt.
* **Forced password change:** when a login returns `mustChangePassword: true`, every API call except
  `/api/me`, `/api/me/password` and `/api/auth/logout` returns `403 {error:"password_change_required"}`.

## Public endpoints

| Method | Path | Body / result |
|---|---|---|
| GET | `/healthz` | `ok` (text) |
| GET | `/api/auth/config` | `{ brand:{name, tagline}, version, local:true, ldap:{enabled, label}, oidc:[{id,label}], rememberHours }` (`rememberHours` 0 = the sign-in page offers no "Keep me signed in", 1.27.0) |
| POST | `/api/auth/login` | `{username, password, totp?, remember?}` → `{user, csrf, mustChangePassword, totpEnrolmentRequired}` and the sign-in cookie (a session cookie: no `Max-Age`; the sign-in ends on the server after `session_hours`, 8 at most. Since 1.27.0 `remember: true` ("Keep me signed in"; anything else counts as false) while `remember_hours` is not 0: the cookie has `Max-Age`/`Expires` = `remember_hours` (24 at most) and the sign-in lasts that long; send it again with the `totp` code). Errors: `401 invalid_credentials`, `401 totp_required` (ask for the code and resend), `401 totp_invalid` (wrong or already used code; counts toward the lockout), `423 locked`, `429 rate_limited`, `403 ip_blocked` (too many failed sign-ins from this address; while blocked, every request from it gets this 403), `503 ldap_insecure` (LDAP configured without TLS, see `ldap.allowInsecure`), `403 bad_origin` |
| POST | `/api/auth/logout` | `{}` → `{ok:true}` |
| GET | `/api/auth/oidc/{id}/start` | 302 to the IdP. On an error, 302 to `/#/login?error=<code>`, for example `oidc_needs_public_url` (OIDC needs `server.public_url`) |
| GET | `/api/auth/oidc/{id}/callback` | 302 to `/` (or to `/#/login?error=...`, for example `oidc_conflict` when the name belongs to a local/LDAP account or is bound to another issuer + subject) |

## Current user

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/me` | `{user, csrf, policy, team:{id,name}\|null, teams:[{id,name}], scheduler:{enabled, owner, reason}, workspace, version, gooseVersion, isAdmin, totpEnrolmentRequired}`. `team` is the user's one team (`null` = no team); `teams` is the same as a list of 0 or 1 entries, kept for older clients. `policy` is the effective policy: the switches, the lists (`["*"]` = any, `[]` = none), `max_concurrent_runs`, `default_provider`/`default_model`, `team`, `team_folder`, and `chat_blocked`: a reason text when the user cannot chat (no team, or the team allows no providers, models or modes), otherwise empty. Admins always get an empty `chat_blocked`. `totpEnrolmentRequired` is true for an admin without TOTP while "Require two-factor for administrators" is on |
| POST | `/api/me/password` | `{current, new}` → `{ok}`. Signs out your other sessions and revokes all your API tokens. Error: `400 weak_password {problems:[...]}` |
| PATCH | `/api/me` | `{displayName?, email?}` |
| GET/PATCH/PUT | `/api/me/prefs` | free-form JSON for UI preferences: theme, accent, density, fontSize, notifications, sidebar, herd, enterToSend, showTimestamps, codeTheme, pinned, newChat, providerVisibility (1.17.0: `{hidden: [provider ids]}`, cleaned to unique id strings), providerGroups (1.18.0: `{groups: [{id, name, members: [{provider, prefix}]}], modelNames: {model id: name}}`; cleaned: <= 50 groups, <= 100 members each, a provider in one group only, names/prefixes trimmed and bounded, <= 1000 model names). Since 1.18.2 a save is merged, never a replacement: **PATCH** `{baseRev, set: {key: value}, unset: [key], client}` changes only the listed keys (`unset` is the only way to delete one); a key changed on the server after `baseRev` answers 409 `prefs_conflict` with `conflicts: [names]` and nothing is applied; the answer is `{rev, changed, deleted, skipped, prefs}`. **PUT** (front ends before 1.18.2) is merge-only: keys it does not send are kept, nothing is deleted, a value the server has since replaced is skipped. GET returns `_rev` (revision) and `_keyRev` (revision of each key's last change); keys starting with `_` are never written by a client. Every save is broadcast to the user's sockets (`_gw/prefs {rev, keys, client, prefs}`) and audited as `prefs.update` (key names only). Max 64 KB per request, 100 keys, 256 KB stored |
| POST | `/api/me/totp/setup` | → `{secret, uri}`. `403 totp_self_disabled` for non-admins when self-service two-factor is turned off, `409 already_enabled` |
| POST | `/api/me/totp/enable` | `{code}` → `{ok}`. `400 totp_invalid`. The code's time step is used up, so the same code cannot be used to sign in |
| POST | `/api/me/totp/disable` | `{password}` → `{ok}`. `403 required` for admins while two-factor is required for administrators |
| GET | `/api/me/tokens` | `[{id,name,prefix,createdAt,lastUsed,expiresAt}]` |
| POST | `/api/me/tokens` | `{name, days?}` → `{id, token}`. The token is shown once |
| DELETE | `/api/me/tokens/{id}` | |
| GET | `/api/me/logins` | active browser sessions `[{id, createdAt, lastSeen, ip, userAgent, current, remembered, expiresAt}]` (`remembered`: a "Keep me signed in" sign-in, 1.27.0) |
| DELETE | `/api/me/logins/{id}` | revoke one browser session (`id` = first 12 hex chars of its hash) |
| GET | `/api/me/hints` | `{personal, assigned:[{id,name,description,content}], effective, editable, native, personalDropped, team:{id,name}\|null}`. `effective` is the composed `config/.goose-web-hints.md` (team hints last, as the final word). `personalDropped` is true when the user has personal hints but the team does not allow them (`hints_edit` off), so Goose does not get them. For the admin's native profile: `{personal, assigned, effective, editable:true, native:true, path}` |
| PUT | `/api/me/hints` | `{personal}`. Requires `policy.hints_edit` (`403 forbidden` otherwise). For an isolated profile it rewrites `config/.goose-web-hints.md`. For the admin's native profile this writes `<native>/config/.goosehints` and backs up the previous file first |
| GET | `/api/me/notify` / PUT | `{webhook?: url, events:["needs_you","done","error"]}`. A webhook requires `policy.notify_webhook` (`403 forbidden`) and must be an absolute http(s) URL of at most 500 characters (`400 bad_url`). Unless `notify.allow_private_targets` is true, every address the host resolves to must be a public internet address, otherwise `400 webhook_blocked`. Webhooks are sent to the checked address, without following redirects |

## Files (scoped to the user's allowed roots; admin: any path)

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/fs/roots` | `{roots:[{path,label,access}], home, defaultCwd}`. For non-admins: the workspace (`Workspace`), the team folder (label `Team: ` + the team name), the team's extra folders (labelled with the folder name), then its read-only folders. `access` is `write` or `read` (1.25.0) |
| GET | `/api/fs/list?path=` | `{path, parent, entries:[{name, path, dir, size, mtime}], access}` (max 2000 entries). `access`: `write`, or `read` when the caller may not create or change anything there |
| POST | `/api/fs/mkdir` | `{path}`. `403 read_only_folder` in a folder the caller's team may only read. Non-admins get `403 hint_file_refused` when the new folder is named `AGENTS.md`, `.goosehints`, `.goose-web-hints.md` or `.gooseignore` (any case), and `403 agents_folder_refused` for a path with a `.agents`, `.goose` or `.claude` folder in it (since 1.28.0 for the last two). `400 bad_name` when a folder it would create has a Unicode format character (right-to-left override, zero-width characters) in its name (since 1.28.0; refused, not cleaned, as the path is the one asked for; the zero-width non-joiner and joiner are allowed right after a non-ASCII character). At most 32 new folders at once (`400 bad_path`) |
| POST | `/api/fs/upload?dir=<chat folder>` | multipart `file` (one or more, at most 20) → `{files:[{name,path,size,mime}]}`. Since 1.25.0 the files are written to `<dir>\Web_Uploads` (created when needed; the server names it). `403 read_only_folder` ("You do not have write access to this folder, so files cannot be uploaded here.") when the caller may not write there - a read-only folder, a `Web_Uploads` that is a link to somewhere they may not write, or the file system refusing; `409 name_taken` when `Web_Uploads` exists and is not a folder; nothing is written then. Max size per file `server.max_upload_mb` (`413 too_large`). Names are sanitised: last path component only, Windows-invalid characters and trailing dots/spaces removed, device names such as `CON` prefixed with `_`, `upload.bin` if nothing is left. Non-admins get `403 hint_file_refused` for a file named `AGENTS.md`, `.goosehints`, `.goose-web-hints.md` or `.gooseignore` (team hints are managed by the administrator), and `403 agents_folder_refused` for a chat folder in a `.agents`, `.goose` or `.claude` folder. Unicode format characters (right-to-left override, zero-width characters) are removed from names. Existing files are never overwritten: the file is saved as `name (1).ext`, `name (2).ext` and so on. `name` and `path` in the result are the names actually used. Spec 039: the limit is the smaller of the upload limit below and `server.max_upload_mb` (the body is spooled to a temp folder; larger files: `/api/fs/uploads`); each file also carries `id` (for `/api/fs/uploads/link`) |
| GET | `/api/fs/uploads` | Spec 039: the limits for the page `{maxBytes, maxMb, chunkBytes, maxChunkBytes, parallel, maxFiles}` |
| POST | `/api/fs/uploads` | Spec 039: start a chunked upload. `{dir, name, size, mime?, session?, profile?}` → `{id, chunkBytes, maxChunkBytes, received: 0, size, name, done}` (a 0-byte file: `done: true` and `file`). The same checks as `/api/fs/upload` on `<dir>\Web_Uploads` (`403 read_only_folder`, `path_forbidden`, `hint_file_refused`, `agents_folder_refused`, `409 name_taken`), `413 too_large` when `size` is over the limit (largest file: Admin > Settings over `server.max_upload_mb`, 1 to 5120 MB), `429 too_many_uploads` (20 unfinished uploads per person), `507 disk_full` (size + other unfinished uploads on that drive + 1 GB must be free). `session`: the chat it belongs to (spec 040); `profile`: administrators only, the profile whose chat it is. The `id` belongs to the caller: anyone else gets `404 not_found` |
| PUT | `/api/fs/uploads/{id}?offset=N` | Spec 039: one piece, raw body (`application/octet-stream`, at most 32 MiB; `chunkBytes` = 16 MiB suggested) → `{received, size, done, file?}`; `file` = `{name, path, size, mime}` at the last byte. `409 offset_mismatch` (`received` in the body) unless `offset` equals what the server has; `413 too_large` for more than declared or more than 32 MiB; `409 upload_busy` while a piece of the same upload is received; `429 too_many_uploads` (4 pieces per person at once); `409 upload_ended`; `410/409 upload_lost` when the partial file was removed or replaced; `403` when the folder may no longer be written; `408 timeout` when no byte arrives for 120 seconds. A piece is all or nothing |
| GET | `/api/fs/uploads/{id}` | Spec 039: `{received, size, state, done, file?}` - where to continue after a failed piece. `state`: `open`, `done`, `aborted`, `abandoned` (idle 24 h) |
| DELETE | `/api/fs/uploads/{id}` | Spec 039: cancel; the partial file is deleted → `{state: "aborted"}`. `409 upload_done` for a finished upload |
| POST | `/api/fs/uploads/link` | Spec 040: `{session, ids?: [upload ids], from?: chat id, profile?}` → `{linked}`. Links the caller's uploads (`ids`, e.g. attached on New chat before the chat existed) or all files of another chat of the same profile (`from`: a fork or a branch) to `session`, so retention deletes them with that chat. Also counts as a use of `session`. `profile`: administrators only |
| GET | `/api/fs/download?path=` | the file as an attachment: always `Content-Type: application/octet-stream`, `Content-Disposition: attachment`, `Content-Security-Policy: sandbox; default-src 'none'`, `Cache-Control: no-store`. Spec 041: needs the Files permission (`403 files_off`) and is audited `files.download` (`{size, sha256 if known, route}`). Sent as it is, never compressed (`Content-Length` is the file's size) |
| GET | `/api/fs/read?path=` | `{path, content, truncated}` (text, max 1 MB). Spec 041: needs the Files permission (`403 files_off`) and is audited `files.read` |

#### Files (spec 041)

The Files page. Every route needs the **Files** permission: administrators always; members when their team's switch
`files` is on (on for new teams and, once at the first start of 1.28.0, for every team that existed; a per-person
override wins) - otherwise `403 files_off`. Rename, move, delete and restore also need **Rename, move and delete
files** (`files_manage`, same rules; `403 files_off` too). Every path goes through the same checks as the other file
routes: inside the caller's folders as written and with links resolved (`403 denied` otherwise; administrators:
anywhere but the system folder, no UNC or device paths), writable for anything that creates or changes something
(`403 read_only_folder`). Paths must be absolute (`400 bad_request`). New names (new folder, rename) are cleaned like
uploaded file names (`400 bad_name` when nothing usable is left, for a path instead of a name, or the recycle folder's
name; Unicode format characters are dropped); non-admins get `403 hint_file_refused` / `403 agents_folder_refused`
for Goose hints files (also by an 8.3 short name) and `.gooseignore`, for `.agents`, `.goose` and `.claude` folders
and what is in them, and for a folder holding a hints file or an `.agents` folder - created, renamed, moved or
deleted. Nothing is ever replaced (`409 exists`). A top folder - anybody's location: any workspace, any team's
folder or extra folder - or a folder holding one is never renamed, moved or deleted (`403 denied`). A rename, move,
delete or restore holds the item and both folders open while it runs: an item or folder swapped meanwhile (for a
link) moves nothing (`403 denied`). A request refused with 403 is audited `files.refused` (`ok=false`, once a
minute per person, route and path). The recycle folder `.goose-web-recycle` is
never listed and every file route answers `404 not_found` for anything in it. Every POST needs the CSRF header.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/files/locations` | `{locations: [{path, label, kind, access}], manage, recycleDays}`. Members: their folders in `/api/fs/roots` order - `workspace` ("My workspace"), `team` ("<team> team folder"), `extra` (the folder name); `access` `write` or `read`. Administrators: their workspace and the drives (`kind: drive`), like `/api/fs/roots`. `manage`: may rename, move and delete. `recycleDays`: `files.recycle_days` |
| GET | `/api/files/list?path=&offset=0&limit=200&sort=name&order=asc&q=&hidden=0` | `{path, parent, location, access, total, offset, entries: [{name, path, dir, size, mtime, hidden, uploadedBy?, uploadedAt?, sha256?}], truncated?}`. Folders first; `sort` `name`, `size` or `mtime`, `order` `asc` or `desc` (`400 bad_request` otherwise); `limit` at most 500; `q` a case-insensitive part of the name; `hidden=1` also lists hidden files (Windows hidden attribute or a name starting with `.`). `parent` is `null` at a location's top; `location` the location the folder is in. At most 20,000 entries of a folder are looked at (`truncated: true` beyond). `uploadedBy`/`uploadedAt`: uploaded through Goose Web and still the same file; `sha256` with `sha256Source` (`upload`: taken from the finished upload; `computed`: on request) and `recordedAt`
when a SHA-256 is stored and the file's size and modification time (to the nanosecond) are exactly what they were
then. `404 not_found` for a missing folder |
| GET | `/api/files/info?path=` | `{name, path, dir, size, mtime, ctime, type, access, sha256?, sha256Source?, recordedAt?, uploadedBy?, uploadedAt?}` (`sha256*` as in the listing). `type` from the first bytes of the file (e.g. `PNG image`, `ZIP archive`, `PDF document`, `Windows executable`, `pcap capture`, `Windows event log (EVTX)`, `text`, `data`, `empty`), `folder` for a folder |
| POST | `/api/files/hash` | `{path, force?}` → `{sha256, cached, sha256Source, recordedAt}` (`changing: true` when the file changed while it was read; such a result is not kept). A known SHA-256 (uploaded on the Files page, or computed before, and the file's size and modification time exactly unchanged) is answered at once (`cached: true`); `force: true` reads the file again - whoever may write a file can change it and keep its size and time. Computed in a thread and kept by path, size and modification time (table `file_hashes`). Computed in Files' own threads; at most 2 at a time per person, and one `force` per file every 10 seconds (`429 busy`). `400 bad_request` for a folder |
| GET | `/api/files/download?path=` | The file, as `/api/fs/download` (octet-stream, attachment, sandbox CSP, `nosniff`); `Range` is answered (`206`, resuming). Audited `files.download` when the answer has been sent: `{size, sha256}` with the SHA-256 of the bytes sent for a whole file; for a part (`Range`) or a download that did not finish `sha256Omitted` (the reason), `status`, `complete: false`, `sent`. `HEAD` is answered but not audited. Never compressed on the fly, whatever `Accept-Encoding` says: `Content-Length` is the file's size |
| GET | `/api/files/preview?path=` | Text (the first bytes look like text): JSON `{kind: "text", type, content, truncated}` - the first 256 KB, UTF-8 (UTF-16 with a byte order mark) with replacement characters. An image whose first bytes are PNG, JPEG, GIF or WebP (never SVG, which is text): the bytes with that `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Disposition: inline`, `Content-Security-Policy: sandbox; default-src 'none'`, at most 20 MB. Anything else: `415 no_preview`. Audited `files.preview` `{size, kind}` and the SHA-256 of the bytes sent when that was the whole file (else `sha256Omitted`); at most 2 at a time per person (`429 busy`) |
| POST | `/api/fs/uploads` with `target: "folder"` | The chunked upload of spec 039 (body as above plus `target`), but the file lands in the folder `dir` itself (it must exist; `404 not_found` otherwise), not in `Web_Uploads`; the same write checks of the folder as written and as it resolves. `403 files_off` without the Files permission, `403 read_only_folder`, `400 bad_name` for the recycle folder's name, `400 bad_request` for another `target`. `session` and `profile` are ignored: the file belongs to no chat (`/api/fs/uploads/link` does not take it; retention never deletes it). Its SHA-256 is computed while the pieces arrive and checked against the finished file, read once (nobody may write it meanwhile): a file changed on the server during the upload is not kept (`409 upload_changed`, audited `files.upload` with `ok=false`, `sha256Received`, `sha256OnDisk`). `file.sha256` in the last answer; stored in `uploads.sha256` with the file's `mtime_ns`. The Files switch is checked for every piece and at the finish (`403 files_off`). Audited `files.upload` `{name, folder, size, sha256, chunked}` |
| POST | `/api/files/mkdir` | `{path, name}` → `{path}` of the new folder in `path`. `409 exists`, `404 not_found` when `path` does not exist. Audited `files.mkdir` |
| POST | `/api/files/rename` | `{path, name}` → `{path}`. In the same folder; never replaces (`409 exists`; a change of case only is allowed). Manage + write. Audited `files.rename` `{from, to}` |
| POST | `/api/files/move` | `{paths: [...] (1 to 200), to}` → `{moved: [{from, to}], failed: [{path, error, message}]}`. `to` must be a folder the caller may write (`404`, `403` for the whole request); each item keeps its name, never replaces (`exists`), never goes into itself or one of its folders (`bad_request`). Across volumes: copied (entry by entry, each held open; links are never followed) under a hidden temporary name next to the target, renamed, then the original deleted; a folder that holds a link (junction, symbolic link, mount point) is refused whole (`409 has_link`, nothing copied); when part of the original cannot be deleted the item is answered as moved with `warning` and the audit row has `sourceLeft`. At most 2 move or delete requests at a time per person (`429 busy`). Audited `files.move` `{from, to}` per item |
| POST | `/api/files/delete` | `{paths: [...] (1 to 200)}` → `{deleted: [{path, id, warning?}], failed: [{path, error, message}]}`. Each item is moved into `<location top>\.goose-web-recycle\<id>\<name>` (hidden; made when needed) and recorded in `file_recycle`. Measured where it landed. Something else named `.goose-web-recycle` (a file, a link) is moved aside to `.goose-web-recycle.conflict-<id>` (audited `files.recycle_conflict`). Across volumes (an item behind a mount point on another drive than its location's top) it is copied as in a move; when part of the original cannot be deleted the item carries `warning` and the audit row `sourceLeft`. Audited `files.delete` `{id, size, dir, sha256 and sha256Source if stored}` |
| GET | `/api/files/recycle?location=` | `{items: [{id, name, originalPath, dir, size, deletedBy, deletedAt, expiresAt}], size, canEmpty}` - the items of that location whose folder the caller may write, newest first (at most 1000); `size` their total; `canEmpty` true for administrators |
| POST | `/api/files/recycle/empty` | Administrators (`403 denied` for members): `{location}` → `{purged, failed}` - everything in that location's recycle bin removed for good now (`failed`: in use; the maintenance loop tries again). Audited `files.purge` with `early: true` per item |
| POST | `/api/files/restore` | `{id}` → `{path, warning?}`: back to its original folder (made again when it is gone), `name (restored).ext` when the name is taken. Manage + write; `404 not_found` for an unknown id or an item of a folder the caller cannot reach; `409 denied` when the recycle folder was changed by something else (a link). Across volumes, when part of the recycled copy cannot be deleted: `warning`, `sourceLeft` in the audit row, and the item stays in the recycle bin with what is left (removed with it when the bin is purged or emptied). Audited `files.restore` |
| GET | `/api/files/activity?path=&limit=50` | `{items: [{ts, username, action, target, detail}]}` - the successful `files.*` audit rows of that folder and everything in it (a move also shows in the folder it left), newest first, `limit` at most 200. Read access needed |

## Chats: read-only copy

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/sessions/{id}/transcript[?profile=<username>][&after=<message id>&limit=<n>]` | A read-only copy of a chat for when Goose cannot load it (the chat page's **Show a read-only copy**), read from the profile's Goose session database (`<profile>/data/sessions/sessions.db`) over a read-only connection (`mode=ro`, `PRAGMA query_only`); nothing is written and Goose is not asked. Result: `{session:{id, name, workingDir, created, updated, type, archived, parent}, messages:[Message], total, after, next, more, limit}`, oldest first. Only messages the person would see in the chat (metadata `userVisible` not `false`). Paging by message id: `after` (default 0) and `limit` (default 200, at most 1000); continue with `after=<next>` while `more` is true. `Message = {id, role, created, blocks:[Block], truncated?}`; `Block` is `{type:"text", text}`, `{type:"thinking", text, redacted?}`, `{type:"toolRequest", id, tool, text (the arguments), error}`, `{type:"toolResponse", id, tool, text, error}`, `{type:"image", mimeType}` (never the image itself) or `{type:"notice", kind, text}`. Caps: a tool call's arguments or result 2,000 characters, one message's text 200 KB (`truncated`), a page 4 MB of JSON and 64 MB of stored content read (the page ends early with `more`); a stored message over 16 MB is replaced by a notice. Access is that of opening the chat, never wider: your own profile; `?profile=` for administrators only (`403 forbidden` for anyone else, `404 not_found` for an unknown user), audited as `transcript.view`; for a member the folder rules of `session/load` with the chat's folder (`403 forbidden`, message `forbidden: <reason>`, audited as `acp.denied` with `via: transcript`). Errors: `400 bad_request` (an id with characters other than letters, digits, `_ . : -`, or a bad `after` / `limit`), `404 not_found` (no such chat in the profile), `429 rate_limited` (more than 60 requests per person and minute), `503 unavailable` (the database cannot be read now). `Cache-Control: no-store` |

## Apps

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/apps/frame?name=<app name>` or `/api/apps/frame?sessionId=<id>&ext=<extension>&uri=ui://...` | The app's HTML: a saved app (from `_goose/unstable/apps/export`), or the `ui://` resource of a tool in one of your sessions for an inline app (from `_goose/unstable/resources/read`). These ACP reads pass the same policy check as `/ws` calls, and denials are audited (`403 forbidden`). Other errors: `400 bad_name` / `400 bad_app_ref`, `404 app_not_found`. It is served with `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups; default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, which gives it an opaque origin with no cookie or DOM access to the gateway. Embed it as `<iframe sandbox="allow-scripts allow-forms allow-popups" src="/api/apps/frame?name=...">`. Never use `srcdoc`, because a srcdoc frame inherits the SPA's strict CSP. The SPA bridges `postMessage` calls from the app to ACP methods (for example `tools/call` → `_goose/unstable/tools/call`). Every bridged call is checked again by the gateway policy. An app may only call tools of its own extension: a `tools/call` whose `<extension>__` name prefix differs from `extensionName` is denied for every user, admins included. Calls into `developer`, `computercontroller`, `code_execution` or `orchestrator` from grid or imported apps need the user's confirmation each time. Chat messages sent by an app (`ui/message`) need confirmation, are capped at 8 KB and limited to one per 5 seconds |

## Static / SPA

* `/` → `static/index.html` (sent with `Cache-Control: no-cache`)
* `/static/*` → `goose_web/static/*` (immutable assets, ETag)
* `/sw.js` → `static/sw.js` (service worker with root scope; it caches only the app shell and never `/api` or `/ws`)
* `/manifest.webmanifest` → `static/manifest.webmanifest`
* SPA CSP: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. This means **no inline scripts and no inline event handlers**. Inline `style` attributes are allowed.

## Herd (live agents)

| Method | Path | Body / result |
|---|---|---|
| GET | `/api/herd` | `{machine:{name,url}, agents:[Agent], peers:[{name,url,ok,error?,agents:[Agent]}]}`. Admins can add `?all=1` to include every profile |

`Agent = {profile, username, sessionId, title, cwd, status, since, runId, lastText, usage:{used, contextLimit, cost}, ask?:{id, kind, title}}`.
`status` is one of `working`, `needs_you`, `idle`, `done` (finished since you last looked), `error`, `offline`.

## Admin (role = admin)

| Method | Path | Notes |
|---|---|---|
| GET/PUT | `/api/admin/goose-security` | Goose-native security (1.20.0): `{settings: {enabled, threshold, classifier, adversary: {members, native, tools:[name], rules}}, chosen, defaults, listener: {state: listening\|off\|unavailable, reason, port, endpoint, timeoutMs, stats}, native: {ok, error, at, goose, changed, adversary: on\|off\|foreign\|error} or null, hasNative, members, gooseVersion, limits}`. PUT any subset of `settings` (flat, or under `settings`), optional `adoptNative: true` to replace an `adversary.md` Goose Web did not write (backed up first); validates (`400 bad_settings`), stores, re-provisions every member profile and brings the native profile in line -> the same object plus `applied: {members: {username: changes}, native}`. Audit `goosesec.update` (switches and sizes, never the rules text) |
| POST | `/api/admin/goose-security/check` | A real request to the classification endpoint with the caller's token, then without one -> `{ok, listener, benign: {status, score, latencyMs}, injection: {...}, withoutToken: 401, error?}` (audit `goosesec.check`) |
| POST | `/api/admin/goose-security/rotate` | Replaces every classifier token and applies as PUT does (audit `goosesec.rotate`) |
| | (1.29.0) | `settings` also has `pinEnvironment` (bool, default true) and `blockCodeMode` (bool, default false). The GET/PUT answer also has `coverage: {overall: on\|gaps\|off\|unknown, gaps, rows: [{id, state: ok\|gap\|off\|info, title, detail}]}` (ids `detection`, `native`, `pin`, `conflicts`, `classifier`, `codeMode`, `unattended`, `members`, `otherTools`) and `checkMinutes`; `native` also has `envPin`, `envForeign`, `codeMode`. `adoptNative: true` also takes over a `SECURITY_PROMPT_ENABLED_OVERRIDE` someone else set in the user environment. |
| GET | `/api/admin/update` | Updating from the browser (1.29.0): `{describe: {supported, reason, repository, origin (credentials removed), installDir, current, waitHours, enabled}, check: <last check> or null, status: {state: idle\|starting\|running\|done\|failed\|unknown, startedAt, by, from, to, tag, commit, log, lines: ["[HH:MM:SS] ..."], result}}` |
| POST | `/api/admin/update/check` | `git ls-remote --tags origin` of the install folder -> the same object; `check: {checked, available, latest: {tag, version, commit, notes} or null, error, at, ...describe}` (audit `update.check`) |
| POST | `/api/admin/update/start` | `{tag, commit, password, code}`: re-authentication (local / directory password; a current TOTP code for an account without a password here), then only the newest release, newer than the running version, at exactly that commit -> `scripts\upgrade.ps1 -Ref <commit> -Detached -WaitHours <update.wait_hours>`; the same object. `400 wrong_password` / `totp_invalid`, `409 update_refused` with the reason, `429 too_many` after 5 wrong passwords in 15 minutes. Audit `update.start` (ok or not, never the password); `update.done` / `update.failed` at the next start |
| GET/PUT | `/api/admin/guard` | Prompt guard (1.14.0): `{health, admin, settings, model, hfRepo, hfRevision, rulesets, defaults}`. PUT `{admin: {enabled, check_input, rulesets:[id], on_block}}` sets the administrators' guard (audit `guard.admin.update`) |
| POST | `/api/admin/guard/check` | Loads the model if needed and scores a benign and an injection sample → `{benign, injection, health}` (audit `guard.check`) |
| POST | `/api/admin/guard/test` | Dry run, nothing audited: `{rulesets:[id], tool?, extension?, args?: object or JSON text, text?, classify?}` → `{tool?, prompt?, classifier?}` with `blocked`, `rule`, `ruleset`, `message` |
| GET/POST | `/api/admin/guard/rulesets` | List (`id, name, description, builtin, ruleCount, teams, admins`); POST `{name, description, rules:[{id, tool, args, kind: pipeline\|regex\|words, patterns, applies: tool\|prompt\|both, message}]}` (`400 bad_rules`, `409 exists`) |
| GET/PUT/DELETE | `/api/admin/guard/rulesets/{id}` | One rule set with its rules; PUT any of name/description/rules |
| POST | `/api/admin/guard/rulesets/{id}/reset` | A shipped rule set back to its default (`400 not_builtin`) |
| POST | `/api/admin/guard/rulesets/restore-defaults` | Re-creates deleted shipped rule sets → `{restored}` |
| GET/POST | `/api/admin/users` | POST `{username, displayName?, email?, role:"user"\|"admin", password?, team?:id\|null, hints:[id], profileMode:"isolated"\|"native", authSource:"local"\|"ldap"\|"oidc"}` → `{user, tempPassword?}`. `team` is the user's one team; without it the user joins the default team, and `team:null` creates a user without a team (can sign in, cannot chat). The older `teams:[id]` is still accepted with at most one entry (`400 one_team` otherwise). An unknown team id, or a value that is not a number, gives `400 bad_team`. GET returns users with `team` (id or `null`), `teams` (0 or 1 ids), `hints`, `policyOverrides` and `profilePath` |
| GET/PATCH/DELETE | `/api/admin/users/{id}` | PATCH accepts any of the POST fields plus `disabled`, `policyOverrides` → `{user, changes}`. Setting `team` (or `teams`) replaces the user's membership (one team per user) and re-provisions the profile. A password set here (or in POST) must meet the password rules (`400 weak_password {problems}`) and must always be changed at the user's next sign-in (`mustChangePassword` is ignored since 1.3.0). Disabling a user or setting a password revokes the user's sessions and API tokens. DELETE `?purgeProfile=1` deletes the profile folder; otherwise the folder is renamed to `_deleted/<name>-<ts>` |
| POST | `/api/admin/users/{id}/reset-password` | → `{tempPassword}` (the user must change it at next login). Revokes the user's sessions and API tokens |
| GET | `/api/admin/ip-blocks` | → `{items:[{ip, blocked, failures, lastFailureAt, lastUsername, blockedAt, blockedUntil}], threshold, windowDays, blockDays, exempt}`. Blocked addresses and addresses collecting failed sign-ins (IPv6 as a /64), blocked first. `blockedUntil: null` while blocked = until unblocked |
| POST | `/api/admin/ip-blocks/unblock` | `{ip}` or `{all:true}` → `{removed:n}`. Ends the block and clears the count. `404 not_found` if the address is not listed. Audit `auth.ip.unblocked` |
| POST | `/api/admin/users/{id}/reset-totp` | removes the user's two-factor (lost authenticator): clears the secret, unlocks, ends the user's sessions and revokes their API tokens → `{user, sessionsEnded:true, tokensRevoked:n}`. `409 totp_not_enabled` if the user has no two-factor, `400 self` for your own account. Audit `user.totp.reset` |
| POST | `/api/admin/users/{id}/unlock` | |
| POST | `/api/admin/users/{id}/provision` | re-applies the team, hints and policy to the profile → `{changes:[...], restartPending}` |
| GET | `/api/admin/users/{id}/hints` | "View effective hints": `{username, native, effective, path, team, personalDropped, note}`. `effective` is the text the user's Goose loads and `path` the file; `team` is the team name or `null`; `personalDropped` is true when personal hints are left out because the team does not allow them; `note` explains the loading rule (isolated: only this file, hints files in working folders are ignored; native: Goose also loads `AGENTS.md` and `.goosehints` from the working folder). A native profile returns `{username, native:true, effective, path, note}` |
| GET/POST | `/api/admin/teams` | GET → `[Team]`. POST `{name, description?, policy?}` → `{id, team:Team}`. A new team starts with nothing allowed and every switch off except `hints_edit` (on since 1.27.0, unless the request's `policy` sets it false). Errors: `400 bad_name`, `409 exists`, `400 bad_folder` |
| GET/PATCH/DELETE | `/api/admin/teams/{id}` | GET → `Team`. PATCH `{name?, description?, policy?, members?:[userId], hints?:[hintsId]}` → `{team:Team, changes:{<username>:[...]}, moved:["<username> (from <team>)"]}`. `members` is the complete member list; users who are in another team are moved here (one team per user) and listed in `moved`, which the `team.update` audit entry records too. `policy` replaces the stored policy (`400 bad_folder` for a relative `share_folder`, or an `allowed_roots` entry that is `*` or not absolute). A switch, and `require_totp`, is `true` or `false`; since 1.28.0 also `1` / `0`, `null` (off) and the words `"true"`, `"on"`, `"yes"`, `"1"` / `"false"`, `"off"`, `"no"`, `"0"`, `""`; anything else - other text, numbers, lists - is `400 bad_value` (before, any non-empty text counted as on, and `require_totp` given as text was dropped). DELETE removes the team: its members are left without a team and its folder stays on disk |
| GET/POST | `/api/admin/teams/{id}/items` | POST `{kind:"recipe"\|"skill"\|"extension"\|"provider", name, payload?}` or `{kind, fromProfile:<username>, ref:<id/path/key>}` copies the item from a profile library. `{kind:"hosttool", name}` (1.26.0) gives the team a host tool that `host_tools.servers` defines; `400 bad_ref` for an undefined one or one that cannot run (the reason) |
| GET | `/api/admin/host-tools` | Host tools (1.26.0): `{items:[{name, description, tools, timeout, source, program, arguments, problems:[...], uri, serverTools?:[{name, lent, risky:[param], description}], running:[member]}], reachesMembers}`. `serverTools` once the server has run; `risky` = parameters named like a path, file, URL or command; `reachesMembers` false when the sandbox is off or not MXC |
| DELETE | `/api/admin/teams/{id}/items/{itemId}` | |
| GET/POST | `/api/admin/users/{id}/items` | Spec 038 (1.27.0), providers for this user only. GET → `{items:[{id, kind, name, providerId, models, source, fromProfile, createdAt, sourceGone}], team:{id, name, providers, allowedProviders, allowedModels}\|null, native}`. POST `{kind:"provider", fromProfile:<an administrator's username>, ref:<provider file name>, models:[ids]\|["*"]}` gives the provider to this person only (again = replaces its models) → `{name, providerId, models, changes, restartPending}`; the person's profile is provisioned and their sockets get the new rights. Errors: `400 bad_kind`, `400 bad_source` (not an enabled administrator), `400 bad_ref` (no such provider in that profile), `400 bad_models`, `400 native` (a native profile is never provisioned), `404`. Audit `user.item.add` |
| DELETE | `/api/admin/users/{id}/items/{itemId}` | takes it away again (file and key leave the profile; a copy the team gives stays) → `{changes, restartPending}`. Audit `user.item.remove` |
| GET/POST | `/api/admin/hints` | `{name, description, content}` |
| GET/PUT/DELETE | `/api/admin/hints/{id}` | |
| GET | `/api/admin/library?profile=<username>&kind=recipe\|skill\|extension\|provider` | read-only listing of items in a profile that can be added to a team `[{kind, ref, name, description, source}]` |
| GET/PUT | `/api/admin/auth` | `{ldap:{enabled, url, bindDn, bindPassword?, userBase, userFilter, adminGroupDn?, groupTeamMap:{groupDn: teamId}, startTls, caFile?, allowInsecure, label}, oidc:[{id,label,issuer,clientId,clientSecret?,scopes,adminClaim?,adminValue?,teamClaim?,autoCreate,stripDomain}], localEnabled}`. Secrets are write-only: reads return `"********"` when they are set. `400 bad_config` for an invalid configuration, for example an enabled `ldap://` URL without `startTls` while `allowInsecure` is false |
| GET/PUT | `/api/admin/settings` | `{brand:{name,tagline}, defaultTeamId, sessionHours, sessionHoursMax, rememberHours, rememberHoursMax, idleMinutes, allowSelfTotp, requireTotpForAdmins, requireTotpForAll, peers:[{name,url,token?}]}`. `sessionHours` 1 to 8 (`sessionHoursMax`, read only; more is stored as 8; lowering it cuts existing sign-ins), `rememberHours` 0 (no "Keep me signed in") or 1 to 24 (1.27.0; `rememberHoursMax` read only; more is stored as 24; lowering it cuts existing kept sign-ins, 0 ends them), `idleMinutes` 0 or 5 to 480. Turning `requireTotpForAdmins` on returns `409 totp_needed_first` unless the calling admin already uses TOTP. Specs 039/040: `maxUploadMb` (1 to 5120, more stored as 5120, `null` = back to `server.max_upload_mb`; read: `maxUploadMbMax`, `maxUploadMbConfig`, `maxUploadMbStored`) and `retentionDays` (0 = never, 1 to 3650; read: `retentionDaysMax`, `retentionDaysDefault`, `retentionDaysConfig`, `retentionDaysStored`, `retentionFirstAutoRun`, `retentionLast`); `400 bad_request` for a value that is not a number, nothing written then |
| GET | `/api/admin/retention` | Spec 040: the retention settings (as above) plus `running`, `perSweep` (200), `sweepMinutes` (60) |
| GET | `/api/admin/retention/preview?days=` | Spec 040: what a sweep would delete now (`days`: a value not saved yet) → `{days, cutoff, chats, files, bytes, busy, users: [{username, chats, files, bytes, busy, error}], perSweep, dryRun: true}` (`off: true` when the days are 0). Deletes nothing |
| POST | `/api/admin/retention/run` | Spec 040: run a sweep now (at most 200 chats) → the same report with `dryRun: false`, `manual: true`, `by`, `more`, `errors`. `409 busy` while a sweep runs. Audited (`retention.run`, `retention.chat_deleted`, `retention.files_deleted`) |
| GET | `/api/admin/audit?limit=&before=&user=&action=` | `[{id, ts, username, ip, action, target, detail, ok}]` |
| GET | `/api/admin/system` | `{version, gooseVersion, gooseBinary, integrity, elevated, user, profilesRoot, nativeRoot, desktopRunning, scheduler:{owner}, sandbox:{enabled, backend, configuredBackend, fallback, network, relays, problems, mxcDir, membersCanStart, reason, mxc:{available, reason, exe, version, contract, build, probe, signature, installed}, proxies:{<key>: {port, network, connections, relays, allowed, refused, unauthorized}}}, workers:[{key, username, pid, port, state, startedAt, clients, activeRuns, scheduler, restarts, lastError, sandboxed, sandboxBackend, proxyPort}]}` (`sandbox` since 1.19.0) |
| POST | `/api/admin/system/workers/{key}/{action}` | `action` = `restart` \| `stop` |
| GET | `/api/admin/ownership?profile=<username>` | `{root, scanned, foreign:[{path, owner}], truncated}`: files not owned by the gateway user |
| GET | `/api/admin/hosttasks` | `[{path, name, state, lastRun, lastResult, nextRun, runAs, runLevel, logonType, elevated, actions, author}]` |
| POST | `/api/admin/hosttasks/action` | `{path, action:"run"\|"end"\|"enable"\|"disable"}` |
| GET | `/api/admin/logs?worker=<key>&lines=500` | `{lines:[...]}` tail of the gateway or worker log |

### Team object and policy

`Team = {id, name, description, policy, members:[userId], hints:[hintsId], itemCount, createdAt, teamFolder, warnings:[{level, text}]}`.

* `policy` is shown over the defaults: the switches (`recipes_edit`, `skills_edit`, `extensions_edit`,
  `providers_edit`, `schedules`, `apps`, `prompts_edit`, `hints_edit`, `tools_permissions`, `config_edit`,
  `allow_shell`, `notify_webhook`), the lists `allowed_modes`, `allowed_providers` and `allowed_models`
  (`["*"]` = any, `[]` = nothing; a list that contains `*` is stored as `["*"]`), `allowed_roots` (absolute
  paths: read and write) and `read_roots` (absolute paths: read only, 1.25.0; a folder in both lists is stored
  as read-only), `deny_roots` (absolute paths: **denied** - DENY WINS over any grant, also for a sub-folder of a
  granted folder; 1.31.0; a folder both granted and denied is stored only in `deny_roots`), `network` (this
  team's sandbox network: `none`, `internet`, `internet+lan`; empty = `sandbox.network`; 1.31.0),
  `max_concurrent_runs` (empty or missing = 3, `0` = unlimited), and optional `default_provider`,
  `default_model`, `share_folder` and `provider_groups` (provider aliases for the members' pickers, 1.25.0).
* A team PATCH also returns `restartPending`: the members whose running agent keeps the folders and network it
  started with until its run has finished. Team items carry `sourceGone` (the profile it was taken from no
  longer has it).
* `teamFolder` is the team's shared folder: `share_folder`, or `<profiles_root>/_teams/<id>`.
* `warnings[].level` is `err` (for example "No models allowed: members can't chat."), `warn` or `info`.

Team and policy errors:

| Error | When |
|---|---|
| `400 one_team` | a user body sends `teams` with more than one id (a user belongs to one team at most) |
| `400 bad_team` | the `team` value is not a team id, or the team does not exist |
| `400 bad_folder` | a team's `share_folder`, or an `allowed_roots` / `read_roots` / `deny_roots` entry, is not an absolute path, is a network (UNC) or device path (since 1.30.0) or is a folder that must not be shared (for `deny_roots`: a drive or share root, the profiles root, the system folder, a native Goose profile or the team's own folder); a list contains `*`; a read-only folder is, or lies inside, a folder the same team (or person, for overrides) can write |
| `400 bad_network` | a team's `network` is not one of `none`, `internet`, `internet+lan` (1.31.0) |
| `400 bad_path` | a request path is longer than 4,096 characters or has more than 128 levels (folder routes, Files page; since 1.28.0); **New folder** would make more than 32 folders at once |
| `400 bad_value` | a team switch or `require_totp` is not `true` / `false`, `1` / `0`, `null` or one of the words (`PATCH /api/admin/teams/{id}`) |
| `403 hint_file_refused` | a non-admin uploads or creates something named `AGENTS.md`, `.goosehints`, `.goose-web-hints.md` or `.gooseignore` |
| `403 agents_folder_refused` | a non-admin creates, uploads into, renames to or moves into a `.agents`, `.goose` or `.claude` folder, or renames, moves or deletes a folder that holds one (Files) |
| `409 has_link` | Files: a folder that holds a link would be copied to another drive (nothing was moved) |
| `409 upload_changed` | Files: the finished file of a folder upload is not the bytes that were uploaded (changed on the server); it was not kept |

Team policies accept `guard` (see CONFIGURATION 5). `GET /api/me` returns `guard` (classifier health) for administrators while a prompt guard is on, else `null`.

## Real-time channel: `GET /ws` (WebSocket)

Prompt guard (1.14.0): `_gw/hello` carries `guard` (classifier health) for administrators while a guard is on; `_gw/guard` (params = health) is sent to administrators when it changes; `_gw/notice` (`kind: "guard"`, `sessionId`) tells the tabs of a chat that a tool call was blocked. A blocked prompt is answered with error `-32003` (`forbidden: the prompt guard blocked this message ...`) or, when the team drops blocks silently, with `{stopReason: "refusal"}`.

Browsers authenticate the socket with the session cookie, and the `Origin` header must be an allowed
origin (the `server.public_url` origin plus `server.allowed_origins`; without `public_url`, the request's
own `scheme://Host`). Non-browser clients send `Authorization: Bearer gwt_...` in the handshake request.
This is only accepted when the request has **no** `Origin` header. Tokens in the query string
(`?token=`) are not supported, because URLs end up in access and proxy logs. Unauthenticated sockets, and
sockets of users with a pending password change, are refused before the handshake completes (close code
4401, seen by browsers as HTTP 403). Each socket is bound to the user's own profile worker. Admins can add `?profile=<username>` to drive
another user's profile (audited).

Frames are JSON-RPC 2.0 text frames.

### Client → gateway

* **Any ACP method**, for example `session/new`, `session/prompt` or `_goose/unstable/recipes/list`
  (see `acp-reference.md`). The gateway checks each method against the user's policy, rewrites the id,
  forwards it to Goose, and returns the response with the original id. A denied call gets
  `{error:{code:-32003, message:"forbidden: <reason>"}}`.
  * `session/new`: the gateway forces `_meta.client = "goose-web"`, so the session is a normal user
    session that the Goose Desktop also lists. `cwd` must be inside the allowed roots.
  * `session/load`: if the session is already live in this worker, the gateway answers from its buffer.
    It replays the buffered `session/update` frames to this socket only, then sends the cached result
    with `_meta.gw = {replayed:true, running:bool}`.
  * Chat gating for non-admins: `session/new`, `session/fork` and `session/prompt` are refused while
    `policy.chat_blocked` is set, for example `forbidden: You are not in a team yet, so you cannot chat. Ask your
    administrator to add you to a team.` `session/prompt` is also refused when the chat's current provider,
    model or mode is not allowed (`forbidden: this chat uses the model '...', which your team does not allow.
    Pick an allowed model for this chat first.`). `config/upsert` and `config/remove` of `CONTEXT_FILE_NAMES`
    are refused for non-admins (`... is managed by Goose Web`).
* **`_gw/hello`** `{}` → `{user, profile, agent:<initialize result>, asks:[AgentRequest], herd:[Agent], upstream:{state}}`
* **`_gw/watch`** `{sessionIds:[...]}` → `{ok}`. The socket receives full `session/update` streams only for the
  watched sessions. Herd summaries always flow.
* **`_gw/herd`** `{all?:bool}` → `{agents:[Agent]}`
* **`_gw/seen`** `{sessionId}`: changes `done` to `idle` for that session.
* **`_gw/elsewhere`** `{}` (1.16.0, administrators of the native profile) → `{enabled, items, done, at, pollSeconds}`:
  sessions Goose Desktop, the goose CLI or a scheduled job is running in the native profile (spec 020), and
  subscribes the socket to `_gw/elsewhere` pushes. Others get `{enabled:false, items:[]}`.
* **Gateway refusals** (1.16.0): `-32010` - the gateway drains before a restart (new `session/prompt`,
  `tools/call` or `schedules/run-now` refused for a moment; send again after the restart); `-32011` - a
  `session/prompt` or `conversation/truncate` into a chat another program is running, or (1.27.1) that a scheduled
  job of the same worker is still writing.
* **Responses to agent requests:** `{jsonrpc:"2.0", id:<id of the forwarded request>, result:{...}}`. The
  first answer wins. Later answers get the notification `_gw/ask_resolved` instead.

### Gateway → client

* **Goose notifications**, unchanged: `session/update`, `_goose/unstable/session/update`, and
  `_goose/unstable/providers/authentication/device-code`.
* **Agent requests**, forwarded with the gateway's id: `session/request_permission`, `elicitation/create`,
  and `_goose/unstable/session/recipe/request-params`. They go to every socket of the profile and are
  replayed to sockets that connect later.
* **`_gw/ask_resolved`** `{id, sessionId, by}`
* **`_gw/herd_update`** `{agent:Agent}`
* **`_gw/upstream`** `{state:"starting"|"ready"|"down", error?}`
* **`_gw/notice`** `{level, message, kind?}` (`kind:"restart"` when the gateway drains before a restart, 1.16.0)
* **`_gw/elsewhere`** `{items, done, at}` (1.16.0): the "Working elsewhere" list or the Done-elsewhere groups changed
  (subscribed administrator sockets). `_gw/elsewhere_clear {key?}` (tab -> gateway) clears one Done group or all.

### Herd state machine (per session)

```
idle --prompt sent / activeRunId set--> working --permission or elicitation--> needs_you
working --prompt response (stopReason)--> done --(_gw/seen or watched by a socket)--> idle
any --JSON-RPC error on prompt / worker crash--> error
```
