# Goose Web troubleshooting

This guide is for administrators and users of Goose Web (the Goose AI Web Interface) who hit a problem. Each
section starts with a symptom -> cause -> fix table, then gives short procedures where needed. The error texts
quoted here are the exact messages the gateway, the browser app or the installers produce, so you can search this
page for the text you see.

Related documents:

| Document | Use it for |
| --- | --- |
| [ADMINISTRATION.md](ADMINISTRATION.md) | Installing, running and operating the gateway |
| [CONFIGURATION.md](CONFIGURATION.md) | Every configuration key and environment variable |
| [USER-GUIDE.md](USER-GUIDE.md) | Using the browser app (chats, herd view, schedules, apps) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | How the gateway, the hub and the `goose serve` workers fit together |
| [API.md](API.md) | REST and WebSocket API, error envelope |
| [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md) | Threat model and hardening background |
| [../SECURITY.md](../SECURITY.md) | How to report a security vulnerability |

Examples in this guide use the address `https://goose.example.org`, the LAN address `192.168.1.10`, the users
`alice` and `bob` and the install folder `C:\GooseWeb`. Replace them with your own values.

## Contents

1. [Getting diagnostics](#1-getting-diagnostics)
2. [Log locations](#2-log-locations)
3. [Cannot sign in](#3-cannot-sign-in)
4. [Lost authenticator](#lost-authenticator)
5. ["invalid host" (HTTP 400)](#5-invalid-host-http-400)
6. [WebSocket disconnects and reconnects](#6-websocket-disconnects-and-reconnects)
7. [The gateway or a worker will not start](#7-the-gateway-or-a-worker-will-not-start)
8. [A chat will not open ("Could not open this session")](#8-a-chat-will-not-open-could-not-open-this-session)
9. [Tool calls waiting for approval](#9-tool-calls-waiting-for-approval)
10. [App tool calls require Auto mode](#10-app-tool-calls-require-auto-mode)
11. [Extensions failing or missing](#11-extensions-failing-or-missing)
12. [Schedules not running](#12-schedules-not-running)
13. [Webhooks refused or not delivered](#13-webhooks-refused-or-not-delivered)
14. [Old user interface after an upgrade](#14-old-user-interface-after-an-upgrade)
15. [HTTPS and certificates](#15-https-and-certificates)
16. [Other common errors](#16-other-common-errors)
17. [Reporting security issues](#17-reporting-security-issues)
18. [Prompt guard](#18-prompt-guard)
19. [Steer, Stop and state after a refresh](#19-steer-stop-and-state-after-a-refresh)
20. [MXC sandbox (since 1.19.0)](#20-mxc-sandbox-since-1190)
21. [Network shares and team locations (since 1.32.0)](#21-network-shares-and-team-locations-since-1320)

---

## 1. Getting diagnostics

Work through these steps in order. They are quick and usually point straight at the cause.

### 1.1 Is the gateway process up?

The gateway answers `GET /healthz` with the plain text `ok` (no sign-in needed, never cached). The Host check
described in section 5 does not apply to this path, so it works from anywhere that can reach the port.

```sh
curl -fsS http://127.0.0.1:8710/healthz
```

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8710/healthz | Select-Object -ExpandProperty Content
```

| Result | Meaning |
| --- | --- |
| `ok` | The gateway process is running and serving HTTP. Continue with the logs. |
| Connection refused | The gateway is not running, or listens on another host/port (`server.host`, `server.port`, `serve --host/--port`). |
| `ok` locally but not through the proxy | The reverse proxy is the problem (section 5 and section 6). |

### 1.2 Run the built-in check

`check` verifies the configuration, the Goose binary, the account the gateway runs as, the profiles root and the
port. Always pass the same `--config` the service uses, otherwise the command reads the defaults (and possibly a
different database).

```bat
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml check
```

Each line has the form `[OK] label: value` or `[!!] label: value`. The command exits with code 1 if any check
failed.

| Line | Fails when | Fix |
| --- | --- | --- |
| `goose-web version` | never | informational |
| `config file` | never; shows `(defaults)` when no file was found | if you see `(defaults)` but expected a file, pass `--config` or set `GOOSE_WEB_CONFIG` |
| `goose binary: <path> (<version>)` | the binary cannot be run (`not runnable`) | see section 7.2 |
| `running as: <user> integrity=<level>` | the process is elevated (Windows Administrator token) | run as the normal user, see section 7.1 |
| `profiles root` | the folder does not exist | create it or correct `paths.profiles_root` |
| `goose desktop running` | never (informational) | matters for the native scheduler, section 12 |
| `port N: free` / `in use (gateway already running?)` | never (informational) | `in use` is expected while the gateway runs; if it is not running, another program holds the port |

Other useful commands:

```sh
python -m goose_web --config <config> version      # gateway version
python -m goose_web --config <config> user list    # accounts in the database this config points to
goose --version                                    # Goose CLI version (use the same binary as goose.binary)
```

### 1.3 Look in the admin console

Signed in as an administrator, open the admin console:

- **System**: gateway and Goose versions, process integrity level (with a warning banner if elevated), every
  worker with its state, port, PID, scheduler flag, last error and restart count, and Start/Stop/Restart buttons.
  The Goose version shown is read when the gateway starts; restart the gateway after updating Goose.
- **Logs**: the tail of the gateway log or of any worker log (10 to 5000 lines).
- **Audit log**: sign-ins, failures, lockouts, admin changes, denied agent requests (`acp.denied`) and more.

The same data is available over the API with an administrator API token, for example from a machine where the
browser cannot reach the UI:

```sh
curl -fsS -H "Authorization: Bearer gwt_..." https://goose.example.org/api/admin/system
curl -fsS -H "Authorization: Bearer gwt_..." "https://goose.example.org/api/admin/logs?lines=500"
curl -fsS -H "Authorization: Bearer gwt_..." "https://goose.example.org/api/admin/logs?worker=alice&lines=500"
curl -fsS -H "Authorization: Bearer gwt_..." https://goose.example.org/api/admin/audit
```

### 1.4 Look in the browser

Open the browser developer tools (F12):

- **Console**: client errors and WebSocket close codes.
- **Network**: failing `/api/...` requests show the JSON error body `{"error": "<code>", "message": "..."}`;
  the `/ws` entry shows whether the WebSocket upgrade succeeded (101) or was refused (400/403).
- **Application > Service workers**: which version of the app shell is active (section 14).

### 1.5 Turn up logging

Set the environment variable `GOOSE_WEB_LOG_LEVEL=DEBUG` for the gateway process and restart it. The default is
`INFO`. HTTP client and WebSocket library loggers stay at `WARNING` regardless. Set it back afterwards; debug logs
are larger and rotate sooner.

---

## 2. Log locations

`<system_dir>` is `paths.system_dir`, by default the `_system` folder inside the profiles root.

| Install | Gateway and worker logs |
| --- | --- |
| Installer or code default | `C:\Goose_Web_Profiles\_system\logs\` |

| Log | File | Rotation | Notes |
| --- | --- | --- | --- |
| Gateway | `<system_dir>/logs/gateway.log` | 10 MB, 5 old files | Also written to stderr when there is a console. |
| User activity | `<system_dir>/logs/activity.jsonl` | 20 MB, 10 old files | One JSON line per user action (sign-ins, admin changes, agent calls, chats opened/started/prompted, connections). |
| Worker (one per user) | `<system_dir>/logs/worker-<username>.log` (lower-case user name) | checked before each worker start: above 10 MB it is rotated, 3 old files | Each start writes `==== <time> start serve ... root=<profile or (default)>`. Contains everything `goose serve` prints. |
| Goose's own logs | `<profile root>/data/logs/` for each profile | managed by Goose | Provider/LLM and extension errors often only appear here. |
| Service output | Windows logon task: none (runs `pythonw.exe` without a console). | | |
| Audit log | `audit` table in `<system_dir>/goose-web.db`, viewed in Admin > Audit log | `logs.audit_days` (365) and `logs.audit_max_rows` | |

All logs together are kept under `logs.max_disk_percent` (0.5 %) of the disk: the oldest unused files are deleted
(gateway log line `log budget ... deleted N file(s)`). If logs you need disappear, raise the percentage or copy them
off the machine (ADMINISTRATION 18).

**Monitoring with Splunk or another SIEM:** forward `activity.jsonl*` (security feed, every audit event),
`gateway.log*` and optionally `worker-*.log` from `<system_dir>\logs`. Configuration examples are in
ADMINISTRATION 18.1.

| Symptom | Cause | Fix |
| --- | --- | --- |
| Splunk UF shows no Goose Web events; `splunkd.log` on the forwarder reports `Access is denied` or the files are not found | Splunk UF 9.1+ runs as `NT SERVICE\SplunkForwarder`, which the log folder's ACL (administrators, SYSTEM, the gateway account) does not include; or the monitor path points at the profiles root instead of `<system_dir>\logs` | `icacls "<system_dir>\logs" /grant "NT SERVICE\SplunkForwarder:(OI)(CI)RX"` (the log folder only), check the path with `goose-web check` (`profiles root`), restart the forwarder |
| Gateway events appear hours off in Splunk | `gateway.log` is in local time without an offset | Set `TZ` for `goose_web:gateway` in props.conf on the indexers (ADMINISTRATION 18.1) |

Useful gateway log lines:

| Line | Meaning |
| --- | --- |
| `starting on <host>:<port> as <user> (integrity <level>), profiles <root>` | Gateway start; check the account and integrity level. |
| `Goose Web <version> ready (goose <version>)` | Start-up complete. |
| `worker <user> ready on port <port> (pid <pid>, scheduler=<bool>)` | A worker started. |
| `worker <user> crashed: goose serve exited with code N` | A worker exited unexpectedly; read its worker log. |
| `worker <user> stopped <reason>` | Normal stop (idle, admin, shutdown). |
| `worker <user> restarting (scheduler <a> -> <b>, pending=<bool>)` | Scheduler ownership changed (section 12). |
| `provisioning <user> failed` | The isolated profile could not be created or updated; a traceback follows. |
| `could not rotate <file>: <error>` | The worker log is locked or not writable. |
| `LDAP service bind failed: ...`, `LDAP error: ...`, `LDAP sign-in refused: ...`, `ldap3 is not installed` | Directory sign-in problems (section 3.4). |
| `OIDC sign-in refused: ...` | Single sign-on problems (section 3.5). |
| `webhook refused for <user>: ...`, `webhook failed for <user>: ...` | Notification problems (section 13). |
| `Goose Desktop detection failed; assuming it is running` | Native scheduler fail-safe (section 12). |
| `unhandled error on <path>` | A server bug or environment problem; the traceback follows. The client saw `500 server_error`. |
| `worker monitor error`, `ws frame error` | Internal errors with tracebacks; include them in bug reports. |

---

## 3. Cannot sign in

### 3.1 Quick table

| Symptom (UI text or API error) | Cause | Fix |
| --- | --- | --- |
| `Cross-origin request refused` (403 `bad_origin`) | The page was opened at an address that is not an allowed origin. When `server.public_url` is set, only that origin (plus `server.allowed_origins`) is accepted, so opening `http://192.168.1.10:8710` while `public_url` is `https://goose.example.org` fails. | Open the `public_url` address. To also allow the direct address, add its origin to `server.allowed_origins`, for example `http://192.168.1.10:8710` (and to `server.allowed_hosts`, section 5). |
| `Missing or invalid CSRF token. Reload the page.` (403 `csrf`) | The page is older than the current session, or a cookie was cleared or blocked. | Reload the page. Make sure the browser accepts cookies for the site. |
| Sign-in seems to succeed but you are back at the login page | The session cookie was not stored. With an `https://` `public_url` the cookie is `__Host-gw` with the `Secure` flag, which browsers only keep over HTTPS. | Use the `https://` address. Do not set an `https://` `public_url` when users connect over plain HTTP. |
| Signed out although **Keep me signed in** was ticked | A kept sign-in lasts `remember_hours` (24 at most) from signing in and is never extended. It also ends with the idle limit (`auth.idle_minutes`), a password change or reset, a revoked sign-in, or when an administrator lowers "Keep me signed in lasts" or sets it to 0 (cut at once and at every start). A private window, or a browser set to delete cookies on exit, drops it anyway. | Sign in again. Administrators: Admin > Settings. |
| No **Keep me signed in** box on the sign-in page | An administrator set "Keep me signed in lasts" to 0 (`remember_hours`), or only single sign-on is offered (single sign-on sign-ins are never kept). | Admin > Settings > Keep me signed in lasts (hours). |
| `Invalid username or password` (401 `invalid_credentials`) | Wrong user name or password, **or** the account is disabled, **or** the user does not exist locally and LDAP is off. The message is the same on purpose. | Check the account in Admin > Users (disabled?). Reset the password (section 3.6). |
| `Local sign-in is disabled` | Local passwords are turned off in Admin > Auth providers, and the account is a local non-admin account. Administrators can still sign in locally. | Sign in with the directory or SSO, or turn local sign-in back on. |
| `Too many attempts. Please wait a minute.` (429 `rate_limited`, API text `Too many attempts. Wait a few minutes.`) | Rate limit: 40 attempts per 5 minutes per client IP, and 10 per 5 minutes per IP and user name. | Wait up to 5 minutes. Behind a proxy, see section 3.2. |
| `This account is temporarily locked. Try again later or ask an administrator.` (423 `locked`) | `auth.lockout_threshold` (default 8) failed attempts, counting wrong passwords **and** wrong two-factor codes. Locked for `auth.lockout_minutes` (default 15). | Wait, or an administrator clicks Unlock in Admin > Users, or run `user reset` (section 3.6). |
| `Enter the code from your authenticator app` (`totp_required`) | The account has two-factor on; the password was right. | Enter the 6-digit code. |
| `Invalid code, try again.` (`totp_invalid`, API text `That code is not valid`) | Wrong code, a code that was already used, or the device clock is off by more than about 30 seconds. Counts toward the lockout. | Wait for the next code; fix the time on the phone and the server. Lost device: section 4. |
| `Change your password first` (403 `password_change_required`) | The account has a temporary password (new account, `user reset`, admin reset). Everything except changing the password is refused, including the WebSocket. | Change the password on the screen shown after sign-in. |
| `Directory sign-in is not configured securely. Ask an administrator to check the LDAP settings.` (503 `ldap_insecure`) | LDAP uses plain `ldap://` without StartTLS. | Section 3.4. |
| `/#/login?error=oidc_...` after single sign-on | See section 3.5. | Section 3.5. |
| `Gateway unreachable` with a Retry button | The app could not load `/api/me` (network error, proxy error, gateway down). | Section 1.1. |
| `Sign-in from your network address is blocked after too many failed attempts. Ask an administrator to unblock it.` (403 `ip_blocked`; every other page shows the same text as plain text) | 10 failed sign-ins in a row from this client address within 30 days (`auth.ip_block_*`), from any user names. | Section 3.7. |
| After signing in: `Choose a new password` although the password is not temporary | The password does not meet the strong-password rules of version 1.3.0 and later, or an administrator set it. | Choose a password with at least 12 characters, upper- and lower-case letters, a number and a symbol, not containing the user name. |
| `Rejected: ...` when choosing a password (400 `weak_password`) | The server's password rules: 12+ characters, lower case, upper case, number, symbol, not containing the user name, not a common password or a common word with digits/symbols added, no character 4 times in a row. | Choose a longer, less predictable password. |
| The initial admin password was lost | It is printed only once. | `user reset admin` (section 3.6). |
| `no such user` from `user reset` although the user exists in the UI | The command used a different database because `--config` was missing or wrong. | Pass the service's `--config` (section 3.6). |

### 3.2 Rate limits and lockouts behind a reverse proxy

The gateway takes the client IP from the rightmost `X-Forwarded-For` value only when the TCP peer is listed in
`server.trusted_proxies` (default `127.0.0.1` and `::1`). If your proxy runs on another machine (for example
`192.168.1.2`) and is not listed, every user appears to come from the proxy's address, so one user's failed
attempts can rate-limit everyone. Add the proxy address to `server.trusted_proxies` and restart.

The account lockout is per account. An account locked by someone guessing passwords stays locked for
`auth.lockout_minutes` after the last failure; the Audit log shows the attempts (`auth.login` failures and the
lockout) with client IPs. The address block (section 3.7) is per client IP, so with an untrusted proxy one bad
actor would block the proxy's address for everyone - except that trusted proxies are never blocked, which is one more
reason to list the proxy in `server.trusted_proxies`.

### 3.3 Unlocking or resetting from the admin console

In Admin > Users, select the user:

- **Unlock** clears the failure counter and the lock.
- **Reset password** sets a temporary password (shown once) that must be changed at the next sign-in.
- **Reset two-factor** removes the user's two-factor enrolment after a lost authenticator (section 4).
- **Enable** re-enables a disabled account.

Directory (LDAP) and SSO (OIDC) accounts have their passwords managed elsewhere; changing them in Goose Web gives
`This account's password is managed by your directory`.

### 3.4 LDAP / Active Directory

| Symptom | Cause | Fix |
| --- | --- | --- |
| Saving the LDAP settings fails with `The LDAP URL uses plain ldap:// without StartTLS, which would send passwords in cleartext. Use an ldaps:// URL, turn on StartTLS, or (only on a trusted network) set allowInsecure to true in the LDAP settings.` (400 `bad_config`) | Plain `ldap://` URL, StartTLS off, `allowInsecure` off. | Use `ldaps://dc.example.org:636`, or turn on StartTLS, or (trusted network only) set `allowInsecure`. |
| Users see `Directory sign-in is not configured securely...` (503 `ldap_insecure`); log `LDAP sign-in refused: ...`; audit `auth.ldap` | Same as above, for settings saved before the check or edited directly. | As above. |
| All directory users get `Invalid username or password`; log `LDAP service bind failed: ...` | Wrong service (bind) DN or password, or the server rejected the bind. | Fix the bind DN and password in Admin > Auth providers. |
| Log `LDAP error: ...` with a TLS or certificate message | The server certificate is not trusted. Certificates are always verified. | Set the CA file (`caFile`) to the CA that issued the directory server certificate. |
| Log `LDAP error: ...` with a timeout | Server unreachable. Connect timeout is 8 s, receive timeout 10 s. | Check DNS, firewall and port (636 for LDAPS, 389 for StartTLS). |
| One user gets `Invalid username or password` while others work | The user search returned zero or more than one entry (it must match exactly one), the user's password is wrong, or the user has no Goose Web account yet and automatic creation (`autoCreate`) is off. | Check the search base and filter for that user name; create the account or turn on `autoCreate`. |
| A directory user signs in but has the wrong role or team | Role and team come from the user's `memberOf` groups: `adminGroupDn` gives the admin role, `groupTeamMap` maps groups to teams. A user has one team: the mapped team replaces the previous one, and when several groups match the first one wins (audit `user.team.directory`). | Check the group DNs (compared without regard to case) in the LDAP settings. |
| Log `ldap3 is not installed` | The optional dependency is missing from the virtual environment. | Install `ldap3` into the gateway's environment (it is in the locked requirements; re-run the installer or `pip install --require-hashes -r requirements.lock`). |

### 3.5 OIDC single sign-on

After a failed single sign-on the browser lands on `/#/login?error=<code>` and the login page shows the code.

| Code / message | Cause | Fix |
| --- | --- | --- |
| `oidc_needs_public_url`: `Single sign-on (OIDC) needs server.public_url (the https:// address users open) so the redirect URI never depends on the request's Host header` (log `OIDC sign-in refused: ...`) | `server.public_url` is not set. | Set `server.public_url` to `https://goose.example.org` and restart. |
| `oidc_unavailable` | Starting the sign-in failed, usually because `<issuer>/.well-known/openid-configuration` could not be fetched (DNS, TLS, firewall, wrong issuer URL). Discovery is cached for one hour once it succeeds. | Check the issuer URL from the gateway machine with `curl`. Check the gateway log for the exception. |
| `oidc_denied` | The identity provider returned an error (user cancelled, not assigned to the app), **or** the gateway refused the account: `This account is not allowed to sign in` (account disabled, or no account exists and automatic creation is off). | Assign the user in the IdP; enable the account; turn on auto-create for the provider or create the user first. |
| `oidc_state`: `Sign-in expired, try again` / `Sign-in mismatch` | The sign-in took longer than 10 minutes, the callback was replayed, or it came back in another browser. | Start again from the login page in the same browser. |
| `oidc_token`: `The identity provider rejected the sign-in` | The code exchange failed: wrong client secret, or the redirect URI registered at the IdP does not match. | Register exactly `https://goose.example.org/api/auth/oidc/<provider id>/callback` and check the client secret. |
| `oidc_claims`: `The identity token failed validation` | Issuer, audience, expiry (60 s clock skew allowed) or nonce did not match. | Check the issuer URL (exact string, including any trailing slash) and client ID; fix the server clock. |
| `oidc_conflict` (409): `A local account with this name already exists` | The derived user name already belongs to a local or LDAP account. SSO accounts are bound to the IdP issuer and subject, not to the name. | Rename or delete the other account, or use a different name claim. |
| `oidc_conflict` (409): `This account is linked to a different sign-in identity` | The Goose Web account was created by another IdP user (different issuer/subject). | Check that it is really the same person; delete and recreate the account if the IdP identity legitimately changed. |
| `unknown_provider` (404) | The provider ID in the URL does not exist or is disabled. | Use the button on the login page; check Admin > Auth providers. |
| `oidc_failed` | Any other error during the callback. | Read the gateway log. |

User names from SSO have the domain part removed by default (`stripDomain`), so `alice@example.org` becomes
`alice`. If two IdP users would map to the same name, the second one gets `oidc_conflict`.

### 3.6 Resetting a password from the command line

`user reset` sets a temporary password, clears the failure counter and lock, re-enables the account, converts it
to a local account, and deletes all of its sign-in sessions and API tokens. It does **not** turn off two-factor
(use `user reset-totp`, section 4). It prints `Temporary password for <user>: <password>`; the user must change
it at the next sign-in.

Always pass the service's configuration file:

```bat
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml user reset alice
```

To choose the password instead of generating one, add `--password <value>`. Run `user list` first if you are not
sure of the exact user name. `no such user` almost always means the wrong database (missing `--config`).

The command works while the gateway is running; the user's open browser sessions are signed out because their
sessions were deleted.

---

### 3.7 A blocked address (`ip_blocked`)

After `auth.ip_block_threshold` (10) failed sign-ins in a row from one client address within
`auth.ip_block_window_days` (30), the gateway refuses every request from that address for `auth.ip_block_days` (30)
with HTTP 403 and the text `Sign-in from your network address is blocked after too many failed attempts. Ask an
administrator to unblock it.` IPv6 addresses are blocked per /64.

1. See who and what: Admin > **Blocked addresses** (address, failures, last user name tried, blocked until), or the
   Audit log entry `auth.ip.blocked`, or on the gateway machine:

   ```powershell
   C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml ip list
   ```

2. If it was a legitimate user (for example someone with an old saved password), click **Unblock** in Admin >
   Blocked addresses, or run `... ip unblock <address>` on the gateway machine. The console command also works when
   your own address is blocked and the gateway is running; the gateway picks it up within 15 seconds.
3. If many people share one address (office NAT, VPN), consider putting that network in `auth.ip_block_exempt`.
4. If every user is blocked at once, the gateway probably sees the proxy's address instead of the client's: add the
   proxy to `server.trusted_proxies` (section 3.2), restart, and run `ip unblock --all`.

## Lost authenticator

A user who lost the phone or app that generates their two-factor codes cannot sign in. An administrator removes
their two-factor enrolment (version 1.2.0 and later); the user then signs in with the password alone and enrols a
new authenticator. No database editing is needed.

**From the admin console** (any administrator who can still sign in):

1. Open Admin > Users, open the user's **Actions** menu and choose **Reset two-factor**. The item is shown only for
   users with the "2FA" badge, and never for your own account.
2. Confirm. Two-factor is removed, the failure counter and lock are cleared, all of the user's sessions end and all
   of their API tokens are revoked (the lost device may still be signed in). The audit log records
   `user.totp.reset` with the administrator and the user.
3. Ask the user to sign in and enrol a new authenticator straight away. This is required for administrators when
   **Require two-factor for administrators** is on; until they enrol they are reported as `totpEnrolmentRequired`.

The same action is available to scripts as `POST /api/admin/users/{id}/reset-totp` ([API.md](API.md)).

**From the command line** (for example when the only administrator lost their authenticator). Run it on the
gateway machine with the service's configuration file; the gateway may keep running:

```bat
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml user reset-totp alice
```

It prints `Two-factor removed for alice: signed out everywhere, N API token(s) revoked. ...` and has the same effect
as the button. The audit entry `user.totp.reset` carries `"via": "cli"`. A user without two-factor is left
unchanged (`alice does not use two-factor; nothing changed`). If the password is in doubt as well, also run
`user reset alice` (section 3.6), which on its own deliberately leaves two-factor in place.

| Situation | What to do |
| --- | --- |
| A user lost their authenticator | **Reset two-factor** in Admin > Users, or `user reset-totp NAME`. |
| You (an administrator) still can sign in and want to change phones | Turn two-factor off and on again in your own account settings (password required). Not possible while **Require two-factor for administrators** is on: ask another administrator to reset it. |
| You lost your own authenticator | Another administrator resets it, or run `user reset-totp NAME` on the gateway machine. The admin console never offers the reset for your own account, so a stolen session cannot remove its owner's second factor. |
| `This user does not use two-factor` (409 `totp_not_enabled`) | Nothing to reset; reload the user list. |
| `Turn off your own two-factor in your account settings` (400 `self`) | The API was called for your own account; see the rows above. |
| A version before 1.2.0 | Upgrade first; the database needs no change. |

---

## 5. "invalid host" (HTTP 400)

The gateway refuses any request whose `Host` header is not on its allow-list. This protects against DNS
rebinding. A browser shows a plain-text page `invalid host`; a WebSocket is refused or closed with code 1008 and
reason `invalid host`. `GET /healthz` is never blocked.

The allow-list is:

- `localhost`, `127.0.0.1` and `::1`;
- the host name of `server.public_url`;
- `server.host`, unless it is a wildcard (`0.0.0.0`, `::`, `*` or empty); `serve --host` counts as well;
- every entry of `server.allowed_hosts` (a list, or a comma-separated string in an environment variable).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `invalid host` when opening `http://192.168.1.10:8710` | The gateway listens on `0.0.0.0` (wildcard, not added) and the IP is not in `allowed_hosts`. | Add `192.168.1.10` to `server.allowed_hosts` (and its origin to `server.allowed_origins` if `public_url` is set). |
| `invalid host` through the reverse proxy | The proxy forwards its own upstream name (for example `Host: 127.0.0.1:8710` is fine, but `Host: goose-backend` is not) or a host that differs from `public_url`. | Make the proxy pass the original host (nginx `proxy_set_header Host $host;`; Caddy does this by default) and set `public_url` to that host, or add the name to `allowed_hosts`. |
| `invalid host` only through the proxy, Host is correct | The proxy is in `trusted_proxies` and sends an `X-Forwarded-Host` that is not allow-listed. A trusted forwarded host must be allowed too. | Add that name to `allowed_hosts`, or stop sending `X-Forwarded-Host`. |
| `invalid host` after renaming the server | The new name is not on the list. | Update `public_url` or `allowed_hosts` and restart. |

Port numbers are ignored in the comparison; only the host part counts. Configuration changes take effect after a
gateway restart.

---

## 6. WebSocket disconnects and reconnects

The chat runs over a single WebSocket to `/ws`. When it drops, the sidebar shows `Reconnecting…`, the chat shows
`Connection lost. The agent keeps working on the server; the transcript will resync when reconnected.`, and the
app retries with a growing delay (from 0.5 s up to 30 s, with jitter). After more than six failed attempts the
state becomes "down" and a **Retry now** button appears. Running agents are not affected by a disconnect; the
transcript resynchronises after reconnecting.

### 6.1 Symptom table

| Symptom | Cause | Fix |
| --- | --- | --- |
| Never connects through the proxy; REST pages work | The proxy does not pass the WebSocket upgrade. | Forward `Upgrade` and `Connection` headers and use HTTP/1.1 to the backend (example below). |
| Disconnects after about 60 s (or another fixed interval) of quiet | A proxy or load balancer idle timeout shorter than the keep-alive. The gateway pings every 25 s and drops the connection if no pong arrives within 60 s. | Set the proxy read/send timeout well above 60 s (for example 1 hour). |
| Disconnects when a large message, image or file is sent | A frame larger than 64 MiB is refused by the gateway, or the proxy has a smaller limit. | Use smaller attachments; raise the proxy's body/frame limit. |
| Disconnects every time the server's network changes, or at regular intervals in a corporate network | A middlebox resets long-lived connections. | The app reconnects on its own; whitelist the site in the middlebox if possible. |
| WebSocket refused with HTTP 403 in the Network tab | Not signed in, the session expired, or a password change is required (close code 4401 before the upgrade). | Reload and sign in. |
| WebSocket refused with HTTP 403, user is signed in | The `Origin` of the page is not an allowed origin (same rules as section 3.1). | Open the `public_url` address, or add the origin to `server.allowed_origins`. |
| Closed with code 4403 | A non-administrator asked for another user's profile (`?profile=`). | Only administrators can open other profiles. |
| Closed with code 4404 | The requested profile does not exist. | Check the user name. |
| Closed with code 1008 `invalid host` | Host check (section 5). | Section 5. |
| Closed with code 4000 `hello failed` | The connection opened but the first handshake did not complete within 20 s, usually because the worker could not start. | Read the worker log (section 7). |
| A yellow bar says the Goose agent is starting or down; toast `Goose agent stopped: <error>` | The `goose serve` worker stopped or crashed. When it is back the toast `Goose agent is back` appears. | Section 7.3. |
| A token-based client cannot connect | API tokens (`Authorization: Bearer gwt_...`) are accepted on the WebSocket only when the request has **no** `Origin` header. Browsers always send one. | Use the cookie session in browsers; send no `Origin` from scripts. |

### 6.2 Reverse proxy settings for the WebSocket

nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8710;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering off;
    client_max_body_size 30m;
}
```

Caddy passes WebSocket upgrades and the `Host` header by default:

```text
goose.example.org {
    reverse_proxy 127.0.0.1:8710
}
```

If the proxy runs on another machine, list its address in `server.trusted_proxies`, otherwise forwarded headers
are ignored. See [ADMINISTRATION.md](ADMINISTRATION.md) section 6 for the full proxy setup.

---

## 7. The gateway or a worker will not start

### 7.1 The gateway exits at start

| Message | Cause | Fix |
| --- | --- | --- |
| `goose-web: elevated token detected - relaunching as a normal user (Medium integrity).` | Started from an elevated ("Run as administrator") prompt on Windows. The gateway restarts itself un-elevated. | Nothing, but start it from a normal prompt in future. |
| `goose-web: could not de-elevate (<error>); refusing to run elevated.` / `goose-web: still elevated after de-elevation; refusing to run.` (exit code 3) | Could not drop elevation (for example the built-in Administrator account or UAC off). | Run as a normal user without elevation. `server.allow_elevated` exists but is not recommended. |
| `Goose Web runs on Windows and Linux only: macOS has no per-user sandbox yet ...` | Started on macOS or another system Goose Web does not support. Goose Web runs on Windows (10/11, Server 2019+) and, since 1.31.0, on Linux x86_64 (ADMINISTRATION 2). | Run it on Windows, or on Linux as a systemd service (`scripts/install.sh`, ADMINISTRATION 3.3). |
| `goose-web refuses to run as root ...` on Linux | The gateway was started as root (systemd unit or `sudo`). | Run it as the unprivileged `goose` user: `scripts/install.sh` writes `goose-web.service` (`User=goose`) for that. |
| `sandbox.backend is 'appcontainer', which needs Windows; on Linux use 'mxc' ...` / `sandbox.fallback is 'appcontainer', which needs Windows ...` | `sandbox.backend` or `sandbox.fallback` is `appcontainer` on Linux. | Use `mxc` (the bubblewrap backend of the same MXC package) and `fallback: none`; `goose-web check` names the problem. |
| `The sandbox is unavailable` on Linux and `goose-web sandbox status` says bubblewrap is unavailable or names AppArmor | The bubblewrap backend cannot create a user namespace (Ubuntu 24.04+: `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` = 1 and the AppArmor profile is not loaded), or `bubblewrap` / `slirp4netns` are missing. | Run `scripts/install.sh` again (writes and loads `/etc/apparmor.d/goose-web-lxc-exec` and the packages), then `goose-web sandbox status`. |
| The Update button on Linux says the upgrade could not be started, or the upgrade dies when the gateway restarts | The update worker unit is not installed (`/etc/systemd/system/goose-web-upgrade.path`, `goose-web-upgrade.service`, `/usr/local/lib/goose-web/upgrade-worker.sh`), so `-Detached` fell back to a `setsid` session that the restart killed. | Run `scripts/install.sh` again (installs the worker and its units; `install.sh` is safe to re-run). Check `systemctl status goose-web-upgrade.path` and `journalctl -u goose-web-upgrade`. |
| A member's agent on Linux runs but cannot reach any model or the internet | The team's `network` (or `sandbox.network`) is `none`, or the egress proxy refused the destination (activity log `sandbox.egress`, audit). | Check the team's `network` on the Folders panel and the `sandbox.egress` lines in the activity log. |
| A member with denied folders cannot start and the log says `denied folders (policy deny_roots, ...) cannot be enforced in the AppContainer sandbox` | `sandbox.backend` (or the fallback) is `appcontainer`, which cannot enforce deny_roots; the member fails closed. | Use `sandbox.backend: mxc` or remove the team's denied folders. |
| `This installer must run as the normal Windows user (not 'Run as administrator').` (exit code 3) | `install.ps1` was run elevated. | Run it from a normal PowerShell window. |
| Address already in use; `check` shows `port 8710: in use (gateway already running?)` | A gateway is already running (the Windows logon task ignores a second instance), or another program uses the port. | Stop the other instance, or use `serve --port` / `server.port`. |
| Starts, but has no users and shows a different install | No `--config` (or `GOOSE_WEB_CONFIG`), so it uses the default profiles root, not the installer's. | Start it the same way the service does, with `--config`. |
| `Goose profile folder not found: <path>` from `init` | The `--native-root` path does not exist. | Use `--native-root auto`, `fresh`, or an existing Goose profile folder. |
| `empty password in <file>` / `empty password in stdin` from `init` | The password file or stdin was empty. | Provide a non-empty password, or omit `--password-file` to have one generated. |
| `Already initialised (N users). Native profile: <root>` | `init` was run on an existing database. | Nothing to do. `--force` exists for deliberate re-initialisation; take a backup first. |

On Windows the logon task starts the gateway with `pythonw.exe`, which has no console: start-up errors only appear
in `gateway.log`. To see them directly, run the same command with `python.exe` in a normal prompt:

```bat
cd /d C:\GooseWeb
.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml serve
```

### 7.2 A worker will not start

Each user's chats run in a `goose serve` worker started on demand:
`goose serve --host 127.0.0.1 --port <free port> --platform desktop [--enable-scheduler]`. The gateway waits
until `http://127.0.0.1:<port>/status` answers, for up to `goose.start_timeout_seconds` (default 45). The error is
shown in Admin > System (last error), in the chat (`Goose is not available: <error>`) and in the gateway log.

| Error | Cause | Fix |
| --- | --- | --- |
| `cannot start goose: <error>` (for example "No such file or directory" / "The system cannot find the file specified") | The Goose binary was not found or cannot be executed. | Set `goose.binary` to the full path of the Goose CLI and restart the gateway. See the resolution order below. |
| `goose serve exited with code N (see worker-<user>.log)` | Goose started and exited. Typical causes: a Goose version without the `serve` command, a broken profile `config.yaml`, a corrupt sessions database, files owned by another account. | Read `worker-<user>.log` from the last `==== ... start serve` line. Run `goose --version` and `goose serve --help` with the same binary. |
| `goose serve did not become ready in time` | The worker did not answer `/status` within `start_timeout_seconds`, for example on a slow machine, during first-time setup, or with antivirus scanning. | Raise `goose.start_timeout_seconds`; read the worker log. |
| `Goose is not connected` | The chat sent a request while the worker connection was down. | Wait for the worker to restart; reload. |
| `check` shows `goose binary: ... (not runnable)` | `goose --version` failed or took more than 20 s. | Run the binary by hand to see the error. |
| Admin > System > Restart returns `start_failed` | One of the errors above. | As above. |

How the Goose binary is found, in this order:

1. `goose.binary` in the configuration (recommended for services).
2. `goose` on the `PATH` of the gateway process. Services often have a shorter `PATH` than your shell.
3. Known install locations: `%LOCALAPPDATA%\Programs\Goose\resources\bin\goose.exe` and
   `%USERPROFILE%\.local\bin\goose.exe` (plus a Goose Desktop build folder).
4. Plain `goose`, which fails with `cannot start goose` if none of the above exists.

About versions: the gateway does not check for a minimum Goose version. It needs a Goose CLI that provides
`goose serve` (the ACP server); every release since 1.50 is tested (ADMINISTRATION 11.7). The version shown in Admin > System is read
at gateway start, so restart the gateway after changing Goose.

### 7.3 A worker keeps crashing or restarting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Toast `Goose agent stopped: goose serve exited with code N`, log `worker <user> crashed: ...` | The worker process died. | Read the worker log and Goose's own log in `<profile>/data/logs`. |
| Worker does not come back after a crash | Crashed workers are restarted only while a browser is connected for that user or the profile owns schedules. The delay grows with each crash: 2, 4, 8 ... seconds up to 256 s (the cap is 300 s). | Fix the cause, then Admin > System > Restart, or reload the chat. |
| Worker stops after a while | Idle shutdown: no browser connected and nothing running for `goose.idle_minutes` (default 30). This is normal; it starts again on the next visit. | Raise `idle_minutes` if needed. Schedule-owning workers stay up. |
| Chats show `the Goose worker restarted` or `the Goose worker connection closed` | The worker restarted under an open chat. Pending approvals are cancelled. | Reload the chat; the agent's history is kept by Goose. |
| `stopped by an administrator` | An administrator clicked Stop or Restart. | Reload. |
| A restart is shown as pending | Restarts for scheduler ownership changes wait until no agent is running. | Wait for running chats to finish, or restart from Admin > System. |

### 7.4 File ownership on Windows

If the gateway was ever run elevated, files in a user's Goose profile may be owned by the Administrators group,
and later the normal, un-elevated worker cannot write them (`goose serve exited with code N`, access-denied errors
in the worker log). Admin > System shows `The gateway runs at <level> integrity (elevated). Files it creates may
be owned by Administrators and lock out the normal user. Run it un-elevated at medium integrity.` when this is
happening now. Admin > Ownership check lists files under `<profile>\config` with the wrong owner. Fix them from an
elevated prompt:

```bat
icacls "C:\Goose_Web_Profiles\alice" /setowner "<windows user>" /T
```

### 7.5 What the isolated worker does not inherit

Workers for isolated profiles get a clean environment: every `GOOSE_*` variable of the gateway is removed (except
`GOOSE_DISABLE_KEYRING` and `GOOSE_TELEMETRY_ENABLED`), `GOOSE_DISABLE_KEYRING=1` is set (secrets are stored in the
profile, not the OS keyring), and `GOOSE_RECIPE_PATH` points at the team recipe folders. If a provider or
extension works in your own shell but not in Goose Web, the missing piece is usually an environment variable or a
keyring secret. Put shared variables in `goose.extra_env` (passed to all workers), or set the provider secret in
the user's Goose Web settings.

---

## 8. A chat will not open ("Could not open this session")

When opening a chat fails, the chat page shows `Could not open this session` with the error text, a **Retry**
button and **Back to herd**. The text ends with the error code and any data, for example `[code -32000]`. A dropped
connection, a restarting worker (`-32000`) or a time-out is retried by the tab itself first (after 0.5, 1, 2 and
4 s); the error shows only when that fails too. `-32002`, `-32602` and `-32003` are never retried.

| Error text | Cause | Fix |
| --- | --- | --- |
| `This chat no longer exists [code -32002]` | The session was deleted (in Goose Web, Goose Desktop or the CLI), or the link points at a session in another profile. Sessions belong to one profile. | Go back to the herd and pick an existing chat. Administrators open other users' chats through the herd or with `?profile=<user>`. |
| `This chat's folder no longer exists: <folder> [code -32602]` | Goose refuses to open a chat whose working folder was deleted or moved. | Recreate the folder, or start a new chat. |
| `folder not allowed: <folder> [code -32003]` | The session's working folder is outside the user's allowed folders (the policy changed after the chat was created). | An administrator adds the folder to the team's extra folders, or the user starts a new chat in an allowed folder. |
| `Goose is not available: <error>` | The worker cannot start (section 7.2). | Section 7.2. |
| `the Goose worker restarted` / `the Goose worker connection closed` / `the Goose worker is restarting` | The worker restarted (or its process had exited) while the chat was loading. | Click Retry. |
| `Goose did not answer within 180 s` | Goose did not finish loading the chat in `goose.session_load_timeout_seconds` (a slow session database, an extension that hangs at start). | Retry later. Until Goose's late answer arrives, a new attempt is refused at once with `Goose has not answered an earlier load of this chat`. Check the worker log; restarting the worker ends the wait. |
| `The connection dropped while opening (attempt 4/4)` | The browser's connection to Goose Web ended four times while the chat was being sent. Before the FIX chat-open-replay-overflow the gateway itself ended it when a long run had buffered more than 20,000 frames (`ws.disconnect` 0-15 ms after `chat.open`, repeating about every 0.7 s). | Check the network or proxy. The activity log's `ws.disconnect` entries say why each socket ended (`reason`: `client`, `queue-full`, `kick`, `error`, `shutdown`). |
| `Goose is not connected` | The worker connection is down. | Wait for the yellow bar to clear, then Retry. |
| Chat opens but is empty or stale | The transcript is reloaded from Goose after reconnecting; a change made outside Goose Web (Goose Desktop on a native profile) is picked up within a few seconds. | Reload the page. |

Goose Web keeps a replay buffer per chat in memory (12 MiB and 5,000 frames per session, 256 MiB in total; idle chats
that nobody watches are dropped first; streamed text chunks of one message count as one frame). A dropped buffer is
rebuilt from Goose when the chat is opened again, so this does not lose history. A tab that cannot keep up with what
its chats stream gets `_gw/resync` and reloads the chat instead of being disconnected; the gateway log then has a
WARNING `tab queue overflow (profile ..., user ..., session ...)`.

---

## 9. Tool calls waiting for approval

| Symptom | Cause | Fix |
| --- | --- | --- |
| The agent stops, the herd card says `Waiting for your approval` or `Needs you: <title>` | Goose asks for permission before running a tool. New isolated profiles start in `approve` mode (`GOOSE_MODE=approve`). | Open the chat and choose **Allow once**, **Always allow**, **Deny** or **Always deny**. |
| Several tabs show the same question | Questions are sent to every open tab of that user. The first answer wins; the others close. | Answer in any one tab. |
| Toast `Not connected - answer not sent` | The answer was clicked while the WebSocket was down. | Wait for the reconnect; the question is shown again. Answer again. |
| The question disappeared without an answer | The worker restarted; open questions are cancelled. | Send the request again. |
| The user cannot pick Auto mode or change tool permissions | The policy limits the allowed modes (`allowed_modes`) or does not grant `tools_permissions`. The agent then reports `forbidden: mode not allowed: <mode>`. | An administrator changes the user's or team's policy (Admin > Teams & policy), and the user reloads. |
| No notification arrived for a waiting question | Notifications for "needs you" are sent only when no open tab is watching that chat. | Expected behaviour; see section 13 for webhooks. |

Administrators can see every user's waiting questions in the herd view and can answer them when viewing that
user's chat (the view is audited).

---

## 10. App tool calls require Auto mode

MCP Apps (interactive extension UIs inside the chat) can ask the agent to run tools.

| Symptom | Cause | Fix |
| --- | --- | --- |
| Toast `This app tried to run the tool "<tool>". Goose only allows app tool calls when the chat is in Auto mode.` | Goose itself refuses tool calls from apps unless the session is in Auto mode. | Switch the chat to Auto mode and repeat the action in the app. If Auto is not offered, the policy does not allow it (section 9). |
| `forbidden: needs the apps permission` | The user's policy does not grant `apps`. | Grant `apps` in the user's or team's policy. |
| `forbidden: tool '<name>' does not belong to extension '<ext>': a tool call may only use tools of the extension it names` | An app tried to call a tool of a different extension. This rule applies to administrators too. | Expected; the app is misbehaving. |
| `forbidden: direct shell tool calls need the allow_shell permission` | An app (or client) tried to call a shell-capable tool without the `allow_shell` permission. | Grant `allow_shell` only if the user should run commands. |
| The app frame shows an error: `bad_app_ref`, `bad_name` (400) or `app_not_found` (404, "resource has no HTML content") | The app resource could not be loaded from the extension. | Check that the extension is enabled and working (section 11). |

---

## 11. Extensions failing or missing

### 11.1 Refused by policy

For users who are not administrators, extension changes go through the policy. Refusals reach the client as
`forbidden: <reason>` (JSON-RPC error -32003) and are written to the audit log as `acp.denied`.

| Message | Fix |
| --- | --- |
| `forbidden: choosing session extensions needs the extensions_edit permission` | Grant `extensions_edit`. |
| `forbidden: command-running extensions need the allow_shell permission` | Grant `allow_shell`, or use a remote (HTTP) extension instead. |
| `forbidden: shell extensions need the allow_shell permission` | The extension is one of `developer`, `computercontroller`, `code_execution` or `orchestrator`. Grant `allow_shell`. |
| `forbidden: per-session MCP servers need the allow_shell permission` | Grant `allow_shell`. |
| `forbidden: needs the <permission> permission` | Grant the named permission. |
| `forbidden: method not available to your account: <method>` | The method is reserved for administrators. |

When `allow_shell` is off, provisioning switches the shell extensions off in the user's profile; the developer
extension shows the description `Shell and file editing (disabled by policy)`. Saving a user's team, hints or
policy overrides, or a team's policy, provisions the affected profiles again; Admin > Users also has a provision
action for one user. After granting `allow_shell`, turn the extension on in the user's settings.

Policy and allowed folders are read when the browser connects. **After any policy change, the user must reload
the page** (or reconnect) before it applies to chats.

### 11.2 The extension starts but fails

| Symptom | Cause | Fix |
| --- | --- | --- |
| An extension cannot find its API key | Isolated workers do not use the OS keyring and do not inherit the gateway's `GOOSE_*` variables (section 7.5). | Enter the secret in the user's settings, or pass non-secret variables via `goose.extra_env`. |
| An extension works in Goose Desktop but not in Goose Web | Different profile (isolated vs native) or different environment/`PATH` of the service. | Compare the profile used, and the `PATH` of the service account. |
| An extension that failed at the chat's start still shows "failed" after a successful Retry, once the page reloads or reconnects, although its tools work (before 1.5.1) | The gateway replayed the chat's cached start-up status. Fixed in 1.5.1: Retry, add and remove now update it. | Upgrade. Retry on an extension that is already running is a harmless no-op: Goose keeps the running process and does not restart it. |
| An older chat still starts an extension the old way (slow start, "process quit before initialization", old command) although the extension was changed | Goose stores each chat's extension definitions when the chat is created. | Open the chat and use **Refresh extensions** (chat menu or Session extensions). New chats use the current settings. |
| A member's chat stays on "Loading conversation..." without an error, and the member's `worker-<user>.log` shows nothing more after the extension's start | A stdio extension that started too slowly for Goose 1.57: Goose sends `server/discover`, waits 10 s, then sends `initialize`; a server that speaks the 2026-07-28 protocol answers the late discover and rejects initialize (-32022), and Goose waits for it without end. Typical for a uvx extension's first start in a sandbox. | Since 1.26.1 a team's stdio extensions start through the start-up guard (ADMINISTRATION 11.6): give members a Python in `sandbox.read_dirs` and keep `sandbox.extension_start_seconds` above 0 (`check`: "stdio start-up guard"). A slow or stuck server is then ended after that many seconds and the chat opens without it (`[goose-web start-up guard]` in the worker log). To free a chat at once: Admin > System > restart that user's worker. A member's own stdio extensions are not guarded. |
| (MXC) A member's chat stays on "Starting session..." for good although the guard's time-out has passed, and an extension's processes run on without a parent (1.26.1) | The server was started through a launcher (uvx): its child started before the guard had put the server into its job, survived the time-out and held the extension's stderr, which Goose reads to the end before it reports the failure. | Fixed in 1.26.2 (the server starts suspended inside the job, its whole tree is ended, it has its own stderr pipe). On 1.26.1: end the leftover processes (`taskkill /T /F`) and the chat opens. |
| (MXC) A Python MCP server prints its start-up banner and never answers; the guard reports "did not start within N s" | asyncio's wake-up channel is a loopback socket pair, and an MXC sandbox may connect to no loopback address but the member's egress proxy. | Since 1.26.2 Python's socket pairs go through the proxy (ADMINISTRATION 11.6, "Python's event loop"): keep `sandbox.python_socketpair` on (`check`: "python socket pairs"), give the member an egress proxy (network not `none`, or relays), and do not start the server with `python -I`/`-E`/`-S`. Or lend the server as a host tool. |
| A sandboxed user's chats cannot reach a model proxy or service on this machine (connection refused) | The sandbox closes loopback. | Add the service to `sandbox.relays` (ADMINISTRATION 11.6) and restart the user's worker. Check `goose-web sandbox status` and the user's `worker-<user>.log`. |
| Any other failure | | Read `worker-<user>.log` and `<profile>/data/logs`. Goose prints the extension's start-up error there. |

### 11.3 Many MCP server processes, memory growing

| Symptom | Cause | Fix |
| --- | --- | --- |
| A worker that stays up (it owns schedules, or a tab is always open) holds one set of stdio MCP server processes per chat ever opened in it; memory grows over days | Goose keeps a chat's agent, with all its extensions, until the chat is closed, and has no idle time-out. Before the idle-chat unloading the gateway never closed a chat. | Admin > System > Workers shows the loaded chats per worker. Idle chats are closed after `goose.session_unload_minutes` (30), and beyond `goose.max_loaded_sessions` (12) the least recently used idle ones go at once (CONFIGURATION). Check that the tooltip does not say "Not unloaded" (`0` minutes, or a Goose without `session/close`). The chat a tab shows, a running chat and a chat with queued messages stay loaded. Right now: stop the worker when it is quiet (its job ends the whole tree). |
| A chat takes a few seconds to open after a pause, or its extensions show as starting again | It was unloaded while idle: opening it starts its extensions again. | Expected. Raise `goose.session_unload_minutes` if this happens too often. |
| (Windows) `python.exe` or `node.exe` processes without a parent stay in a worker's job after their chat was closed | Goose ends only a released server's direct child (uvx, npx, a venv launcher); the launcher's child survives. | The orphan reaper ends them `goose.orphan_grace_seconds` (120) after they were cut off, if it saw them as part of a configured stdio extension (audit: `worker.orphan_ended`). Processes it never classified (started before the reaper saw the tree, or by a shell command) are left alone: stop the worker when it is quiet. Do not end single servers by hand: a killed server stays dead inside its chat until the chat is loaded again. |

---

## 12. Schedules not running

Schedules are run by the Goose scheduler inside a worker. Exactly one program must own the scheduler of a profile.

| Profile | Who runs its schedules |
| --- | --- |
| Isolated (per-user) profile | Always the Goose Web worker for that user. |
| Native (shared) profile, `goose.native_scheduler: on` | Goose Web. |
| Native profile, `off` | Goose Desktop, or nobody. |
| Native profile, `auto` (default) | Goose Web only while Goose Desktop is **not** running on that profile. |

When Goose Web does not own the scheduler, the Schedules page shows a banner:
`The scheduler is not active in this Goose Web instance: <reason> (owner: <owner>). Schedules are read-only here.`

| Reason in the banner | Meaning | Fix |
| --- | --- | --- |
| `native_scheduler=off (schedules run in Goose Desktop or not at all)` | Configured off. | Keep Goose Desktop running, or set `goose.native_scheduler` to `auto` or `on`. |
| `Goose Desktop is running on this profile and owns its scheduler` | `auto` and Goose Desktop is open. | Expected. Schedules run in Desktop. Close Desktop to hand them back (the worker restarts with the scheduler once nothing is running). |
| (log) `Goose Desktop detection failed; assuming it is running` | Detection failed; to avoid running schedules twice, Goose Web assumes Desktop is running. | Check the gateway log for the cause; set `on` or `off` explicitly to avoid detection. |

Other reasons schedules do not fire:

| Symptom | Cause | Fix |
| --- | --- | --- |
| Nothing runs while nobody is signed in to Windows | The Windows logon task runs the gateway only while that Windows user is logged on. | Keep the user logged on (locked screen is fine), or run the gateway differently (see [ADMINISTRATION.md](ADMINISTRATION.md) section 5). |
| One user's schedules never run | The account is disabled (workers for disabled users are not started), or the worker keeps crashing (section 7.3). | Enable the account; fix the worker. |
| User cannot create a schedule | The policy does not grant `schedules`. | Grant `schedules`. |
| Schedule ran but failed | The scheduled run uses the profile's provider, extensions and recipe. | Read Goose's log in `<profile>/data/logs` and the worker log. |
| Schedule count shown as zero | The count comes from `<profile>/data/schedule.json`; the file is missing or unreadable. | Check the file and its owner. |
| A member cannot open their own scheduled run: "forbidden: folder not allowed: `<profiles_root>\<user>`" | Before 1.27.1 a member's worker without the sandbox started in the profile root, and Goose gives a scheduled run the worker's folder; the profile root is not a folder the member may open. | Upgrade to 1.27.1: runs land in the member's workspace. Runs made before keep their old folder; an administrator can read them in the member's profile view. |
| "A scheduled job is writing this chat right now" | The run is still in progress; a second writer would corrupt the chat (1.27.1). | Wait until the Schedules page no longer shows it as running, then continue the chat. |
| Gateway log: "worker X starts in its profile root, not the workspace: the workspace has Goose plugins" (and that member's runs again cannot be opened) | The member's workspace has a `.agents\plugins` folder, and the member may not use plugins (`allow_shell` off). | Remove the plugins from the workspace (an administrator), or give the member `allow_shell`; the worker restarts when quiet. |

The gateway's worker for a profile that owns schedules is kept running (no idle shutdown) and is restarted after a
crash even with no browser connected.

---

## 13. Webhooks refused or not delivered

Users can set a webhook (for example an ntfy topic) to be notified when a chat needs them, finishes or fails.
The gateway resolves the host name and refuses addresses that are not public, to prevent the gateway being used to
reach internal services (SSRF).

| Message | Cause | Fix |
| --- | --- | --- |
| `Webhooks are not enabled for your account` (403 `forbidden`) | The policy does not grant `notify_webhook`. | Grant `notify_webhook`. |
| `Webhook must be an http(s) URL` (400 `bad_url`) | Not `http://` or `https://`, or longer than 500 characters. | Use a full URL, for example `https://ntfy.example.org/goose-alice`. |
| `This webhook address is not allowed: <host> resolves to a non-public address (<addresses>); set notify.allow_private_targets to allow internal targets` (400 `webhook_blocked`) | The host resolves to a private, loopback, link-local or otherwise non-public address, such as `192.168.1.10`. | Use a public service, or (administrator, trusted network only) set `notify.allow_private_targets: true` and restart the gateway. |
| `This webhook address is not allowed: cannot resolve <host>` | DNS lookup failed on the gateway machine. | Fix the name or DNS. |
| `This webhook address is not allowed: invalid URL: ...` / `webhook must be an absolute http(s) URL` | Malformed URL. | Correct the URL. |
| Saved, but nothing arrives; log `webhook refused for <user>: ...` | The check is repeated at send time; the address now resolves to a non-public IP. | As above. |
| Nothing arrives; log `webhook failed for <user>: ...` | The request failed (timeout after 8 s, TLS error, HTTP error). | Test the URL with `curl` from the gateway machine. |
| Works with `curl` but not from the gateway | The gateway ignores `HTTP_PROXY`/`HTTPS_PROXY` environment variables and does not follow redirects. | Use the final URL (no redirect). The gateway must reach the target directly. |
| No notification for "needs you" while the chat is open | Not sent while a tab is watching that chat. | Expected. |
| The notification has no link to the chat | The link is only included when `server.public_url` is set. | Set `public_url`. |

URLs that contain `ntfy` receive the message as plain text with the headers `Title`, `Tags: goose`, `Click` (the
chat link) and `Priority` (`high` for "needs you", otherwise `default`). Other URLs receive a JSON body with
`event`, `title`, `message`, `url` and `agent`.

---

## 14. Old user interface after an upgrade

The browser app is installed as a Progressive Web App with a service worker (`sw.js`, cache `gw-shell-v27`). The
page, scripts and styles are fetched from the network first, and the cache is used only when the gateway cannot
be reached; `/api/` and `/ws` are never cached. Third-party libraries and icons are served from the cache first.
The gateway sends these files with `Cache-Control: no-cache`.

| Symptom | Cause | Fix |
| --- | --- | --- |
| After an upgrade the UI looks old, buttons are missing, or new features fail | An old tab, the installed app window or the service worker still holds the previous version. | Hard refresh: Ctrl+Shift+R (Windows/Linux) or Cmd+Shift+R (macOS). |
| Still old after a hard refresh | The old service worker is still in control, for example because other tabs or the installed app are open. | Close every Goose Web tab and the installed app window, then open it again. |
| Still old | Stale cache. | Developer tools > Application > Service workers > **Unregister**, then Application > Storage > **Clear site data**, then reload. Clearing site data signs you out. |
| Old for everyone | The reverse proxy or a CDN caches responses. | Do not cache the Goose Web site at the proxy; pass `Cache-Control` through unchanged. |
| The app opens offline with an old page | The gateway was not reachable and the cached shell was shown. | Check section 1.1. |

---

## 15. HTTPS and certificates

| Symptom | Cause | Fix |
| --- | --- | --- |
| The browser says "Your connection is not private" / `NET::ERR_CERT_AUTHORITY_INVALID` | Built-in certificate (`server.tls: self-signed` or `auto` without `public_url`); the local CA is not trusted on this computer. | Import the CA from Admin > System > HTTPS or `https://<host>:<port>/tls/ca.crt` as a trusted root (ADMINISTRATION 6.3), or `goose-web tls trust` on the gateway machine. Check its fingerprint first. |
| `ERR_CERT_COMMON_NAME_INVALID` for a new name or address | The certificate does not list that name yet. | Add it to `server.tls_names` (or `allowed_hosts`) and run `goose-web tls renew`; new IP addresses of the machine are picked up at the next check. |
| `http://host:8710` stopped answering after an upgrade | HTTPS is now on (`auto` without `public_url`). | Use `https://`, or set `server.tls: off` (Admin > System > HTTPS) if a proxy terminates TLS, then restart. |
| The reverse proxy reports 502 after the upgrade | The proxy connects with `http://` to a gateway that now speaks HTTPS. | Set `server.public_url` (then `auto` = off) or `server.tls: off`, restart; or point the proxy at `https://` and give it the CA. |
| The gateway does not start: `server.tls is 'files' but ...` | The certificate or key path is wrong or unreadable for the gateway's account. | Fix the paths in Admin > System > HTTPS or `config.yaml`. |

## 16. Other common errors

| Message | Cause | Fix |
| --- | --- | --- |
| `Uploads are limited to N MB` (413 `too_large`) | File larger than the upload limit (Admin > Settings > Files and chats > Largest file upload; until saved there `server.max_upload_mb`, default 25; at most 5120). | Raise the limit in Admin > Settings (up to 5 GB). Behind a reverse proxy, allow request bodies of at least 32 MB (one piece; ADMINISTRATION 6.2). |
| `Not enough free disk space for this file: ...` (507 `disk_full`) | Spec 039: the drive of the chat folder lacks the file's size + what other unfinished uploads still need + 1 GB. | Free space on that drive, or choose a chat folder on another drive. Unfinished uploads count until they finish, are cancelled, or are idle for 24 hours. |
| `You have N unfinished uploads ...` (429 `too_many_uploads`) | 20 uploads of this person have started and not finished (another tab, or a page closed mid-upload). | Wait, cancel some, or wait 24 hours: idle partial files are removed and stop counting. |
| An upload stops at some percent, then fails | A piece failed 4 times (the network, or a proxy limiting request bodies below 32 MB or cutting long requests). | Check the proxy's body limit and timeouts; attach the file again (a reloaded page cannot continue an upload). Hidden `.goose-web-upload-*.partial` files left in `Web_Uploads` are removed after 24 hours. |
| The model says it got no image, or "[image omitted: model does not support vision]" | Goose does not know the model can see images: a custom provider's model needs `"supports_vision": true` in its entry (`config/custom_providers/<id>.json`); OpenAI-type providers then drop the image. Or the image was sent as "link only" (HEIC/TIFF, or more than 10 MB of images in one message). | Add `"supports_vision": true` to the model's entry and restart Goose (Desktop; Goose Web's workers when idle) - ADMINISTRATION 9.9c. Convert HEIC/TIFF to JPEG or PNG; send fewer images per message. |
| A chat is gone; the audit shows `retention.chat_deleted` | Spec 040: nobody used the chat for the retention period (Admin > Settings > Files and chats), so it was deleted with its uploaded files. | Deleted chats cannot be restored (only from a backup). Raise the period, or set 0 to keep chats forever. Preview shows what the next sweep would delete. Files uploaded on the **Files** page (1.28.0) are never deleted by retention. |
| `Files is not enabled for your team. Ask your administrator.` (403 `files_off`) - also on a download from a chat (`/api/fs/download`, `/api/fs/read`) | Spec 041: the team's (or the person's) **Files** switch is off. `Your team may not rename, move or delete files.`: the **Rename, move and delete files** switch is off. | Admin > Teams > the team's switches (or the person's overrides in Admin > Users) - ADMINISTRATION 9.9f. Both switches are on for new teams and were switched on once for existing teams at the first start of 1.28.0 (audit `team.update` by the system). |
| A file deleted on the Files page must come back | It is in the hidden `.goose-web-recycle` folder at the top of its location for `files.recycle_days` (default 30). | Files > the location > Recycle bin > Restore (anyone who may write there). After the period it is removed for good (`files.purge` in the audit); only a backup has it then. |
| `A location's top folder cannot be renamed, moved or deleted.` (403 `denied`) | Spec 041: workspaces, team folders and extra folders are the locations the administrator set up; their tops stay. | Rename or move what is inside; to change the folder itself, change the team's settings (ADMINISTRATION 9.7). |
| `The item or one of its folders changed while it was being moved (a link put in its place?); nothing was moved.` (403 `denied`) | The item, its folder or the target folder resolved somewhere else after it was checked (replaced by a link or junction, for example by an agent). Nothing was moved. | Look at the folders (a junction?) and remove the link; then try again. |
| `This folder holds a link (a junction or a symbolic link), so it is not copied to another drive ...` (409 `has_link`) | A move to another drive copies the folder, and a link inside it would copy whatever it leads to. Nothing was copied or deleted. | Remove the link, or move the folder on the server. |
| A move answers `Moved, but N item(s) of the original could not be deleted` | The move went to another drive: the copy is complete, but some of the original files were in use or access was denied. The audit row `files.move` lists them (`sourceLeft`). | Close what holds them and delete them from the old place. |
| A delete answers `In the recycle bin, but N item(s) of the original could not be deleted` | The item lies on another drive than its location's top (behind a mount point), so it was copied into the recycle bin; some of the original files were in use or access was denied. `files.delete` lists them (`sourceLeft`). | Close what holds them and delete them from the old place. |
| A restore answers `Restored, but N item(s) could not be removed from the recycle bin` | The restore crossed drives: the item is back, but some files of the recycled copy were in use. `files.restore` lists them (`sourceLeft`); the item stays in the recycle bin with what is left. | Nothing to do: the rest goes when the bin is purged (`files.recycle_days`) or emptied. |
| `400 bad_path`: `That path is longer than 4096 characters or has more than 128 levels` | Since 1.28.0 such a path is refused before it is resolved (folder routes, Files page; for a new chat: `folder not allowed`). No real folder is affected; a script or a pasted path is the usual cause. | Use the real, shorter path. |
| `Part of this folder cannot be read (...)` (403 `denied`) on rename, move or delete | Since 1.28.0 a member cannot change a folder with a sub-folder the gateway cannot list: it cannot be checked for Goose's settings. | Fix the sub-folder's permissions, or ask an administrator. |
| `additionalDirectories: a list of at most 32 folders` | A client asked for a chat with more than 32 extra folders (since 1.28.0). | Fewer extra folders. |
| `The file was changed on the server while it was being uploaded, so it was not kept.` (409 `upload_changed`) | The finished file of a Files upload was not exactly the bytes that were sent (something - an agent, a tool - wrote into the hidden partial file). The audit row `files.upload` (`ok=false`) has both SHA-256 values. | Upload the file again; find out what wrote into the folder. |
| A SHA-256 on the Files page says `recorded at upload ...` or `computed ...` | The value was taken when the upload finished, or when someone computed it; it is shown only while the file's size and modification time are exactly unchanged. Someone who may write the file could still change it and restore both. | For evidence click **Compute again** (reads the whole file now). Download rows in the audit carry the SHA-256 of the bytes actually sent. |
| `.goose-web-recycle.conflict-...` appears in a location | Something else (a file or a link) had the recycle folder's name; Goose Web moved it aside so deletes keep working (audit `files.recycle_conflict`). | Look at it and delete it if it is not needed. |
| `files.refused` rows (`ok = false`) in the audit / SIEM | A Files request was refused with 403: a folder that is not the person's, a read-only folder, a protected name, or Files switched off. Recorded once a minute per person, route and path. | Usually a stale link or a mistyped path; repeated rows for other people's folders deserve a look. |
| `2 SHA-256 computations of yours are running` (429 `busy`) | Spec 041: at most two SHA-256 computations per person at a time (large files take a while). | Wait for one to finish; the result is kept, so a file is computed once while it is unchanged. |
| `2 moves or deletes of yours are running`, `2 previews of yours are running`, `The SHA-256 of this file was just computed` (429 `busy`) | At most two move or delete requests and two previews per person at a time, and one forced SHA-256 (Compute again) of a file per 10 seconds. | Wait a moment and try again. |
| No preview: `There is no preview for this kind of file (...)` (415 `no_preview`) | Only text (shown as text) and PNG / JPEG / GIF / WebP recognised by their first bytes are previewed, images up to 20 MB; SVG is shown as text. | Download the file instead. |
| `That folder is outside your allowed folders` (403 `path_forbidden`) | Non-admins can use only their workspace, the team folder and the team's extra folders. | Add the folder to the team's extra folders (Experience > Folders), or use the team folder. |
| `Access denied by the file system` (403 `denied`) | The operating system refused access to the account the gateway runs as. | Fix file permissions/ownership (section 7.4). |
| `Folder not found` / `File not found` (404) | The path does not exist. | Check the path. |
| Edit: `The reply before this message was saved in the same second, so the chat cannot be cut exactly here` | Goose cuts a conversation by message time in whole seconds; the previous reply and this message share a second (typically a queued message). | Edit the message before it, or use **Fork conversation**. |
| Edit: `this chat is running: stop it before editing a message` / `Stop the current run before editing a message.` | Editing cuts the stored conversation; that is refused while a run is active. | Stop the run (`Ctrl+.`), then edit. |
| Edit: `This message has no server time yet` | The message was shown before 1.6.0 stamped prompts, or the page missed the stamp. | Chat menu > **Reload transcript**, then edit. |
| `upgrade.ps1`: `[!!] goose binary: goose (not runnable)` and "the gateway was NOT restarted" | 1.6.0 no longer looks in `C:\Goose\dist-windows\resources\bin`; Goose is somewhere the auto-detection does not cover. | `scripts\install.ps1 -GooseBinary <path to goose.exe>`, then `scripts\upgrade.ps1 -NoGit`. The old version keeps running meanwhile. |
| Long chats are compacted at about 225k tokens although the model has a 1M window | Since Goose 1.55, `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` defaults to 225000. | Settings > Advanced config: set `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` to your largest window (e.g. `1000000`); applies from the next turn. See ADMINISTRATION 11.5. |
| An extension is missing from a new chat; Goose's log says `failed to start extension ... process quit before initialization` | Goose drops a command (stdio) extension that does not answer its first handshake within 10 seconds (slow start, several chats starting at once). | ADMINISTRATION 11.5. Retry it in the chat's extension panel; make the server start faster or front it with a launcher that answers the handshake at once. |
| Setup: `<appdata>\data\sessions already contains sessions` | The sessions folder you gave would replace existing sessions. | Stop Goose Desktop and the gateway, move the files from `data\sessions` into your sessions folder, delete the empty `data\sessions`, run the installer again. |
| Service-account gateway does not start at boot; task "Last Run Result" 0x80070569 or "logon failure" | The account lacks "Log on as a batch job", or its password changed. | Allow batch logon for the account (local/domain policy); after a password change run `register-service.ps1 -Mode Service -User <account> ...` again (or use a gMSA). |
| Service-account gateway: `Access is denied` for the venv, Goose or the appdata folder in the gateway log | The account cannot read the install, Python or Goose folders, or write the appdata. | Re-run the installer with `-RunAs` (it grants them), or grant Read & execute / Modify yourself; prefer installs outside user profiles. |
| A sandboxed user's chat fails with a provider or connection error, other users are fine | The container cannot reach 127.0.0.1; the provider runs on this machine's loopback. | Use a provider reachable over the network (set `sandbox.network: internet+lan` for a LAN server), or keep that user unsandboxed (administrator). ADMINISTRATION 11.6. |
| A sandboxed agent says `Access is denied` for a folder it should use | The folder is not the user's profile, the team folder or one of the team's extra folders, or it did not exist when the worker started. | Add it to the team's extra folders (Experience > Folders); the grant is applied at the worker's next start (Admin > System > Restart). Programs: `sandbox.read_dirs`. Check with `goose-web sandbox status`. |
| Chat: `The sandbox is unavailable, so your agent cannot start. Contact your administrator.` | MXC cannot run, so sandboxed members' agents do not start (fail closed). Admin > System (Sandbox card and the worker's last error), `gateway.log` (`sandbox mxc: UNAVAILABLE: ...`) and the audit (`sandbox.unavailable`) give the reason. | See section 20 (MXC sandbox). |
| Worker error `sandbox: ...` / `cannot start goose in the sandbox` | Creating the AppContainer, changing a folder's ACL or starting the process failed (for example the gateway's account may not change permissions on an approved folder). | Read `worker-<user>.log` and the gateway log; fix the folder's permissions. |
| Your hints changed in Goose Desktop too after `native-hints enable` | That is the point of managed native hints: one `.goosehints` for the native profile. | `native-hints disable` stops it; earlier versions are in `<system_dir>/backups/native-hints/`. |
| The native `.goosehints` no longer starts with `# Managed by Goose Web ...`, or a direct edit to it is gone after a restart | Since 1.28.2 the managed file has no header (the model reads it in every session), and the gateway brings it up to date at every start, as it does at every hints change. `gateway.log`: `native hints: ... rewritten ...` or `... is current ...`. | Intended. Edit the hints in Goose Web (Settings > Goose hints, Admin > Hints). The previous file is in `<system_dir>/backups/native-hints/`. `native-hints disable` hands the file back to you. |
| `upgrade.ps1`: `Expected one gateway task for this install, found 0` | The install has no logon task (installed with `-NoService`, or the task was deleted). | Register it (`scripts\register-service.ps1`, elevated) or pass `-TaskName '\Folder\Name'`. |
| `name_taken` (409) | A file or folder with that name already exists. | Choose another name. |
| `forbidden: you already have N agents running (limit M)` | `max_concurrent_runs` in the policy (default 3). | Wait for a run to finish, or raise the limit. |
| `forbidden: folder not allowed: <folder>` / `forbidden: project folder not allowed` | Working folder outside the workspace, the team folder and the team's extra folders. | Add the folder to the team's extra folders, then the user reloads. |
| `forbidden: provider not allowed: <provider>` / `model not allowed: <model>` | Not in `allowed_providers` / `allowed_models`. | Adjust the policy. |
| `forbidden: mode not allowed: <mode>` | Not in `allowed_modes`. | Adjust the policy. |
| `forbidden: You are not in a team yet, so you cannot chat. ...` (also a banner on the home page) | The user has no team: created without one, removed from a team, or the team was deleted. They can still sign in and read old chats. | Add the user to a team (Admin > Users > Edit > Team, or the team's Members list). |
| `forbidden: Your team allows no models, so you cannot chat. ...` (or providers, or approval modes) | Since 1.5.0 an empty allowed list allows nothing. The team shows an error warning in Admin > Teams & policy. | Allow values on the team's Experience page, or switch on Any. |
| `forbidden: this chat uses the model '<model>', which your team does not allow. ...` | The chat's provider, model or mode was allowed when the chat started, but not any more. | The user picks an allowed value in the chat header, or an administrator allows it. |
| `forbidden: this chat uses the model '<model>' with the provider '<provider>', which your team does not allow. ...` | Since 1.27.0 a model an administrator gave this person with one provider (Providers for this user only) counts with that provider only. | Pick the provider it was given with, or a model the team allows. |
| A provider given to one person does not reach them | The person is in no team (no chat at all); none of its models is ticked and the team allows none of them; or it is gone from the administrator's profile, so its key is no longer delivered (the user dialog says so). Open tabs get the new rights by themselves (they reconnect). | Admin > Users > Edit > Providers for this user only (ADMINISTRATION 9.9e). |
| `forbidden: GOOSE_MODEL value not allowed by your team` / `provider not allowed` / `model not allowed` | A change of the profile default (`defaults/save`) or of the raw config outside the team's lists. | Pick an allowed value. |
| `forbidden: CONTEXT_FILE_NAMES is managed by Goose Web` | Non-admins cannot change which hints files Goose loads. | Nothing to fix: team hints are set by an administrator. |
| `'.agents', '.goose' and '.claude' folders hold Goose plugins, skills, recipes and agent settings ...` (403 `agents_folder_refused`) | Since 1.13.1 non-admins cannot create, or upload into, a folder named `.agents` (any case) in the file browser: Goose runs the plugins it finds in `.agents\plugins` (SECURITY-ASSESSMENT 10). Since 1.28.0 the same holds for `.goose` and `.claude` (Goose reads skills, recipes and agents from them in a chat's folder) - on the Files page also for renaming, moving and deleting, and for a folder that holds an `.agents`, `.goose` or `.claude` folder. | Add skills through the Skills page; ask an administrator to put a project's `.agents` folder in place if the team really needs it. A folder that holds such a folder (also a `.goose\memory` that Goose's memory extension made) is renamed, moved or deleted by an administrator. |
| `this shared folder has Goose plugins in .agents/plugins (...); plugins run programs as the person who starts the chat, so chats cannot start here` | Since 1.15.1 no member can start a chat in the team folder or the team's extra folders while a plugin is there, even with `allow_shell` (a plugin someone else put there would run as you; SECURITY-ASSESSMENT 12, SD-2). | Start the chat in your own workspace, or ask an administrator to remove the plugin. |
| *Run the Goose plugins in this folder?* (administrators) | An administrator started a chat in a folder members can write that holds plugins (since 1.15.1; since 1.32.0 also a folder that leads to a network share through a mapped drive or a link - a folder written as `\\server\share\...` cannot be a chat's folder on Windows at all - and a person's own extra folder). They would run as you, unsandboxed. | Cancel unless you know who put them there; confirming is audited (`chat.plugins_allowed`). |
| `project skills and agents can only be saved in your own workspace` | Since 1.15.1 a member's project-scope skill or agent (`.agents\skills`, `.agents\agents`) can only be written into their own workspace, never the team folder (SD-3). | Save it in your workspace or as a personal skill; an administrator can add team skills. |
| `the prompt guard blocked this message. This message is too long for the prompt guard to check (... characters; the limit is 16,000)` | Your team's prompt guard reads at most `guard.max_input_chars` characters (since 1.15.1; longer text used to stall the gateway and went unchecked). | Send it in shorter parts, or attach the text as a file the agent reads with a tool. |
| `The prompt guard could not finish checking this in time, so it was blocked` (`guard-timeout`) | A **rule** on this text took longer than `guard.rules_timeout_ms` (1500 ms); since 1.15.1 that blocks (fail closed). Since 1.28.1 this deadline covers the matching itself only - starting a matcher process is not counted, so a busy machine or a check right after a timed-out one can no longer block an innocent call. | Shorten the command; an administrator checks the rule set's regular expressions (Admin > Security > Goose Web guard > Test the rules), or raises `guard.rules_timeout_ms` / `guard.rule_matchers`. |
| `The prompt guard could not run its check just now, so this was blocked` (`guard-matcher-unavailable`) | Since 1.28.1: the rule-matching process could not be started or died - a problem on the gateway's machine, not in your text. It still blocks (fail closed). | Nothing to change in the message; tell an administrator (the reason is in `gateway.log` and the audit). |
| *The prompt guard stopped this chat: ... ran without the permission request the guard checks* (`guard.bypass`) | Goose ran a tool without asking first in a guarded profile: an *Always allow* entry (also one the agent wrote itself), or a provider that runs tools itself (Claude Code, Codex). Since 1.15.1 the run is cancelled and a member's worker restarts with clean settings. | Members: start a new chat. Administrators with the admin guard on: remove the tool's *Always allow* (native `permission.yaml`) or use Auto for that chat. |
| `Too many blocked requests: the prompt guard refuses your requests for N more minute(s)` | 10 blocks within 10 minutes (since 1.15.1, `guard.burst`). | Wait; an administrator has been told. |
| New chat: `this folder has Goose plugins in .agents/plugins (...); plugins run programs, so chats in this folder need the allow_shell permission` | The chat folder holds a `.agents\plugins\<name>` folder, and Goose would start that plugin's commands; your team does not have `allow_shell`. | Start the chat in another folder, or ask an administrator to remove the plugin folder (or to grant `allow_shell` if the plugin is wanted). |
| `'AGENTS.md' is a file Goose reads in chats started in its folder ...` (403 `hint_file_refused`) | Non-admins cannot upload or create anything named `AGENTS.md`, `.goosehints`, `.goose-web-hints.md` or (since 1.28.0) `.gooseignore`, nor rename, move or delete such a file (also by its 8.3 short name) or a folder holding one. | Rename the file (for example `AGENTS.txt`), or ask an administrator to put the content in the Hints library. |
| Goose ignores an `AGENTS.md` or `.goosehints` in the project folder (isolated profiles) | Since 1.5.0 isolated workers load only the composed `config/.goose-web-hints.md` (`CONTEXT_FILE_NAMES`). | Put shared instructions in the Hints library and assign them to the team. Check the result with Admin > Users > View effective hints. |
| Personal hints are not used (warning in Settings > Goose hints) | The team does not allow personal hints (`hints_edit` off, the default for new teams). | An administrator switches on "Members may add personal hints", or moves the content into team hints. |
| A user is in a different team, or in none, after the upgrade to 1.5.0 | Users who were in several teams keep only the team with the lowest id (audit `team.migrate.membership`). | Move the user to the right team. |
| `team recipes are managed by your administrator` | A user tried to delete a recipe that comes from the team library. | An administrator removes it from the team library. |
| `Administrators only` (403 `forbidden`) | Admin endpoint used by a normal user. | Use an administrator account. |
| `Your administrator has turned off self-service two-factor enrolment` | `allowSelfTotp` is off. | An administrator turns it on. |
| `Turn on two-factor for your own account before requiring it for administrators` (409) | Prevents an administrator from locking themselves out. | Enrol two-factor first. |
| `Two-factor is required for administrators` (403) | An administrator tried to turn off their own two-factor while it is required. | Turn the requirement off first, or keep two-factor. |
| `names may contain letters, digits, '.', '_' and '-' and must start with a letter or digit` / `reserved name` | Invalid user, team or item name. Reserved: `appdata`, `workspace`, `_system`, `_deleted`, `_teams`, `library`, `backups`, `logs`. | Choose another name. |
| `Internal error (see the gateway log)` (500 `server_error`) | Unexpected error. | Read `gateway.log` for `unhandled error on <path>` and the traceback. |
| A policy change has no effect | Policies are captured when the WebSocket connects. | The user reloads the page. |
| An API token stopped working | Tokens are refused once expired, for disabled accounts, and while a password change is required; `user reset`, a two-factor reset and account deletion remove them. | Create a new token. |
| Every turn in ONE chat fails with `Network error - check your network connection and try again.` (or another `Network error:` text), while other chats on the same model work | The chat's saved history makes a very large request that the provider resets mid-upload: e.g. an image tool result (a `read_image` call, even an accidental one) is stored as ~2 MB of base64 and goose re-attaches it - `supports_vision: true` on the provider - to EVERY later request of that chat. Some providers (a proxy in front of the model server) reset bodies over ~1.5 MB instead of answering 413. FIX chat-network-error-large-images. | Check the chat's request size in goose's request log (`%APPDATA%\Block\goose\data\logs\llm_request.*.jsonl`, first line = the payload; look for `image_url` data URIs). Repair: stop the worker, back up `sessions.db` (sqlite backup API), replace the big `"type":"image"` block(s) in that session's older messages with a short text note, start again - the chat then loads and runs (request 5.5 MB -> 1.26 MB in the case worked). |

---

## 17. Reporting security issues

Do not report security vulnerabilities in public issues, pull requests or discussions. Follow
[SECURITY.md](../SECURITY.md): use GitHub Security Advisories (the **Report a vulnerability** button on the
repository's **Security** tab).

Include:

- the Goose Web version (`goose-web version`, or `python -m goose_web version`);
- the Goose version (`goose --version`);
- the Windows version;
- steps to reproduce and the impact;
- your configuration with all secrets removed (passwords, client secrets, tokens, webhook URLs).

Supported versions and what is in and out of scope are listed in [SECURITY.md](../SECURITY.md). For ordinary bugs,
open a normal issue with the relevant lines from `gateway.log` and `worker-<user>.log`, again with secrets,
user names and host names removed.

## 18. Prompt guard

| Symptom | Cause | Fix |
|---|---|---|
| Admin banner *Prompt Guard: the Prompt Guard 2 classifier is not available - prompts and tool calls are allowed and logged until it is ...* (the reason on hover, for example *The Prompt Guard model is not installed ...*) | A team or the admins have the guard on but the model is not installed (the download during install/upgrade failed, or the model was removed). | `goose-web guard install-model`, then *Check now* under Goose Web guard at the bottom of Admin > Security (the banner's *Open Security* link). Until then rules still apply and the classifier fails open. |
| Admin > Security, row *Prompt Guard 2 endpoint*: *Listening, but the Prompt Guard 2 model is not installed on this computer ...* (since 1.32.1; the verdict is `NOT guarded`) | The model was never installed - the Linux installers before 1.32.1 did not install it - or its download failed. Until it is, Goose uses its patterns only and the Goose Web guard's classifier fails open. | `goose-web guard install-model`; on Linux, as the service user: `sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`. Then reload the page. |
| Admin > Security, row *Prompt Guard 2 endpoint*: *Listening, but the Prompt Guard 2 model cannot be used (...)* | The model or its runtime does not load, or a classification by the Goose Web guard (a guarded chat, the warm-up at the start, *Check now*) failed or timed out (the reason in brackets says which), or its state could not be read. | `goose-web guard status` says why (on Linux, as the service user: `sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard status`). A damaged model: `guard install-model --force` (the same form). A runtime that is not installed (onnxruntime, tokenizers): install the locked dependencies again and restart the gateway - on Windows, as the gateway's normal (non-elevated) Windows user in the install folder, `powershell -ExecutionPolicy Bypass -File scripts\upgrade.ps1 -NoGit` (it reinstalls the locked dependencies and restarts the gateway; the code stays as it is; like every upgrade it refuses while a chat runs - `-WaitHours 12` waits; ADMINISTRATION 20.1), on Linux `sudo -u goose /opt/goose-web/.venv/bin/python -m pip install --require-hashes -r /opt/goose-web/requirements.lock`, then `sudo systemctl restart goose-web`. A timeout: the *took longer than N ms* row below. Its state could not be read: the error is in the gateway log (`<system_dir>/logs/gateway.log`; on Linux also `journalctl -u goose-web`) as *goose security: reading the Prompt Guard model's health* - a fault of the gateway, not of the model. Then *Check now* under Goose Web guard at the bottom of Admin > Security, and reload the page: the row shows the last error until the guard has scored again. |
| `guard install-model`: *the download failed after 3 attempt(s) (ConnectError / ConnectTimeout / ProxyError / HTTP 403 ...)* | A proxy or firewall blocks `github.com` / `release-assets.githubusercontent.com`, or there is no internet access. | Behind a proxy: `set HTTPS_PROXY=http://<proxy>:<port>` in the same window and run it again (on Linux: `sudo -u goose env HTTPS_PROXY=http://<proxy>:<port> /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`). Otherwise download the zip from the release `prompt-guard-2-22m-onnx-1` on another computer, check its SHA-256 (ADMINISTRATION 9.10), copy it over and run `goose-web guard install-model --file <zip>` (on Linux: where the `goose` user can read it, in the form above). |
| *the server offers N bytes, the pinned package has M* / *larger than the pinned package* | A proxy returned something else (a block page) or the file was changed. | Nothing was installed; use `--file` with the published zip, or ask your proxy team to allow the download. |
| Banner *... took longer than N ms* | The CPU is busy or the text is long. | Raise `guard.timeout_ms`, lower `guard.max_windows` or `guard.max_input_chars` (longer text is then refused / asked instead of scored), or check `goose-web guard status`. |
| `goose-web guard status` / `check`: *model folder permissions: ... has its own owner-only permissions* | Goose Web 1.14.x installed the model with Python 3.12.4+ and the folder got an owner-only DACL; a gateway running as another account (install.ps1 -RunAs) cannot read it and the classifier fails open (SB-1). | `goose-web guard install-model --if-missing` (1.15.1 repairs it), or `icacls "<folder>" /reset /T`. |
| `goose-web guard install-model`: *no package source* | `guard.model_url` or `guard.model_sha256` is set without the other in config.yaml. | Set both, or remove both to use the published package; or `--file <zip>`. |
| *SHA-256 mismatch* / *does not match its SHA-256 in export.json* | Wrong or damaged package (with `--file`: not the published zip; a package of your own needs `--sha256`). | Download again or use the right file; nothing was installed. |
| *forbidden: the prompt guard blocked this message* | The classifier flagged the message (or a prompt rule matched). | Rephrase; an admin can test it in Admin > Security > Goose Web guard > Test the rules. A false positive on legitimate security content: lower the impact with *Check what members type* off for that team. |
| *The prompt guard blocked a call to ... (rule ...)* | A rule matched the tool's arguments. | Intended; edit the rule set if it is too broad (Test box). |
| *this chat uses the approval mode 'auto'* for a guarded member | Guarded teams use Approve. | Pick Approve for the chat; the team can turn on *Guarded auto*. |
| Admin: *use Approve (guarded) or Auto (not guarded)* | The admins' guard is on and the chat is in Smart approve. | Switch the chat's mode. |
| `guard.unavailable` lines in activity.jsonl | Classifier down (repeated at most every 10 min). | As above. |

---

## 19. Steer, Stop and state after a refresh

**How steering works.** Goose answers a steer at once (that only means *accepted*). The agent reads it at its next
step: after the model's current reply or after the current tool call. In a long chat the model's first reply can
take minutes, so a steer can wait that long. When a run ends, Goose drops the steers the agent has not read yet,
without telling anyone. Since 1.15 the gateway tracks each steer and gives undelivered ones back (bug
steer-lost-on-slow-turn, 2026-11-10).

| Symptom | Cause | Fix |
|---|---|---|
| The steer bubble says *waiting for the agent's next step* for minutes | The model is still writing its reply (long chat, slow provider). | Wait. Or press Stop and send the text as a new message. |
| *Steer not delivered ... It is back in the queue* after Stop | You stopped the run before the agent's next step; Goose discarded the steer. | Click **Send** on the held queue item (or edit / remove it). |
| A steered message was "lost" in a version before 1.15 | Same cause, but older versions showed it as sent. | Send it again. `chat.steer` lines (1.15+) in activity.jsonl show when a steer was sent (length only). |
| *Steer refused: forbidden: the prompt guard blocked this message* | Steers go through the same prompt guard as prompts (1.15). | As for prompts (section 18). |
| *Not connected: Stop was not sent* | The page had lost its connection (often a reverse proxy dropping idle WebSockets, section 6). | Wait for "Connected", press Stop again. |
| Stop / Steer do nothing and the chat shows idle while the agent clearly works; gateway.log says `session <id> changed outside this worker` | The chat is running in **another Goose app** on the same native profile (Goose Desktop or the CLI share its sessions database). Goose Web only sees, steers and stops runs of its own worker. | Stop or steer it in the app that runs it. Do not type in Goose Web at the same time: that starts a second run of the same chat in another process. |
| A queued message was not sent after a Goose Web restart; it says *Kept across a Goose Web restart* | The run it waited for was interrupted by the restart (the chat shows *Error: Interrupted*). Restored queue items are never sent automatically. | Click **Send**, edit or remove it. |
| `the queued messages of this profile are limited to 32 MB together` / `at most 20 chats can have queued messages` / `at most 10 steers can wait for the agent's next step` / `this chat is not open in Goose Web` | Queue limits since 1.15.1 (one user could stall the whole gateway with huge queues; SECURITY-ASSESSMENT 12, SC-2). | Send or remove queued messages first; open the chat before queuing. |
| A queued message shows *Queued by <name>* and is not sent when the run ends | Since 1.15.1 a tab sends only its own user's queued messages automatically, and an administrator viewing your profile never sends anything by itself (SC-1/SC-6). | Click **Send**, edit or remove it. |
| A chat suddenly closes with *Your sign-in expired* or the connection drops after an account change | Since 1.15.1 deleting, disabling or resetting an account, or revoking a session / API token, closes that user's open sockets at once (others are re-checked every 30 s); drafts are cleared when the sign-in expires. | Sign in again. |
| Counters (need you / working / done) reset | Before 1.15 they lived only in the gateway's memory and were lost when it restarted. Since 1.15 *done* and *error* markers and queues are kept in the `chat_state` table; a refresh never resets them. *Working* after a restart is impossible (the runs end with the gateway); such chats show *Error: Interrupted*. | Upgrade to 1.15. |
| Unsent text in the message box is missing on another device | Drafts stay in the browser that typed them (localStorage, cleared at sign-out). | By design. |
| *Goose Web is restarting for an update: send this again in a minute.* (`-32010`) and the text is back in the box | The gateway drains right before a restart (1.16.0): new prompts are refused for up to a few minutes so no run starts just before it. | Send it again after the restart. `goose-web gateway undrain` ends a drain by hand. |
| *This chat is running elsewhere (Goose Desktop, the goose CLI or a scheduled job) ...* (`-32011`), or the chat shows *Working elsewhere - read-only* instead of the message box | Another program on the native profile is running this chat (spec 020); two programs writing one chat would corrupt it. | Wait until it has finished (the message box comes back), or stop it in the program that runs it. If nothing runs it any more (the program was killed in a tool call), the banner goes after `elsewhere.stale_minutes` (30). |
| A chat that finished in Goose Desktop / the CLI / a scheduled job stays in **Done** although I looked at it | Done (since 1.16, administrators) is cleared only by an interaction in Goose Web: Goose Web cannot see what you open in Desktop or the CLI. | Open it in Goose Web, click **Clear** on its card, or **Mark all read** in the Herd's Done column. |
| `upgrade.ps1` / a deploy says *Something is running in Goose Web* and lists chats (`gateway: BUSY: ...`) | Since 1.16.0 the busy check asks the gateway, which also sees turns waiting for long tool calls or sub-agents (the CPU check before 1.16 missed them and restarted anyway). | Wait, use `upgrade.ps1 -WaitHours 12`, or `-Force` to interrupt them (they then show *Interrupted*). `goose-web gateway status` shows what runs. |
| The busy check says *state unknown: the gateway (pid N) did not answer* | A 1.16+ gateway did not answer its control channel (`<system_dir>\run\`) within 20 s: overloaded, hung, or the folder is not writable. | Check `gateway.log`; restart the gateway yourself when it is safe (users see *Interrupted* on running chats). |

## 20. MXC sandbox (since 1.19.0)

Start with `goose-web sandbox status` (exit 1 when sandboxed members cannot start) and `goose-web check`. The
reason is also in Admin > System > Sandbox, in `gateway.log` (`sandbox mxc: ...` lines) and, for each refused
start, in the audit log (`sandbox.unavailable`). Fix the cause; the gateway checks MXC again within 30 seconds, no
restart needed. To keep members working meanwhile: `sandbox.fallback: appcontainer` (or `sandbox.backend:
appcontainer`) in `config.yaml`, then restart the gateway.

| Reason shown | Cause | Fix |
| --- | --- | --- |
| `...\wxc-exec.exe is not installed (run: goose-web sandbox install-mxc)` | The executor was never installed (an upgrade whose download failed, a new `sandbox.mxc_dir`). | `goose-web sandbox install-mxc`; offline: `npm pack @microsoft/mxc-sdk@1.0.1` elsewhere, then `install-mxc --file <tgz>`. |
| `... does not match the pinned wxc-exec.exe 1.0.1 (SHA-256 ...); it is not run` | The file was changed or replaced (or a different version copied in by hand). Goose Web never runs it. | Find out who changed the install folder (`goose-web check` reports writable install folders), then `goose-web sandbox install-mxc --force`. |
| `the Authenticode signature of wxc-exec.exe is 'NotSigned' / 'HashMismatch' / 'UnknownError'`, or `signed by '...', not by 'CN=Microsoft Corporation, ...'` | The signature check failed. `UnknownError` can mean that PowerShell could not check the certificate chain. | `install-mxc --force`; run `powershell Get-AuthenticodeSignature <path>` to see the details. |
| `Windows build 26100.NNNN is older than 26100.9278 ...` | MXC process containers need Windows 11 24H2 / Server 2025 code base with the 2026 updates. | Install the Windows updates, or use `sandbox.backend: appcontainer`. |
| `probe tier is '...'`, `this Windows lacks baseContainerSupports...`, `wxc-exec --probe did not answer` | MXC's own capability probe failed (`wxc-exec --probe` prints it). | Install the Windows updates; meanwhile use the AppContainer backend. |
| `MXC refused to start the sandbox (policy_validation): ...` (worker last error) | MXC rejected the policy, for example a folder in `sandbox.read_dirs` or a team folder it cannot use. | Read `worker-<user>.log` from the last `==== ... (sandbox mxc` line; correct the folder setting. |
| `a program in the container could not initialise (STATUS_DLL_INIT_FAILED ...)` | A program the agent starts needs a DLL from a folder the container cannot read. | Add the program's folder to `sandbox.read_dirs`. |
| `sandbox configuration: sandbox.backend is 'xyz' ...` | A typo in `sandbox.enabled` (1.19.1: an unknown value counts as on), `sandbox.backend`, `sandbox.fallback`, `sandbox.network` or the proxy limits. | Correct `config.yaml` and restart. |
| `...\1.0.1 holds files that are not part of the pinned executor (userenv.dll, ...); wxc-exec.exe would load a DLL placed next to it, so it is not run` | Something put a file into the executor's folder (since 1.19.1 only `wxc-exec.exe` and `install.json` may be there). | Find out who wrote it (the install folder's permissions), then `goose-web sandbox install-mxc --force` (a clean folder). |
| `wxc-exec could not be put in a kill-on-close job; it is not started` | Windows refused the job object (since 1.19.1 a fail-closed error, before a warning). | Restart the gateway; check that nothing else puts the gateway in a job without nesting support. |
| `MXC sandbox not started: N file(s) in the member's folders are hard links to files outside them ... (<file> = <other name>)` | A hard link (typically made while the member ran in the AppContainer backend) gives a file outside the member's folders; MXC grants are path-based (1.19.1). | Check what the other name is (`fsutil hardlink list <file>`), delete the link inside the member's folder (or the outside file if it was planted), then let the member start again. |
| `sandbox.read_dirs entry '...' is never granted to members: ...` (`sandbox status`, `check`) | A read_dir names the system folder, the profiles root, a member's or the native profile, or a network/device path (1.19.1). | Remove or correct the entry; the other read_dirs keep working. |

**Network inside MXC.** The agent's network goes through its egress proxy (HTTP/HTTPS only). In a member's chat:

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403 Forbidden` from the proxy: `Goose Web sandbox: <host:port> is not allowed: ...` | The destination is not allowed for this member: loopback or this machine (only `sandbox.relays`), a LAN address with `network: internet`, a link-local/metadata address, or `network: none`. | Add the local service to `sandbox.relays`, or set `sandbox.network: internet+lan`. The refusal is in the activity log (`sandbox.egress`, `decision: refused`) and in `gateway.log`. |
| `407 Proxy Authentication Required` | A program sent a request without the member's credential, for example Windows' own certificate-revocation download (harmless: HTTPS still works) or a tool that strips credentials from the proxy URL. | Use a tool that keeps the credential from `HTTP_PROXY`; revocation lookups need nothing. |
| `503 ... too many connections` | More than `sandbox.proxy_max_connections` open connections for this member. | Raise the limit; look for a tool that opens connections in a loop. |
| `503 ... too many name lookups of this member at once` | Since 1.19.1 a member has at most two DNS lookups in flight (slow lookups must not slow the gateway). | Retry; a tool that resolves many different names at once should be throttled. |
| `403 ... single-label host names (no dot) are not resolved` / `.local (mDNS) names are not resolved` | Since 1.19.1 names without a dot (LLMNR/NetBIOS) and `.local` names are not looked up for sandboxed members. | Use the full DNS name, or add the service to `sandbox.relays` (a relay may use a short name). |
| `400 ... bad host name` | A malformed or over-long host name (a label over 63 or a name over 253 characters, characters outside letters, digits, `-`, `_`). | Fix the URL. |
| The activity log shows `sandbox.egress` with target `(summary)` | Since 1.19.1 a member's first 30 egress decisions of a minute are logged one by one, the rest as one summary per minute with counts per destination. | By design; the counts are in `detail.destinations`. |
| ssh, git over ssh, a database client or a Node 22 `fetch` time out or are refused | No HTTP proxy support: those have no network in an MXC container (accepted for MXC). | Use HTTPS remotes; Node 24+ honours the proxy (`NODE_USE_ENV_PROXY=1` is set); otherwise the AppContainer backend. |
| A model provider on this machine is unreachable | Its `host:port` is not in `sandbox.relays`. | Add it (for example `127.0.0.1:4000`); provider URLs stay unchanged with MXC. |

## 21. Network shares and team locations (since 1.32.0)

Start with **Check** next to the location (Admin > Teams & policy > the team > Folders > Team locations): it applies
the rules of a save for that one folder (a read-only location inside a writable one is caught only by the save) and
tries the location from this computer as the account Goose Web runs as (audited as
`team.location_check`). A grant an agent start leaves out is logged in `gateway.log` (`sandbox mxc: <user>: grant
<path> refused: <why>`). The rules are in ADMINISTRATION 9.9g.

| Symptom | Cause | Fix |
|---|---|---|
| Saving a location: *... '&lt;server&gt;' is this computer (or cannot be resolved) ...* | The server name is this computer under another name or address, or no name lookup finds it. | Add the local folder instead, or fix the name (DNS) and save again. |
| Saving: *... administrative shares (C$, ADMIN$, IPC$ and every share ending in $) are not allowed* | `...$` shares are refused. | Create an ordinary share on the server. |
| Saving: *... the share leads to another place (..., a DFS link or a redirect): add that folder itself as the location* | The path is a DFS namespace link (or another redirect) to another server or share - or a link on the share to a place that is no network location (a local folder, a device form). Goose Web asks where the location physically leads. | Add the target the message names, or remove the link on the share. |
| Saving: *... the share is part of a DFS namespace (its links can lead to other servers): add each target share itself as the location* | The share is a DFS namespace (its server marks it with `SMB2_SHARE_CAP_DFS`): a link in it can lead to any server, where no check of Goose Web or the sandbox would follow. | Add each share the namespace's links lead to (`\\fileserver\projects`) as a location of its own, never the namespace (`\\domain\dfs`). |
| Saving: *... the folder is reached through a link or a short name on the server (it really is X): enter X itself, so it holds whatever name a member uses* | The location, denied or read-only folder is written through a symbolic link on the share or a short 8.3 name (`PROJEC~1`). Denied and read-only folders are compared as written, so a member who used the real name would go around them; the sandbox gets a location as written. | Enter X, the path the message gives. |
| Saving a Denied or Read only folder: *... the share did not answer, so whether the folder is written as it really is (no link or short name on the server) cannot be checked now - save it again when the share answers* (**Check** with Denied or Read only says the same) | Resolving the folder - where it really leads - failed or took longer than about 3 seconds, so its real name cannot be checked, and nothing would check it later: the share's server did not answer in time, or Windows gave no physical network name for the share (`FileNetworkPhysicalNameInformation`) or no SMB 2/3 share details for it (`FileRemoteProtocolInformation`: whether the share is part of a DFS namespace). A failed check is remembered for 10 seconds: a save inside that time gets the same answer. A Read & write location is saved in this case and checked again at every sandbox start. | With Denied or Read only, **Check** stops at this same message before its own test of the server. Do **not** switch the row to Read & write to test it: the team page saves every change by itself, so that gives the members the folder with write access, and switching back is refused again while the share does not resolve. Test the server without changing the row: add a location to a team that has no members and is not the default team for new users (a new user or a first directory sign-in joins that one), choose **Read & write** on the new row before you enter the folder (a new row starts as Read only), press **Check** there and remove that row again - or ask the API, which saves nothing: `POST /api/admin/teams/{id}/locations/check` with `{"path": "<the folder>", "access": "write"}` (API.md). That Check says when the server does not answer on SMB (TCP 445 or 139), and when Windows gives no physical network name for the share it says *the share sent the gateway to another place (a DFS referral or a redirect)* (the two rows on that message below). If that Check passes - or fails only at writing (*cannot write there*) - Windows gives no SMB 2/3 share details for the share, or resolving it takes longer than 3 seconds (a passing Check shows how long it took): the share must be one for which Windows reports its SMB 2/3 details (the SMB 3.1.1 share of the spec 051 measurements did; no other was measured), on a server that answers within about 3 seconds. Then save again, at least 10 seconds after the last try. |
| `gateway.log`: *grant ... refused: the share is part of a DFS namespace (its links can lead to other servers): grant each target share* | A Read & write location saved while its share did not answer turns out to be a DFS namespace share. The agent starts without it. | Replace the location with its target shares (row above). |
| `gateway.log`: *grant ... refused: the location is written through a link or a short name on the server (it really is X)*; members cannot open anything in it on the Files page either | A Read & write location saved while its share did not answer is written through a link or a short name. The agent starts without it, and the file browser refuses every path in it. | Save the location again as X. |
| Saving: *... a protected folder is on this share at or below this folder, or the folder lies inside one ...* | The share holds, or lies inside, Goose Web's system or profiles folder, a native Goose profile, Goose Web's install or the account Goose Web runs as - or the real place of one of these could not be worked out just now (one of them, for example a redirected AppData or a native profile, is itself on a share whose server did not answer within 3 s): then every network location is refused with this message, for about 10 s at a time. | Share a folder that holds none of these. If none of them is on that share, make the server that holds the redirected folder answer, then save again. |
| Saving on Linux: *Locations must be absolute paths: ...* (a share path written with backslashes), *a network (UNC) path: on Linux, mount the share ...* (a `//server/share` path, and Check for either form) or, for a Denied location, the general network-path reason | Linux has no network (UNC) paths. | Mount the share (CIFS, NFS) so the `goose` account can use it, and add the mount point (ADMINISTRATION 9.9g). |
| Check: *the server does not answer on SMB (TCP 445 or 139) from this computer* | A firewall or VPN is in the way, or the server is down. | Open TCP 445 from this computer to the server; check the server. |
| Check: *the gateway's account cannot read it (...)* or *cannot write there (...)* | The account Goose Web runs as has no rights on the share or the folder. *cannot write there (SentElsewhere)*: reading the folder passed, but the share sent the write test to another place (a DFS referral or a redirect) - when reading the folder is sent elsewhere, Check says *the share sent the gateway to another place ...* instead. | Give that account access (its saved credentials, or the domain), or choose Read only. For `SentElsewhere`: as in the row on *The share sent this file to another place ...* below. |
| Members: `503 share_unreachable`, *The network share `\\server\share` is not reachable right now ...* | The server did not answer on SMB within about 3 seconds - or it accepted the connection but took longer than 5 seconds to resolve a path, which marks it unreachable too; the answer is kept for 30 seconds. | Wait, then try again; check the server (an open TCP port 445 is not enough: it must also answer a path within 5 seconds). |
| Members: `429 busy`, *Too many requests for a network share are running for you at once; try again in a moment.* | That person already has as many share requests running as one person may (2; 1 on a server with fewer than 4 cores - half of the 4 paths Goose Web resolves on one server at once), or all people together are using the share slots (half of min(32, cores + 4)). Cancelling an upload on a share needs a slot too. | Wait until the running share requests (theirs or other people's) finish, then try again. A cancel refused this way changed nothing: a script sends it again; after a cancel on the Files page the clean-up removes the partial file once nobody has added to it for 24 hours. If many people use shares at once, give the gateway's computer more CPU cores (the total follows its core count). |
| Members, now and then on a busy share: `403 path_forbidden` (Files page: `403 denied`), *That folder is outside your allowed folders (or is a denied folder)*, for a folder in their own share location | Goose Web resolves at most 4 paths on one server at once (16 in all); a path beyond that is refused at once with the ordinary 403 - also while earlier requests to a slow server are still waiting on it. One person's requests hold at most 2 of the 4. | Try again in a moment; if it keeps happening, check how fast the server answers, or spread busy locations over servers. |
| Members: `403 denied`, *The share sent this file to another place; it is not sent.* (download), *The share sent this folder to another place; it is not listed.* (listing) or *The share sent this item to another place; nothing is shown.* (details); `404 not_found` from a preview, a SHA-256 or `GET /api/fs/read` for a file that is there; a SHA-256 or a preview: `403 denied`, *The share sent this item to another place; nothing was read or changed.* (also for a new folder, a rename or a restore); a script's `GET /api/fs/read`: `403 denied`, *The share sent this file to another place; it is not read.*; the file details show the type `unreadable` | The share's server answered this very request with another server or share (a DFS referral or a redirect). Goose Web reads and changes only what is on the location's own server and share, so it refused. A change sent elsewhere changes nothing: a new folder, rename or restore answers `403 denied`, an upload `403 read_only_folder`, an upload piece whose partial file was sent elsewhere `409 upload_lost`, and a move or delete lists the item under `failed` with that refusal. A `404` comes when the first open of a preview, a SHA-256 or `GET /api/fs/read` - the stat that checks the file - is sent elsewhere (the check counts the file as none), or, for a preview and `GET /api/fs/read`, when the audit's stat after the read is (their last open, for the audit row: nothing is returned and no audit row is written). When that check passes and a later open of the file is sent elsewhere, a SHA-256 and the preview (its read of the first bytes and of the content) answer *The share sent this item to another place; nothing was read or changed.*, and `GET /api/fs/read` answers *... it is not read.*; a plain access denied at that read is *Access denied by the file system (or the file is in use)* instead (section 16). The file details read the file's type through one more open: when that open is sent elsewhere (or fails in any other way), the details are shown (`200`) with the type `unreadable`. | Find out why the server sends the path elsewhere (a DFS link inside the share, a redirect, a moved share) and add the place it leads to as the location itself. For the type `unreadable`, check also that the account Goose Web runs as may read the file. |
| Check: *the share sent the gateway to another place (a DFS referral or a redirect)* | Reading the location from this computer was sent to another server or share - or Windows gives no physical network name for the share (the row below). | As in the row above (or the row below). |
| Members: everything in a share location is refused as in the row two above (*The share sent this folder to another place; it is not listed.* ...), and **Check** with Read & write says *the share sent the gateway to another place (a DFS referral or a redirect)* - but the share has no DFS link and sends nowhere | Windows gives no physical network name for the share (`FileNetworkPhysicalNameInformation`, asked for every handle on a share). Goose Web refuses every share handle whose physical place it cannot tell, with the same answers as for a real referral. The location cannot be resolved either, so it is never granted to the sandbox, and a Denied or Read only folder on it cannot be saved (*... cannot be checked now*, above). | The share must be one for which Windows reports the physical network name of an item on it - the SMB 3.1.1 share of the spec 051 measurements did (SECURITY-ASSESSMENT 30.4; no other was measured); then press **Check** again. |
| Members, downloading from a share (Windows only - on Linux a share is a mounted folder, downloaded like any local file): `503 unavailable`, *This server cannot send a file from a share safely (its Starlette has no file-open hook); ask an administrator to update Goose Web.* | The installed Starlette has no `FileResponse._open_file`, through which Goose Web sends a share file from the handle it checked; without it the file would be opened again by name. Only share downloads are refused. | Upgrade Goose Web with `scripts\upgrade.ps1` (ADMINISTRATION 20.1; `-NoGit` keeps the code you have): it installs `requirements.lock` into the gateway's virtual environment and restarts the gateway. (`install.ps1` is not the way on an existing install: there it warns *To upgrade, stop here and run scripts\upgrade.ps1 (keeps every setting, backs up first).*) Or by hand, in PowerShell in the install folder, when no chat is running (stopping the gateway ends running chats; `upgrade.ps1` checks for that itself): `Stop-ScheduledTask -TaskPath '\GooseWeb\' -TaskName GooseWeb_Gateway` (so nothing in the virtual environment is in use while packages are replaced; a task that runs as another account usually needs administrator rights to stop and start), then `.venv\Scripts\python -m pip install --require-hashes -r requirements.lock` - a `.venv` the installer made with uv has no pip ("No module named pip"); there: `uv pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock`, or, when `uv` is not on PATH, the uv that Goose ships: `& "$env:LOCALAPPDATA\Goose\bin\uv.exe" pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock` - and then `Start-ScheduledTask -TaskPath '\GooseWeb\' -TaskName GooseWeb_Gateway`. `requirements.lock` pins Starlette 1.10.0, which has the hook: `.venv\Scripts\python -c "import starlette; print(starlette.__version__)"` must then print `1.10.0`, and a download from the share must work (ADMINISTRATION 9.9g). |
| A script: `400 bad_path`, *Attachments are saved in the chat's folder, which cannot be a network location. Upload to a share from the Files page.* (`POST /api/fs/upload`, or `POST /api/fs/uploads` with `target` `chat` or without `target`) | Chat attachments go to the chat's folder, which is never a network share on Windows. | Upload into the share folder with `POST /api/fs/uploads` and `"target": "folder"`, as the Files page does. |
| A member's agent cannot reach a share that the Files page shows | The agent started before the location was added (a running agent keeps the folders it started with), or `sandbox.backend` is `appcontainer` (it cannot grant a share; the team page warns *Network locations need the MXC sandbox backend, but sandbox.backend is 'appcontainer' ...* - `network_needs_mxc` in the API), or the share could not be checked at the agent's start (*the share could not be checked for where it leads (its server did not answer in time)* - also when Windows gives no physical network name or no SMB 2/3 share details for the share), or the grant was refused as a DFS namespace share or a location written through a link or a short name (the two `gateway.log` rows above). | Let the agent restart after its run, use the MXC backend, check the server and what Windows reports for the share (the *... cannot be checked now* row above), fix the location as the `gateway.log` line says. |
| A chat cannot start in a share: *a network location cannot be a chat's working folder on Windows ...* | Windows' command shell cannot work in a network folder. | Start the chat in the workspace or the team folder and use the share by its path. |
| Team page (*What this team still needs*): *The location '...' is on the server that also holds a folder no team may reach (...). Make sure this share does not lead to that folder ...* (`share_server_protected` in the API) | The location is on a server that also holds a protected folder on another share. | Make sure this share does not lead to that folder (for example through another share name for it). |
