# Administration guide

This guide is for the person who installs and runs a Goose AI Web Interface (goose-web) gateway. It explains how
to install it, expose it safely, manage users, teams and policies, look after the Goose workers, and back up,
upgrade and remove it.

Related documents:

| Document | Contents |
|---|---|
| [../README.md](../README.md) | overview, quick start, limitations |
| [CONFIGURATION.md](CONFIGURATION.md) | every `config.yaml` key, environment variable, CLI flag and script parameter |
| [API.md](API.md) | the REST and WebSocket contract |
| [ARCHITECTURE.md](ARCHITECTURE.md) | how the gateway, the hub and the workers fit together |
| [USER-GUIDE.md](USER-GUIDE.md) | the web UI from a user's point of view |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | symptoms, causes and fixes |
| [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md) | threat model, findings (GW-xx, NEW-xx) and the deployment hardening checklist |
| [../SECURITY.md](../SECURITY.md) | supported versions and how to report a vulnerability |

Examples in this guide use the host name `goose.example.org`, the gateway address `192.168.1.10`, a reverse proxy at
`192.168.1.2`, the users `alice` and `bob`, the install folder `C:\GooseWeb`, the gateway's scheduled task
`\GooseWeb\GooseWeb_Gateway` (the installer's default task path, `install.ps1 -TaskPath`; `goose-web check` prints
yours on its `autostart task:` line) and the default profiles root `C:\Goose_Web_Profiles`. Replace them with your
own values.

## Contents

1. [How the gateway works, in short](#1-how-the-gateway-works-in-short)
2. [Supported platform: Windows and Linux](#2-supported-platform-windows-and-linux)
3. [Installing](#3-installing)
4. [First start and the initial admin password](#4-first-start-and-the-initial-admin-password)
5. [Running as a service](#5-running-as-a-service)
6. [Network exposure: reverse proxy, TLS, hosts and origins](#6-network-exposure-reverse-proxy-tls-hosts-and-origins)
7. [Users and sign-in](#7-users-and-sign-in)
8. [API tokens](#8-api-tokens)
9. [Teams and policies](#9-teams-and-policies)
10. [Shared goose hints](#10-shared-goose-hints)
11. [Profiles](#11-profiles)
12. [Workers](#12-workers)
13. [Schedules and the native scheduler](#13-schedules-and-the-native-scheduler)
14. [Notifications and webhooks](#14-notifications-and-webhooks)
15. [Herd view, peers and viewing another user's chats](#15-herd-view-peers-and-viewing-another-users-chats)
16. [Audit log](#16-audit-log)
17. [Windows tools: ownership check and host tasks](#17-windows-tools-ownership-check-and-host-tasks)
18. [Logs](#18-logs) (18.1 [Forwarding to Splunk or another SIEM](#181-forwarding-logs-to-splunk-universal-forwarder-or-another-siem))
19. [Backups and restore](#19-backups-and-restore)
20. [Upgrades](#20-upgrades)
21. [Uninstalling](#21-uninstalling)
22. [Checklist for a new deployment](#22-checklist-for-a-new-deployment)
23. [Security hardening checklist](#23-security-hardening-checklist)
24. [Quick reference](#24-quick-reference)

## 1. How the gateway works, in short

- The gateway is one Python process (Starlette + uvicorn) that serves the web UI, a REST API under `/api/` and a
  JSON-RPC WebSocket at `/ws`. It listens on `server.host:server.port` (default `127.0.0.1:8710`). It has no TLS of
  its own.
- For every user profile it starts one `goose serve` worker on demand. A worker listens on `127.0.0.1` on a random
  port, with a random per-worker secret, and the gateway holds one ACP connection to it. All browser tabs of that
  user share this connection, so closing a tab never stops an agent.
- Every ACP call from a non-admin goes through a default-deny method firewall (`goose_web/policy.py`). Admins are
  not restricted.
- State lives in a SQLite database `<system_dir>/goose-web.db` (default `<profiles_root>/_system/goose-web.db`) and in
  the profile folders under `paths.profiles_root`.
- All workers run as the same OS account as the gateway. Profile isolation keeps users' chats, settings and secrets
  apart, but it is a privacy boundary, not a hard security boundary (see section 11). The Windows sandbox makes the
  operating system enforce the folder boundaries of non-admin users' agents (section 11.6).

## 2. Supported platform: Windows and Linux

Goose Web runs on **Windows** (Windows 10/11 or Windows Server 2019 and later, with Python 3.11 or later; the
installer prefers `uv` with Python 3.13 when available) and, **since 1.31.0, on Linux x86_64** (Ubuntu 26.04,
Debian 12+) as a systemd service. Sandboxed members need **bubblewrap 0.11 or later** (MXC's proxy-only network
uses it; otherwise `goose-web sandbox status` says it "needs bubblewrap 0.11+"): Ubuntu 26.04 ships 0.11.1, and
Debian 12 needs its security updates (they bring 0.12.0; its 0.8.0 is too old - run `apt-get update` and
`apt-get install --only-upgrade bubblewrap` before `install.sh`, which installs a missing bubblewrap but never
upgrades one); Ubuntu 24.04 ships 0.9.0, where a
sandboxed member's agent does not start (fail closed; checked 2026-12-23, spec 051) - check `bwrap --version` on any
other distribution. `goose-web serve` refuses every other system (macOS has no per-user sandbox
in Goose Web).

Why the platform list is short: each isolated non-admin user's agent runs in its own container, so the operating
system enforces the folder boundaries between users and blocks loopback (section 11.6).
- **Windows**: Microsoft Execution Containers (MXC, the default since 1.19.0, Windows build 26100.9278 or later) or
  Goose Web's AppContainer backend.
- **Linux**: the same pinned MXC package (`@microsoft/mxc-sdk` 1.0.1, the `lxc-exec` executor) with its
  **bubblewrap** backend - unprivileged user namespaces, a bind-mount filesystem policy (readwrite, readonly and
  **deniedPaths**), a private network namespace with the member's egress proxy as the only way out. On hosts where
  `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is 1 (Ubuntu 24.04+), `scripts/install.sh` writes and
  loads the AppArmor profile `/etc/apparmor.d/goose-web-lxc-exec` for the executor. The gateway runs as the
  unprivileged `goose` system user (root is refused, as on Windows). The AppContainer backend does not exist on
  Linux (`sandbox.backend: appcontainer` is a configuration problem there).

macOS and Docker are not supported (releases up to 1.12.0 in the git history contain an old installer and Docker
files; unsupported).

There is one installation type on each system: native, with `scripts\install.ps1` on Windows or `scripts/install.sh`
on Linux (section 3). On Windows, use it on the machine where Goose Desktop or the goose CLI is already used: the
admin is bound to the existing profile in `%APPDATA%\Block\goose`, so Goose Desktop and the browser see the same
chats, recipes and settings. You update Goose yourself. The installer adds a logon task and a firewall rule; the
ownership check and the host-task view are in the admin console. It installs the Python dependencies from the
hash-locked `requirements.lock` (`pip install --require-hashes`) and then goose-web itself with `--no-deps`.

## 3. Installing

### 3.1 Windows

Run the installer as the normal Windows user that uses Goose, from a normal (not elevated) PowerShell in the
repository folder. It refuses to run elevated (exit code 3), because files created by an elevated process become
owned by Administrators and Goose can then no longer manage them.

Get the code with git, so that later upgrades are one command (section 20). The folder you clone into **is** the
installation (the package is installed in editable mode), so pick its final place:

```powershell
git clone https://github.com/GhostNet117/Goose_Web_UI.git C:\GooseWeb
cd C:\GooseWeb
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

**Guided setup.** Without `-NonInteractive` the installer asks six questions, each with a detected default, shows a
summary and changes nothing until you confirm:

1. **Goose program** - the folder Goose is installed in (for example `C:\AI\Goose`; for a Goose Desktop install the
   command-line tool in `resources\bin\goose.exe` is used, never the Desktop app itself) or `goose.exe`.
2. **The first administrator's Goose data** - [1] an existing Goose appdata folder (`config\`, `data\`, `state\`;
   Goose Desktop's is `%APPDATA%\Block\goose`, or `GOOSE_PATH_ROOT` if set), shown with the number of chats it holds,
   or [2] **start fresh** in a new, empty folder (for example `C:\AI\Goose_appdata`). If your chat sessions live in
   another folder, give it: Goose only reads sessions from `<appdata>\data\sessions`, so the installer links that
   folder there (a directory junction; refused if `data\sessions` already holds sessions - move them first).
3. **The administrator's Goose Web user name** (default: your Windows user name).
4. **Goose Web's own data folder** (users, teams, per-user profiles; default `C:\Goose_Web_Profiles`).
5. **Which Windows account runs the gateway** - [1] you, starting when you sign in, or [2] a **service account** or
   gMSA, starting at boot without anyone signing in (section 5.1).
6. **Sandbox** non-admin users' agents (default yes; MXC since 1.19.0, section 11.6). The installer also installs
   the pinned MXC executor (`goose-web sandbox install-mxc --if-missing`).

The same answers can be given as parameters with `-NonInteractive`: `-GooseBinary`, `-GooseAppData` (+ `-Fresh` to
create it), `-SessionsDir`, `-Admin`, `-ProfilesRoot`, `-RunAs`, `-Sandbox on|off`.

Without git, download the release ZIP from GitHub and unpack it to the final folder; upgrades then use
`upgrade.ps1 -NoGit` after you replace the files.

Goose installed somewhere else, or its appdata folder moved (for example Goose in `C:\AI\Goose` and its data in
`C:\AI\Goose_appdata`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -GooseBinary C:\AI\Goose\resources\bin\goose.exe `
  -GooseAppData C:\AI\Goose_appdata -ProfilesRoot C:\AI\Goose_Web_Profiles
```

See section 3.2 for what these folders are and how to change them later.

What it does:

1. Creates `.venv` in the install folder and installs the locked dependencies, then the package (editable, `-e .`).
2. Finds the Goose profile: `-GooseAppData` if given, otherwise the folder in the `GOOSE_PATH_ROOT` environment
   variable if it has a `config` subfolder, otherwise `%APPDATA%\Block\goose` if it has a `config` subfolder,
   otherwise it asks. An empty answer (or `-GooseAppData fresh`) creates a fresh profile in
   `<ProfilesRoot>\appdata`.
3. Creates `<ProfilesRoot>\_system`, restricts the profiles root ACL to the installing user, SYSTEM and
   Administrators (`icacls ... /inheritance:r`), and writes `<ProfilesRoot>\_system\config.yaml` if it does not
   exist yet.
4. Runs `goose-web init` (first admin, random initial password) and `goose-web check`.
5. Unless `-NoService` is given, runs `scripts\register-service.ps1` through one elevation prompt to create the logon
   task and the firewall rule (section 5). If the prompt is declined, it prints the command to run later.
6. Prints the initial admin password at the very end of its output.

Main parameters (full list in [CONFIGURATION.md](CONFIGURATION.md), section 8):

| Parameter | Default | Meaning |
|---|---|---|
| `-ProfilesRoot` | `C:\Goose_Web_Profiles` | parent of all profiles and of `_system` |
| `-GooseAppData` | auto-detect | the admin's existing Goose profile folder, or `fresh` |
| `-BindHost` | `127.0.0.1` | listen address; use the gateway's LAN address when a proxy on another host connects |
| `-Port` | `8710` | listen port |
| `-PublicUrl` | empty | external `https://` URL (section 6) |
| `-TrustedProxy` | none | reverse proxy addresses, added to `127.0.0.1` and `::1` |
| `-FirewallRemoteAddress` | `LocalSubnet` | who may connect to the port; use the proxy's address |
| `-Admin` | `%USERNAME%` | admin user name |
| `-NoService` | off | skip the logon task and the firewall rule |
| `-NonInteractive` | off | do not ask for the profile folder (fresh profile if none is found) |

Example for a gateway behind a reverse proxy:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -BindHost 192.168.1.10 `
  -PublicUrl https://goose.example.org -TrustedProxy 192.168.1.2 -FirewallRemoteAddress 192.168.1.2
```

The installer never writes into the Goose profile folder. Running it again on an existing installation keeps
`config.yaml`, keeps the database and the admin password ("Already initialised"), reinstalls the dependencies and
registers the task again.

### 3.2 Custom Goose folders (program and appdata)

Two Goose folders matter, and both can live anywhere:

| Folder | What it is | Default | How to point goose-web at it |
|---|---|---|---|
| Goose program | the `goose` CLI (`goose.exe`; Goose Desktop ships it in `resources\bin\`) | auto-detected: `goose` on `PATH`, `%LOCALAPPDATA%\Programs\Goose\resources\bin`, `%ProgramFiles%\Goose\resources\bin`, `%USERPROFILE%\.local\bin` | `install.ps1 -GooseBinary <path>` (also on a re-run: it sets `goose.binary` and keeps the rest of `config.yaml`), or edit `goose.binary` in `config.yaml` and restart |
| Goose appdata ("native profile") | Goose's `config\`, `data\`, `state\`: settings, providers, extensions, secrets, chats | `%APPDATA%\Block\goose` | `install.ps1 -GooseAppData <folder>` (or set `GOOSE_PATH_ROOT` before installing); later: `goose-web native-root <folder>` and restart the gateway |

`goose-web native-root` (no argument) shows the current folder. With a folder it checks that `<folder>\config`
exists, stores it, moves every native user that used the old folder to the new one and writes an audit entry
(`system.native_root`). It does not copy any files: move or copy the Goose appdata yourself first, with Goose
Desktop and the gateway stopped.

Goose itself finds a moved appdata folder through the user environment variable `GOOSE_PATH_ROOT`. Set it for the
Windows account so that Goose Desktop and the goose CLI use the same folder as the gateway:

```powershell
[Environment]::SetEnvironmentVariable('GOOSE_PATH_ROOT', 'C:\AI\Goose_appdata', 'User')   # then sign out and in
```

The gateway passes `GOOSE_PATH_ROOT` to the native worker itself, so it works even without that variable. Isolated
web users never use the native profile; their profiles are below the profiles root.

### 3.3 Linux (since 1.31.0): systemd service

Glue for a Linux server (Ubuntu 26.04, Debian 12+ with its security updates; x86_64; bubblewrap 0.11 or later for sandboxed members, see section 2). Run as root, from a clone of the repository:

```bash
git clone https://github.com/GhostNet117/Goose_Web_UI.git /opt/goose-web     # or let install.sh clone it
sudo bash /opt/goose-web/scripts/install.sh --admin alice
```

`scripts/install.sh` (safe to run again; an existing clone, virtualenv and config are kept) does:

| Step | What |
|---|---|
| Packages | `python3-venv python3-pip git bubblewrap slirp4netns util-linux iptables iproute2 busybox-static curl ca-certificates` (apt-get) |
| User | unprivileged system user `goose` (home `/home/goose`). The gateway refuses to run as root, as on Windows |
| Code | git clone (or fetch) into `--dir` (default `/opt/goose-web`), venv `.venv`, `pip --require-hashes -r requirements.lock`, `pip --no-deps -e` |
| Config | starter `config.yaml` in `--data` (`/var/lib/goose-web/profiles/_system/config.yaml`): `server.host 0.0.0.0`, `port 8710`, `tls auto`; written once, never overwritten |
| Prompt Guard model | (since 1.32.1) `guard install-model --if-missing` as the service user: the pinned package of the release `prompt-guard-2-22m-onnx-1` (about 117 MB, SHA-256 checked) into `<data>/profiles/_system/models/prompt-guard-2-22m/`; needs HTTPS to `github.com` and its release-asset hosts (or a proxy, 9.10). A failed download is a WARNING, and *Next steps* 3 prints the command |
| Unit | `/etc/systemd/system/goose-web.service` from `scripts/goose-web.service` (`User=goose`, `Restart=on-failure`, `KillMode=control-group`; deliberately no `NoNewPrivileges`/`PrivateUsers`/`PrivateTmp` - the bubblewrap sandbox needs user namespaces), `daemon-reload`, `enable --now` |
| AppArmor | `/etc/apparmor.d/goose-web-lxc-exec`, loaded with `apparmor_parser -r`: needed when `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is 1 (Ubuntu 24.04+), where an unconfined process may not create the user namespace the bubblewrap backend needs for its proxy mode |
| Update worker | `scripts/upgrade-worker.sh` -> `/usr/local/lib/goose-web/upgrade-worker.sh` (root-owned, 0755), unit `goose-web-upgrade.service` (oneshot, `User=goose`) and `.path` unit `goose-web-upgrade.path` (`PathExists=<system_dir>/update/request.json`), enabled |
| Goose update worker | (spec 049) `scripts/goose-update-worker.sh` -> `/usr/local/lib/goose-web/goose-update-worker.sh` (root-owned, 0755), unit `goose-web-goose-update.service` (oneshot, **root**, pins `GOOSE_UPDATE_BINARY` = `install.sh --goose-binary PATH`, default `/usr/local/bin/goose`, and `GOOSE_UPDATE_REPO` = `install.sh --goose-update-repo OWNER/NAME`, default `block/goose` - never read from config.yaml) and `.path` unit `goose-web-goose-update.path` (`PathExists=<system_dir>/update/goose-request.json`), enabled: the Goose half of Updates (20.2) |
| polkit | `/etc/polkit-1/rules.d/50-goose-web.rules`: the `goose` user may restart, start or stop **`goose-web.service` only** (the update worker restarts the gateway); no other unit, no transient units |

Programs the sandboxed agents run (`goose`, `uv`, `npx`, Python) are found on PATH or in `sandbox.read_dirs`; the
goose binary itself is not installed by the script - put the `x86_64-unknown-linux-gnu` release binary where the
service can run it (for example `/usr/local/bin/goose`) and set `goose.binary` in `config.yaml` (default: the
`goose` found on PATH at install time).

**Running `install.sh` again (security note).** After the first install the clone at `/opt/goose-web` belongs to
the service user (`goose`), so its files - and `.git/config`, hooks and the `.venv` - are that account's input.
`install.sh` therefore **refuses to run at all from a folder the service account can write** (it says so and
exits: run it from a root-owned copy instead). From a root-owned copy it never takes a root-executed file from the
service-account clone: on a re-run the git commands, the virtualenv and pip run as the service user
(`runuser -u goose`), and the files root installs (`upgrade-worker.sh`, `goose-update-worker.sh`,
`goose-web.service`) come from a root-only copy - the folder `install.sh` itself was run from (checked to be
unwritable by the service account, no symlinked folder, copied into a 0700 temp folder), else the project
repository (`--repo-url`) fetched by root: always the default branch tip (nothing about the revision comes from
the service-account clone). The simplest safe re-run is from a root-owned clone:

```bash
sudo git clone https://github.com/GhostNet117/Goose_Web_UI.git /root/goose-web-src
sudo bash /root/goose-web-src/scripts/install.sh              # add --goose-binary PATH / --goose-update-repo OWNER/NAME on a host with the goose-update worker
```

After the script:

```bash
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web \
     --config /var/lib/goose-web/profiles/_system/config.yaml sandbox install-mxc --if-missing   # pinned lxc-exec
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web \
     --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing   # Prompt Guard 2 model: install.sh does it since 1.32.1; run it if it warned (9.10)
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web \
     --config /var/lib/goose-web/profiles/_system/config.yaml check
systemctl status goose-web ; journalctl -u goose-web -n 50
```

- **Sandbox on Linux**: `sandbox.backend: mxc` (the default) is the bubblewrap backend of the same pinned MXC
  package. `sandbox.backend: appcontainer` / `sandbox.fallback: appcontainer` is refused as a configuration problem
  (needs Windows). `goose-web sandbox status` and `check` show the Linux state: bubblewrap, the executor's
  capabilities (`proxyEnforcement`), the kernel, and the AppArmor problem if the profile is not loaded.
- **TLS**: `tls auto` makes a self-signed certificate at first start (or set `server.public_url` and `tls files`,
  section 6).
- **Logs**: `journalctl -u goose-web` for the gateway, `<system_dir>/logs/gateway.log` and per-worker
  `worker-<key>.log` as on Windows (section 18).

## 4. First start and the initial admin password

There is no default password. `goose-web init` creates the first admin:

- user name: `--admin`, otherwise the current OS user (`%USERNAME%`), otherwise `admin`
- sign-in: local password, role `admin`, profile mode `native` (bound to the folder chosen by `--native-root`)
- password: a random 20-character password, printed once in a framed block. Only its hash is stored.
- the change of this password is enforced at the first sign-in (`must_change_pw`); until then the account can do
  nothing else (API calls return `403 password_change_required`, the WebSocket is refused)
- a team called **Everyone** is created and made the default team for new users. Like every new team it starts
  with nothing allowed: choose its providers, models and approval modes before its members can chat (section 9)

The installer keeps the output of `init` and prints it at the end.

To preset the password instead of generating one:

| Method | Example |
|---|---|
| `--password-file FILE` | `python -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml init --admin alice --password-file C:\secure\initial.txt` (first line of the file; trailing CR/LF removed) |
| `--password-file -` | read the first line from stdin, so the password never appears on a command line |
| `--password PW` | possible, but the password is then visible in the process list and shell history |

A preset password that does not meet the password rules only produces a warning, because it must be changed at
first sign-in anyway.

`init` on an existing database does nothing except report "Already initialised" (and record the native root if none
was stored). `init --force` rewrites the admin: it sets role `admin`, a new password with forced change, local
sign-in, profile mode `native`, and re-enables the account.

Lost the initial password? Reset it from the console of the gateway host (section 7.6):

```powershell
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml user reset alice
```

## 5. Running as a service

### 5.1 Windows: logon task

goose-web does not install a Windows service. `scripts\register-service.ps1` (run elevated, normally by the
installer) creates:

- the scheduled task `\GooseWeb\GooseWeb_Gateway`, which runs
  `.venv\Scripts\pythonw.exe -m goose_web --config "<config>" serve` in the install folder. It starts at logon of
  the given user, runs as that user with an Interactive logon and `RunLevel Limited` (a normal, non-elevated token),
  restarts every minute on failure (up to 999 times), has no execution time limit and ignores a second instance.
  The script reads the task back and fails if the run level is not Limited.
- the inbound firewall rule `GooseWeb-Gateway-TCP-<port>`, which allows the port only from
  `-FirewallRemoteAddress` (default `LocalSubnet`).

Because the task is a logon task, the gateway runs while that user is signed in to Windows (a locked screen is
fine). It stops when the user signs out. `goose-web check` shows the task (`[OK] autostart task: ...`), or
`[--] ... none registered` when it is missing; the installer registers it, a re-run of the installer keeps an
existing one (`-Reregister` registers it again), and `upgrade.ps1` never changes it.

#### Running as a service account (start at boot, nobody signed in)

Choose [2] in the installer's question 5, or pass `-RunAs DOMAIN\svc-goose` (a normal account; use one that is **not**
an administrator) or `-RunAs DOMAIN\gmsa-goose$` (a group managed service account). Then:

- `register-service.ps1 -Mode Service` registers the task with an **at startup** trigger and the logon type
  "run whether the user is logged on or not", RunLevel Limited. For a normal account it asks for the password in a
  secure prompt in the elevated window (Windows stores it for the task; it is never written to a file); a gMSA needs
  no password. Task Scheduler gives the account "Log on as a batch job"; a domain policy may have to allow it.
  `register-service.ps1 -DryRun ...` shows what would be registered.
- The installer grants the account what it needs: full control of Goose Web's data folder; Read & execute on the
  install folder, the virtualenv's Python and the Goose program folder; Modify on the first administrator's Goose
  appdata folder and a linked sessions folder. Put the install folder outside any user profile (for example
  `C:\AI\Goose_Web`). Python and Goose installed per user (in a user profile) work only if that grant succeeds;
  installs under `C:\Program Files` are readable anyway.
- You sign in to Goose Web with the administrator's **Goose Web** account; the Windows account only runs the
  processes. Goose Desktop (under your own Windows account) and the gateway (under the service account) can share
  the same Goose appdata folder.
- Provider keys that Goose stored in **your** Windows Credential Manager are not visible to the service account:
  enter them again in Goose Web (Settings > Providers) - they then go to the service account's store.
- `upgrade.ps1` is run by you (not the service account); stopping and starting a task that runs as another account
  usually needs administrator rights, so the upgrade asks once (UAC) at the restart step.
- Every program the agents depend on (for example a local model proxy) must also run without a signed-in user.

```powershell
# start, stop and inspect the task
Start-ScheduledTask -TaskPath '\GooseWeb\' -TaskName 'GooseWeb_Gateway'
Stop-ScheduledTask  -TaskPath '\GooseWeb\' -TaskName 'GooseWeb_Gateway'
Get-ScheduledTask   -TaskPath '\GooseWeb\' -TaskName 'GooseWeb_Gateway' | Get-ScheduledTaskInfo

# register again later (elevated PowerShell)
powershell -ExecutionPolicy Bypass -File C:\GooseWeb\scripts\register-service.ps1 -User "$env:USERDOMAIN\$env:USERNAME" `
  -InstallDir C:\GooseWeb -ConfigPath C:\Goose_Web_Profiles\_system\config.yaml -Port 8710 -FirewallRemoteAddress 192.168.1.2
```

To run the gateway in the foreground instead (for example while testing), use `scripts\start-gateway.cmd`. Pass
`--config FILE` or set `GOOSE_WEB_CONFIG` if your profiles root is not `C:\Goose_Web_Profiles`.

Never run the gateway elevated ("Run as administrator", a SYSTEM task, a task with "Run with highest privileges",
or a Password/S4U logon task). If it is started elevated anyway, it relaunches itself with a normal-user,
Medium-integrity token, or refuses to run (exit code 3). `server.allow_elevated: true` disables this guard; leave it
off.

**Process priority.** Task Scheduler starts a task at task priority 7 unless the task says otherwise: CPU priority
below normal, low I/O priority, low memory priority. A gateway left like that is starved whenever the computer is
busy. Measured on a 4-core computer with every core busy: `/healthz` took 3.5 to 4.9 seconds instead of 2
milliseconds, and the classification endpoint of section 9.11 did not answer within Goose's 5 seconds, so Goose fell
back to its patterns. Two things prevent this:

- `register-service.ps1` registers the task with priority 4 (normal).
- At every start the gateway raises what is below normal to normal by itself (`server.priority: normal`, the
  default) and writes one line to `gateway.log`: `process priority: raised to normal (cpu, io, memory)`. This covers
  a task that was registered by an earlier version; an upgrade does not register the task again. The agents the
  gateway starts get the gateway's priority.

Nothing is ever lowered or raised above normal. `server.priority: inherit` leaves the process as it was started. To
give an existing task the right priority as well (optional, elevated prompt):
`$t = Get-ScheduledTask -TaskName GooseWeb_Gateway; $t.Settings.Priority = 4; $t | Set-ScheduledTask`.

### 5.2 What happens at start and stop

At start the gateway opens the database (applying migrations), reads the goose version, and
registers a worker for every enabled user so that profiles with schedules can run without anyone connected. It
records `system.start` in the audit log. At stop it stops all workers and records `system.stop`. On Windows the
workers are in a kill-on-close job object, so they also end if the gateway process dies.

## 6. Network exposure: reverse proxy, TLS, hosts and origins

The gateway speaks plain HTTP. For anything beyond the gateway host itself, put a TLS reverse proxy in front of it.

### 6.1 The settings that must match

| Setting | Effect |
|---|---|
| `server.host` | Listen address. Bind to the interface the proxy uses (for example `192.168.1.10`), not `0.0.0.0`, unless a firewall covers every interface. A non-wildcard bind address is automatically on the Host allow-list. |
| `server.public_url` | The address users open, for example `https://goose.example.org`. When set: the allowed browser Origins are only this origin plus `server.allowed_origins` (the request's own Host is not used); its host name is on the Host allow-list; with `https://` the session cookie is `__Host-gw` with `Secure` and every response carries `Strict-Transport-Security: max-age=31536000`; it is the base of the OIDC redirect URI (OIDC is refused without it) and of the links in webhook messages. |
| `server.trusted_proxies` | IPs or CIDRs whose `X-Forwarded-For` (rightmost entry), `X-Forwarded-Proto` and `X-Forwarded-Host` are trusted. Default: `127.0.0.1`, `::1`. Add only the proxy's address. |
| `server.allowed_hosts` | Extra names or IPs (no ports, no wildcards) accepted in the `Host` header. Always allowed: the `public_url` host, `localhost`, `127.0.0.1`, `::1` and `server.host` (unless `0.0.0.0` or `::`). Any other Host gets `400 invalid host` (DNS-rebinding guard, `HostGuard`). A trusted proxy's `X-Forwarded-Host` must also be on this list. `GET /healthz` is exempt. |
| `server.allowed_origins` | Extra Origins (`scheme://host[:port]`) accepted for cookie-authenticated writes, sign-in and the WebSocket. Needed only if, with `public_url` set, people also open the gateway directly, for example `http://192.168.1.10:8710`. |

Without `public_url`, the gateway accepts the Origin built from the request's own scheme and Host (which has
already passed the Host allow-list), and from `X-Forwarded-Proto`/`X-Forwarded-Host` when they come from a trusted
proxy.

Changes to `config.yaml` take effect after a gateway restart.

### 6.2 Proxy requirements

- Forward the original `Host` (or make sure the Host the gateway receives is on the allow-list).
- Proxy WebSocket upgrades on `/ws`.
- Set `X-Forwarded-For` (preferably overwrite it with the real client address), `X-Forwarded-Proto` and, if you
  rewrite the host, `X-Forwarded-Host`.
- Do not cut long-lived connections. The gateway pings WebSocket clients every 25 seconds (60-second timeout), but
  agent runs can last much longer than typical proxy timeouts, so disable or raise read/write timeouts.
- Allow request bodies of at least 32 MB (one piece of a chunked upload, `PUT /api/fs/uploads/{id}`; since spec
  039 the message box sends files in pieces of 16 MB) and, for older pages and scripts that still use the
  single-request `POST /api/fs/upload`, of the upload limit (6.4). Do not buffer request bodies to disk at the proxy
  if you can avoid it (nginx: `proxy_request_buffering off;`).
- Do not cache `/api/`, `/ws`, `/sw.js` or `/` at the proxy.

Caddy (proxies WebSockets and sets `X-Forwarded-*` by default):

```
goose.example.org {
    reverse_proxy 192.168.1.10:8710 {
        header_up X-Forwarded-For {remote_host}
        transport http {
            read_timeout 0
            write_timeout 0
        }
    }
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name goose.example.org;
    # ssl_certificate / ssl_certificate_key ...

    client_max_body_size 26m;

    location / {
        proxy_pass http://192.168.1.10:8710;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_buffering off;
    }
}
```

Matching gateway configuration (`<profiles_root>/_system/config.yaml`):

```yaml
server:
  host: "192.168.1.10"
  port: 8710
  public_url: "https://goose.example.org"
  trusted_proxies: ["127.0.0.1", "::1", "192.168.1.2"]
  allowed_hosts: []
  allowed_origins: []
```

Then limit the gateway port in the host firewall to the proxy (`register-service.ps1 -FirewallRemoteAddress
192.168.1.2` on Windows).

### 6.3 TLS

Goose Web can serve HTTPS itself, or leave TLS to a reverse proxy. Choose in **Admin > System > HTTPS** (stored in
the database, wins over the file) or with `server.tls` in `config.yaml`; a change applies when the gateway restarts.

| Mode | What it does |
|---|---|
| `auto` (default) | `self-signed`, unless `server.public_url` is set: then a proxy in front terminates TLS and the gateway speaks plain HTTP (`off`). |
| `self-signed` | **Built-in certificate.** Goose Web creates its own local certificate authority (`<system_dir>/tls/ca.crt`, 10 years) and a server certificate signed by it (90 days) for every name and address of the machine: `localhost`, `127.0.0.1`, `::1`, the host name and FQDN, the machine's IP addresses, the bind address, the `public_url` host, `server.allowed_hosts` and `server.tls_names`. The gateway renews it by itself 30 days before it expires and whenever a new name or address appears (checked every `logs.check_minutes`), and loads the new certificate without a restart. |
| `files` | Your own certificate and key in PEM format (`server.tls_cert_file`, `server.tls_key_file`), for example from a company CA. Replace the files and restart to renew. |
| `off` | Plain HTTP. Use it behind a reverse proxy (Caddy, nginx, IIS) that terminates TLS (6.2). |

**Trusting the built-in certificate.** Browsers warn about it until the local CA is trusted. On the gateway machine,
`goose-web tls trust` adds it to the current user's trusted roots (Windows asks once to confirm; `install.ps1`
offers this, or pass `-TrustCert`). On other computers, download the CA from **Admin > System > HTTPS** or from
`https://<host>:<port>/tls/ca.crt`, compare its SHA-256 fingerprint with the one shown there or by
`goose-web tls status`, and import it as a trusted root (Windows: open the file > Install certificate > Trusted Root
Certification Authorities; macOS: Keychain Access, "Always Trust"; Linux: `/usr/local/share/ca-certificates` +
`update-ca-certificates`; Firefox uses its own store unless `security.enterprise_roots.enabled` is on). Renewals do
not change the CA, so a client trusts every later certificate too. The CA key (`ca.key`) never leaves the
`_system` folder; anyone who can read that folder could issue certificates trusted by those clients, so keep its
permissions as tight as the database's.

Commands: `goose-web tls status` (mode, certificate, names, fingerprints), `goose-web tls renew` (new server
certificate now; the running gateway picks it up at its next check, or use **Renew certificate now** in the admin
page, which loads it at once), `goose-web tls export-ca FILE`, `goose-web tls trust`.

With HTTPS on (built-in or files), the session cookie is the `Secure` `__Host-gw` cookie; HSTS is sent only when
`public_url` is an `https://` URL. Plain `http://` to the port no longer answers: update bookmarks, monitoring and
health checks (`scripts\upgrade.ps1` tries `https` first).

Behind a reverse proxy:

- Use a certificate that browsers trust; the PWA and service worker need a secure context (HTTPS, or
  `http://localhost`).
- Set `public_url` to an `https://` URL only when TLS is permanent for that host name: browsers remember the HSTS
  header for one year.
- With an `https://` public URL the cookie is `Secure`, so signing in over plain `http://` under another address
  does not keep you signed in. Use the public URL.
- If the proxy should talk HTTPS to the gateway as well, keep the built-in certificate and give the proxy the CA
  (for example Caddy `transport http { tls_trust_pool file <ca.crt> }`), or set `server.tls: off` and keep the hop on
  a trusted network.

### 6.4 Uploads and other fixed limits

**Largest file upload** (spec 039): **Admin > Settings > Files and chats > Largest file upload (MB)**, 1 to 5120
(5 GB). Until it is saved there, `server.max_upload_mb` (default 25) applies; a configured value above 5120 counts
as 5120 and `goose-web check` says so. The limit is per file; people see it in the paper-clip button's tooltip and
in the refusal. The single-request `POST /api/fs/upload` (older pages, scripts) keeps its ceiling: the smaller of
this limit and `server.max_upload_mb`, because its multipart body is spooled to the system's temp folder first;
larger files go up in pieces (`/api/fs/uploads`, API.md).

How a file goes up: the message box declares the file (name, size, chat folder), then sends it in pieces of 16 MB
(at most 32 MB per request) and the gateway writes each piece straight to a hidden partial file
(`.goose-web-upload-<random>.partial`) in the chat folder's `Web_Uploads`; at the last byte the file gets its name
(never replacing a file). Checked at the start: the person may write the folder (as it resolves), the name, the
declared size against the limit, and the free disk space - the file's size plus what other unfinished uploads on
that drive still need, plus 1 GB, must be free, otherwise "Not enough free disk space for this file ...". Per
person: at most 20 unfinished uploads and 4 pieces at the same time. A partial file nobody has added to for 24
hours is deleted by the maintenance loop (`logs.check_minutes`); a cancelled upload's at once. Each finished upload
is in the audit log (`fs.upload`: name, size, folder).

Other limits are fixed: 2 MiB JSON bodies, 64 MiB WebSocket frames, a 12 MiB live transcript buffer per session and
256 MiB in total (the oldest idle buffers are dropped first).

## 7. Users and sign-in

User management is in **Admin > Users**. Sign-in methods are in **Admin > Auth providers**, account-wide settings
in **Admin > Settings**.

### 7.1 Roles

| Role | Can do |
|---|---|
| `admin` | everything: the admin console, every ACP method without policy checks, any absolute folder on the host, all users' agents in the herd, opening another user's chats. Policy and per-user overrides do not apply to admins. |
| `user` | what the policy of their one team and their overrides allow (section 9), inside their workspace, their team folder and the team's extra folders. A user without a team can sign in and read old chats, but cannot chat. |

Keep the number of admins low. At least one enabled admin must remain: you cannot delete the last admin, delete or
disable your own account, or remove your own admin role. The admin with the native profile cannot be changed to
`user` ("The native profile belongs to an administrator").

### 7.2 Creating accounts

| Where | How |
|---|---|
| Admin > Users > New user | user name, display name, e-mail, role, sign-in source (Local password, LDAP / AD, OIDC / SSO), profile mode, initial password, team (one per user), extra hints documents. If no password is given for a local account, a temporary password is generated and shown once. A password typed here (or generated) must always be changed by the user at the first sign-in. The Team select starts at the default team; choose "No team (can sign in, cannot chat)" to create a user without one. The isolated profile is created right away. |
| Console | `python -m goose_web --config <config> user add bob` creates a local user with a temporary password (printed) and a forced change, and adds it to the default team. `--admin` makes it an admin, `--password` sets the password. The profile is created at the first sign-in. |
| LDAP | users are created at their first successful directory sign-in when "autoCreate" is on (section 7.4) |
| OIDC | users are created at their first sign-in when "Create users automatically" is on (section 7.5) |

User names: letters, digits, `.`, `_` and `-`, starting with a letter or digit, up to 64 characters. Windows device
names and the reserved names `appdata`, `workspace`, `_system`, `_deleted`, `_teams`, `library`, `backups` and
`logs` are refused, because the user name becomes the profile folder name (`_teams` holds the team folders).

Password rules (strong passwords, enforced by the server for every new password: own change, admin create and
edit, `init` warns):

- at least 12 characters (`auth.min_password_length`, default 12, can raise this but never lower it below 12);
- at least one lower-case letter, one upper-case letter, one number and one symbol (a space counts as a symbol);
- must not contain the user name (user names of 3 or more characters);
- not a common password, and not a common word with digits or symbols added at the start or end or simple letter
  swaps (for example `P@ssw0rd123!`, `Summer2026!`, `Welcome-2026#` are refused);
- no character repeated 4 or more times in a row.

Passwords are stored as scrypt hashes. A local account whose existing password does not meet these rules (set before
version 1.3.0) is asked to change it at its next successful sign-in (audit `auth.password.weak`). Changing the
password ends the user's other sessions and revokes their API tokens, as every password change does.

### 7.3 Local accounts

- Local sign-in can be turned off for non-admins in Admin > Auth providers ("Allow local username/password
  sign-in"). Local admins can always sign in, so keep one local admin as a break-glass account.
- Users change their own password in their account settings. A password change ends all their other sessions and
  revokes all their API tokens.
- Accounts whose sign-in source is LDAP or OIDC cannot change their password in goose-web ("This account's password
  is managed by your directory").

### 7.4 LDAP and Active Directory

Configure in Admin > Auth providers > LDAP / Active Directory:

| Field | Meaning |
|---|---|
| Server URL | `ldaps://dc01.example.org:636` (recommended) or `ldap://...` with StartTLS |
| Bind DN, Bind password | service account used to search for the user (least privilege; the password is write-only in the UI) |
| User search base, User filter | where and how to find the user; `{username}` is escaped. Default filter `(&(objectClass=user)(sAMAccountName={username}))` |
| Admin group DN | a `memberOf` value that makes the user an admin |
| Group to team mapping | one line per group: `<group DN> = <team id>` |
| Use StartTLS | StartTLS on an `ldap://` URL |
| Allow unencrypted LDAP | allows plain `ldap://` without StartTLS; not recommended |
| `caFile` | CA bundle for a private CA (stored in the auth settings; certificates are always verified) |

How it works:

- A user name that does not exist locally, or a user whose sign-in source is `ldap`, is checked against the
  directory: service bind, search (exactly one entry must match), then a bind as the user with the given password.
- A plain `ldap://` URL without StartTLS is refused when the settings are saved (`400 bad_config`) and at sign-in
  (`503 ldap_insecure`, no bind is attempted), unless "Allow unencrypted LDAP" is on.
- First sign-in with "autoCreate" on (the default): the account is created with sign-in source `ldap`, an isolated
  profile, role `admin` if the user is in the admin group (otherwise `user`), and the team of the first mapped
  group, or the default team when no group maps.
- Every later sign-in updates role, display name and e-mail from the directory (the native-profile admin is never
  demoted). When a group maps to a team, that team replaces the user's previous team (one team per user). If
  several mapped groups match, the first one wins and the audit log records `user.team.directory`. When no group
  maps, an existing user keeps their team.
- With autoCreate off, create the user first in Admin > Users with sign-in "LDAP / AD".
- A local account with the same name is never checked against the directory; it keeps using its local password.
- Resetting the password of an LDAP account (Admin reset or `user reset`) switches it to a local account.

### 7.5 OpenID Connect (single sign-on)

OIDC needs `server.public_url`. Without it, sign-in is refused with `oidc_needs_public_url`, so the redirect URI
never depends on the request's Host header.

Add a provider in Admin > Auth providers > OpenID Connect providers:

| Field | Meaning |
|---|---|
| ID | lower-case slug (`a-z`, `0-9`, `-`), part of the redirect URI |
| Button label | text on the sign-in page ("Continue with ...") |
| Issuer URL | discovery is read from `<issuer>/.well-known/openid-configuration` (cached for one hour) |
| Client ID, Client secret | from the identity provider; the secret is write-only in the UI |
| Scopes | default `openid profile email` |
| Admin claim, Admin claim value | the user becomes admin when the claim contains the value (or, with no value, when the claim is `true`) |
| Team claim | claim whose values are matched against team names (case-insensitive) |
| Create users automatically | create accounts on first sign-in (off by default for a provider added in the UI) |

Register this redirect URI at the identity provider:

```
https://goose.example.org/api/auth/oidc/<id>/callback
```

The admin UI shows a redirect URI based on the address you are browsing; the gateway always uses `public_url`, so
register the `public_url` form.

How it works:

- Authorization code flow with PKCE, state and nonce (valid for 10 minutes). The ID token's issuer, audience,
  expiry and nonce are checked, and userinfo claims are merged when available.
- The user name comes from `preferred_username`, else `email`, else `sub`. New providers keep the domain part
  (`stripDomain` defaults to off since 1.12; providers saved before keep their setting). Characters other than
  letters, digits, `.`, `_` and `-` become `-`.
- The account is bound to the stable issuer + subject pair of its first sign-in. Later sign-ins must come from the
  same identity. A different identity for the same user name gets `oidc_conflict`, and a local or LDAP account with
  that name is never taken over.
- An existing account that is not bound yet (pre-created, or from an older version) is bound only when the identity
  provider reports a **verified** e-mail (`email_verified: true`) equal to the account's e-mail. Otherwise sign-in is
  refused with `oidc_unlinked` ("ask an administrator to link the account"): give the account its e-mail address in
  Admin > Users first. A matching user name alone is never enough (1.12).
- The sign-in is tied to the browser that started it (a short-lived `gw_oidc` cookie): a link to the callback
  opened in another browser fails with `oidc_browser`.
- Accounts with two-factor enabled must enter their code after the identity provider (a short server page) since
  1.12.
- To pre-create a user, add it in Admin > Users with sign-in "OIDC / SSO", the expected user name **and its e-mail
  address**; the first sign-in with that verified e-mail binds it.
- Role and team claims are applied at every sign-in (the native-profile admin is never demoted). A matching team
  replaces the user's previous team; if several team names match, the first one wins (audit
  `user.team.directory`). Without a match an existing user keeps their team, and a new user joins the default
  team.

### 7.6 Disabling, unlocking, resetting and deleting

| Task | Admin UI (Admin > Users > actions menu) | Console |
|---|---|---|
| Disable or enable | "Disable account" / "Enable account". Disabling ends every session and revokes every API token of the user. A disabled user cannot sign in (the sign-in page says "Invalid username or password") and their worker is not started at gateway start. | none |
| Unlock after failed sign-ins | "Unlock" (clears the failure counter and the lock) | `user reset NAME` also unlocks |
| Reset password | "Reset password" (local accounts only): shows a temporary password once, forces a change, ends all sessions, revokes all API tokens, unlocks | `user reset NAME [--password PW]`: same effect, prints the temporary password, also re-enables a disabled account and switches the account to local sign-in |
| Reset two-factor (lost authenticator) | "Reset two-factor" (only for users with the "2FA" badge, never your own account): removes the two-factor enrolment, unlocks, ends all sessions, revokes all API tokens. The user signs in with the password and enrols again (section 7.8) | `user reset-totp NAME`: same effect |
| Set a password | Edit > password field (admin API `PATCH`): the user must always change it at the next sign-in; ends sessions and revokes tokens | none |
| Re-provision the profile | "Re-provision profile": applies the team, hints and policy again and lists the changes | none |
| Delete | "Delete...": stops the worker and removes the account. The isolated profile folder is moved to `<profiles_root>/_deleted/<user>-<timestamp>`, or deleted permanently if you tick the box. The native profile is never moved or deleted. | none |

Console commands work on the database directly. Run them on the gateway host, as the same OS account as the
gateway (not elevated), and with the same `--config`:

```powershell
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml user list
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml user reset bob
```

### 7.7 Sign-in protection and sessions

| Mechanism | Behaviour |
|---|---|
| Rate limit | at most 40 sign-in attempts per 5 minutes per client IP and 10 per 5 minutes per IP and user name (`429`, in memory, cleared by a gateway restart) |
| Lockout | after `auth.lockout_threshold` (8) failed factors - wrong passwords and wrong or replayed TOTP codes both count - the account is locked for `auth.lockout_minutes` (15) (`423`, also with the right password) |
| Address block | after `auth.ip_block_threshold` (10) failed sign-ins in a row from one client address within `auth.ip_block_window_days` (30), that address is blocked for `auth.ip_block_days` (30; `0` = until an admin unblocks it). Stored in the database, so it survives restarts. See section 7.9. |
| Session length | fixed from sign-in, never extended: `session_hours` (Admin > Settings > Sign-in lifetime, 1 to 8 hours, default `auth.session_hours` = 8); the cookie is a session cookie, so closing the browser signs out. **Keep me signed in** (back in 1.27.0, unchecked by default on the sign-in page; password and directory sign-ins - a single sign-on sign-in is always a normal one): a sign-in with the box ticked gets a cookie the browser keeps (`Max-Age`/`Expires`) and lasts `remember_hours` instead (Admin > Settings > "Keep me signed in lasts (hours)", 0 to 24, default `auth.remember_hours` = 24; 0 = no box; a value above 24 counts as 24) - also fixed from sign-in and never extended, two-factor still asked at sign-in. Each stored sign-in knows its kind: lowering either lifetime, and every start of the gateway, cuts the sign-ins of that kind that exist to it, and 0 ends the kept ones. An open tab is closed within 30 seconds of its sign-in ending; a running agent is not stopped. Optional: "End an unused sign-in after" (`auth.idle_minutes`, off by default, 5 to 480), for kept sign-ins too: a sign-in no browser has used for that long ends - an open tab counts as use, so it ends forgotten sign-ins, not open ones. The trade-off: a stolen device or cookie of a kept sign-in works for up to `remember_hours`, not only until the browser closes; set 0 where devices are shared (SECURITY-ASSESSMENT) |
| Cookie | `HttpOnly`, `SameSite=Strict`; `__Host-gw` with `Secure` when `public_url` is `https://`, otherwise `gw` |
| Writes | need the CSRF header and an allowed Origin |
| Signed-in devices | users see and revoke their own sessions in their account settings |

### 7.8 Two-factor authentication (TOTP)

- Users enrol in their account settings: the gateway creates a secret, shows it with a QR code (`otpauth://`, SHA1,
  6 digits, 30 seconds), and enables two-factor after the first valid code. Each code can be used only once.
- Sign-in with two-factor asks for the code after the password. Codes from one time step before or after are
  accepted, so the phone's clock must be roughly correct.
- Turning it off requires the account password (local accounts).
- Admin > Settings > "Users may enable two-factor themselves" (`allow_self_totp`, default on). When off, non-admins
  cannot set up or enable two-factor (`403 totp_self_disabled`). Admins can always enrol.
- **Requiring two-factor** (1.22.0): Admin > Settings > "Require two-factor for everyone" (`require_totp_all`,
  default off) applies to administrators and members alike, whatever way they sign in (password, directory, single
  sign-on - the second factor is Goose Web's own). For one team only: Teams > the team > Experience > Other >
  "Require two-factor sign-in" (`require_totp` in the team's policy). An account that must use two-factor and has
  not set it up sees the "Set up two-factor sign-in" screen after signing in and can do nothing else; it cannot
  switch two-factor off again; and it can enrol even when "Users may enable two-factor themselves" is off. Switching
  a requirement on ends the open chat sockets of accounts without two-factor at once. "For everyone" can only be
  switched on by an administrator who uses two-factor (`409 totp_needed_first`). If a member loses the
  authenticator: "Reset two-factor" (below) - the member then sets it up again at the next sign-in.
- Admin > Settings > "Require two-factor for administrators" (`require_totp_admins`, default off). It can only be
  switched on by an admin who already uses two-factor (`409 totp_needed_first`). While it is on, admins cannot turn
  their two-factor off, and **an admin without two-factor can do nothing but enrol** (since 1.12): after signing in
  they see a "Set up two-factor sign-in" screen, and every other API call, API token and the WebSocket answer
  `403 totp_enrolment_required` until they have enrolled.
- Turning two-factor off always asks for proof: the password (local accounts and LDAP) or a current code (OIDC
  accounts).
- **Lost authenticator.** Admin > Users > actions menu > "Reset two-factor" (or `user reset-totp NAME` on the
  gateway host, or `POST /api/admin/users/{id}/reset-totp`) removes the user's two-factor, clears the lock, ends
  all of their sessions and revokes their API tokens. It is audited as `user.totp.reset`. The user signs in with
  the password alone and enrols a new authenticator. The admin console does not offer it for your own account
  (`400 self`): turn your own two-factor off in your account settings, or have another admin reset it. Resetting
  another admin while "Require two-factor for administrators" is on is allowed; that admin is then reported as
  `totpEnrolmentRequired` until they enrol again. Step by step: [TROUBLESHOOTING.md](TROUBLESHOOTING.md#lost-authenticator).

### 7.9 Blocked addresses (failed sign-ins)

Every failed password sign-in counts against the client address: wrong password, unknown user name, disabled
account, local sign-in turned off, locked account, wrong or replayed two-factor code. Not counted: the "enter your
code" step, rate-limited attempts, empty forms and the LDAP-misconfiguration refusal. A successful sign-in from the
address clears its count, so only failures in a row count.

| Setting | Default | Meaning |
|---|---|---|
| `auth.ip_block_threshold` | `10` | failures in a row that block the address; `0` turns blocking off |
| `auth.ip_block_window_days` | `30` | only failures from the last N days count |
| `auth.ip_block_days` | `30` | how long a block lasts; `0` = until an administrator unblocks it |
| `auth.ip_block_exempt` | `[]` | addresses or networks (CIDR) that are never counted or blocked |

- A blocked address gets `403` on every page and API call (`{"error": "ip_blocked"}` under `/api/`) and its
  WebSocket is refused, also for users who are already signed in from it. `GET /healthz` stays open. The sign-in that
  reaches the limit already answers `403 ip_blocked`, and the sign-in page explains it.
- The address is the client IP the gateway sees: the rightmost `X-Forwarded-For` entry when the request comes from a
  trusted proxy, otherwise the peer address. IPv6 addresses are counted and blocked per /64 network. The trusted
  proxies themselves (`server.trusted_proxies`) are never blocked, because that would lock out every user behind
  the proxy.
- Several users behind one NAT share an address: one person's failures count for all of them. Put such an office
  network in `auth.ip_block_exempt` if that is a problem (the per-account lockout still applies).
- **Admin > Blocked addresses** lists blocked addresses and addresses that are collecting failures (count, last user
  name tried, last failure, blocked until), with **Unblock** / **Clear** per row and **Unblock all**.
- Console (works while the gateway runs; it picks up the change within 15 seconds):

```powershell
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml ip list
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml ip unblock 203.0.113.7
C:\GooseWeb\.venv\Scripts\python.exe -m goose_web --config C:\Goose_Web_Profiles\_system\config.yaml ip unblock --all
```

- Audit: `auth.ip.blocked` (address, last user name tried, count, end of the block) and `auth.ip.unblocked`.

## 8. API tokens

API tokens let scripts and other gateways (herd peers) use the REST API and the `/ws` WebSocket.

- Users create them in their account settings (API tokens), with a name and an optional lifetime in days. The token
  (`gwt_...`) is shown once; only a hash and a short prefix are stored. A token cannot create other tokens.
- A token is sent only as `Authorization: Bearer gwt_...`. It is never accepted in a URL. A WebSocket handshake with
  a token must not carry an `Origin` header (browsers authenticate with the session cookie instead).
- A token has the rights of its user. An admin's token can call the admin API.
- Tokens are not checked for CSRF or Origin, because they are not sent automatically by browsers.

A token stops working when:

| Event | Effect |
|---|---|
| it expires | refused |
| the user deletes it | deleted |
| the user changes their password | all of the user's tokens are deleted |
| an admin sets or resets the password (UI, API or `user reset`) | all tokens deleted |
| an admin resets the user's two-factor (UI, API or `user reset-totp`) | all tokens deleted |
| the account is disabled | all tokens deleted (and refused while disabled) |
| the account must change its password | refused until the password is changed |
| the account is deleted | deleted with the account |

Admins cannot list or revoke another user's individual tokens; disable the account or reset its password to revoke
all of them.

Example:

```bash
curl -H "Authorization: Bearer gwt_xxxxxxxx" https://goose.example.org/api/me
```

## 9. Teams and policies

Teams are managed in **Admin > Teams & policy**. A team has a name, a description, members, a policy, team hints, a
team folder and library items. Since version 1.5.0 the team decides a member's whole experience, and policies follow
least privilege: nothing is allowed until you allow it.

### 9.1 One team per user

- Each user belongs to one team at most (the database enforces this with a unique index on
  `team_members(user_id)`).
- Ticking a user in a team's **Members** list moves them out of their previous team. The list shows "now in ... (moves here)" next to such
  users; after saving, a message lists who moved, and the `team.update` audit
  entry records them under `moved`.
- In **Admin > Users** the **Team** column shows each user's team, or a "no team" badge. The edit dialog has a
  single **Team** select; "No team (can sign in, cannot chat)" removes the membership.
- A user without a team can sign in, browse and read their old chats, but cannot chat: new chats, forks and
  prompts are refused with "You are not in a team yet, so you cannot chat. Ask your administrator to add you to a
  team." The home page shows the same text as a banner.
- Directory sign-ins set the team from the group or claim mapping (sections 7.4 and 7.5).
- Admins are never restricted, whatever their team.

### 9.2 The default team

`init` creates the team **Everyone** and makes it the default team. Users created in the admin UI (the Team select
starts at the default team), users created with `user add`, and new LDAP/OIDC users without a mapped team join it.
Change it in Admin > Settings > "Default team for new users". If you delete the default team, choose another
default (or none) in Admin > Settings.

On a new install **Everyone**, like every new team, starts with nothing allowed and every switch off except
"Members may add personal hints" (on since 1.27.0). Allow its providers, models and approval modes before its members
can chat.

### 9.3 The team's Experience page

Selecting a team shows its name and description, its warnings, the **Members** list, and an **Experience** section
grouped by topic:

| Group | What you set there |
|---|---|
| Hints | **Team hints** (documents from the Hints library) and "Members may add personal hints" (`hints_edit`) |
| Providers & models | **Providers this team can use** (1.25.0): one row per provider, one switch. A provider of your own profile (marked *yours*, or *given* once the team holds a copy): on = the members get it - address, models, key - and may use it; off = both taken back. A provider Goose knows: on = allowed only, no key is handed out. A row that is half done says so. **Any provider** for teams whose members bring their own. **Models**, per provider switched on, with All/None and an **Any model** switch. **Default provider** and **Default model**. **Show several providers as one (aliases)**: section 9.9a. "Edit providers & models" (`providers_edit`) |
| Approval modes | **Allowed approval modes**: Auto, Approve, Smart approve, or **Any**. Goose removed its "Chat only" mode in 1.60.0 (it runs a stored `chat` as `approve`); 1.28.1 replaces a stored `chat` with `approve` once at start-up (`removed_modes_applied`, audited `team.mode_migrated`). There is no mode that stops an agent using tools. |
| Folders | **Team folder**, **Team locations** (name, folder, access Read & write / Read only / Denied, **Check** - section 9.9g), **Sandbox network (this team)**, **Max concurrent runs**, and the Files switches (`files`, `files_manage`) |
| Extensions & tools | `allow_shell`, `extensions_edit`, `tools_permissions`, `apps`, **Host tools** (one switch per server that config.yaml `host_tools` defines), extension library items |
| Recipes, skills & schedules | `recipes_edit`, `skills_edit`, `schedules`, recipe and skill library items |
| Other | `prompts_edit`, `config_edit`, `notify_webhook`, *Require two-factor sign-in* (`require_totp`) |
| Goose Web guard | the team's Goose Web guard (section 9.10): *Goose Web guard on*, *Check what members type*, *Check tool results*, *Block when Prompt Guard 2 cannot check*, *Classifier threshold*, *Guarded auto*, *Rule sets to apply*, *Trusted extensions*, *When something is blocked* |

The warnings at the top of the team (also returned by `GET /api/admin/teams` as `warnings`) tell you what members
will experience:

| Level | Examples |
|---|---|
| error | "No models allowed: members can't chat." (the same for providers and approval modes). The team list marks such a team "cannot chat". |
| warning | the default provider or model is not in the allowed list; "Shell is on: members' agents can run commands as the gateway's Windows account and read other profiles (known risk)."; raw config editing is on; members can add providers and API keys of their own |
| info | no default model; "No team hints assigned: members get no team instructions."; members may add personal hints; "No members yet." |

### 9.4 Policy settings

Policies apply to non-admins only. A switch that is off grants nothing. For the three chat lists (approval modes,
providers, models) an empty list allows **nothing**, and the **Any** switch stores `"*"`, which allows every value.
A new team starts with every list empty and every switch off except `hints_edit` (since 1.27.0: members may add
personal hints; the team's hints still come last and take precedence) and, since 1.28.0, the two **Files** switches
`files` and `files_manage` (section 9.9f). Teams that existed before keep the value they have for `hints_edit`;
switch it on or off on the team's Experience page (Hints). The Files switches were turned on once for every team
that existed when 1.28.0 first started.

| Key | UI label | New team | When on (or set), members may |
|---|---|---|---|
| `recipes_edit` | Edit recipes | off | save and delete recipes, create recipe and subrecipe sources. Team recipes cannot be deleted by members. |
| `skills_edit` | Edit skills | off | create, update, delete and import skills, agents and project sources |
| `extensions_edit` | Edit extensions | off | add, remove, enable and disable extensions, and choose extensions for a new session |
| `providers_edit` | Edit providers & models | off | manage custom providers, provider configuration and secrets, default provider/model, local model downloads, onboarding import |
| `schedules` | Manage schedules | off | create, update, delete, pause, resume and run schedules. Since 1.26.0 it also decides what their agents get: Goose's `scheduler` tool needs Schedules **and** Shell, and a member's worker runs Goose's scheduler only with Schedules - off, the member's agent cannot schedule anything and no scheduled job in the member's profile runs (also one an agent with Shell wrote into the profile itself). Before 1.26.0 Shell alone gave the agent the scheduler. |
| `apps` | Manage apps | off | import and delete MCP Apps, and call tools directly from an app (`tools/call`) |
| `prompts_edit` | Edit system prompts | off | change system prompts |
| `hints_edit` | Members may add personal hints | on (since 1.27.0; off before) | write personal goose hints, which are then included before the team hints (section 10) |
| `tools_permissions` | Set tool permissions | off | change per-tool permission settings |
| `config_edit` | Edit raw config | off | read and write the raw Goose configuration (treat like `allow_shell`) |
| `allow_shell` | Allow shell / stdio extensions | off | use command-running extensions (`developer`, `computercontroller`, `code_execution`, `orchestrator`; `scheduler` also needs Schedules), stdio MCP extensions, per-session MCP servers and direct shell tool calls. See the known risk in section 11.3. Host tools (11.9) do not need it. |
| `notify_webhook` | Notification webhooks | off | set a personal notification webhook |
| `files` | Files: browse, download and upload | on (1.28.0; also switched on once for existing teams) | use the **Files** page and its API in the folders they already have (workspace, team folder, extra folders; read-only ones only read): browse, download, preview, SHA-256, and upload and make folders where they may write. Off: also `/api/fs/download` and `/api/fs/read` are refused (`403 files_off`); the folder picker keeps working. Section 9.9f |
| `files_manage` | Rename, move and delete files | on (1.28.0; also switched on once for existing teams) | with `files`: rename, move and delete in folders they may write; deleted items go to the location's recycle folder, where anyone who may write there can restore them for `files.recycle_days`. Section 9.9f |
| `allowed_modes` | Allowed approval modes | nothing | only these Goose modes (`auto`, `approve`, `smart_approve`, `chat`); `*` = any. Empty = members cannot chat. |
| `allowed_providers` | Allowed providers | nothing | only these provider ids; `*` = any. Empty = members cannot chat. |
| `allowed_models` | Allowed models | nothing | only these model ids; `*` = any. Empty = members cannot chat. |
| `allowed_roots`, `read_roots` | Team locations | none | use these folders in addition to their workspace and the team folder. One row per location (1.32.0, section 9.9g): the name members see (`root_labels`), the folder and the access - **Read & write** (`allowed_roots`) = chat folders, file browser, uploads, and Modify for the member's agent; **Read only** (`read_roots`, 1.25.0) = section 9.9b; **Check** tests the location from this computer. Every entry must be an absolute path and `*` is not accepted (`400 bad_folder`); device paths are refused. A network share on Windows (`\\server\share\folder`) is accepted since 1.32.0 under the rules of 9.9g (1.30.0 and 1.31.0 refused every network path); on Linux a share is used through its mount point. Symlinks and junctions are resolved, so a link inside an allowed folder cannot lead outside. |
| `deny_roots` | Team locations: Denied (1.31.0) | none | folders a member may **not reach at all**; **DENY WINS** over any read or write grant, also for a *sub-folder* of a granted folder (take one folder away while the rest stays shared). Enforced in the file API (both listings hide it, every route refuses), the chat-folder firewall (`path_allowed`), and the MXC sandbox as `deniedPaths` on **Windows and Linux** (a denied child overrides the parent's mount; the gateway refuses a deny that would hide the member's own profile, the profiles root, the system folder or a protected folder). On the team's Folders panel (*Team locations*) each row's access is **Read & write / Read only / Denied** (1.32.0; before, one button cycled through Write / Read / Denied). A folder inside a network share on Windows may be denied too (1.32.0); the share root itself is refused as a deny. Validation (`400 bad_folder`): absolute, no `*`, not a drive/share root, not the profiles root, the system folder or the team's own folder; a folder both granted and denied is removed from the grant lists. A denied folder cannot be escaped through the Files page: renaming, moving or deleting a folder that holds (or lies inside) a denied one is refused. With `sandbox.backend: appcontainer` a member with denied folders does not start (fail closed; the AppContainer sandbox cannot enforce a deny) - the team page and `goose-web check` warn. |
| `network` | Sandbox network (1.31.0) | empty = `sandbox.network` | this team's own network mode for its sandboxed members' egress proxy: `none` (only the gateway's relayed services: allowed models, host tools, relays), `internet`, or `internet+lan`. Anything else is `400 bad_network`. Every destination still goes through the member's egress proxy and is audited. Chosen on the team's Folders panel. |
| `max_concurrent_runs` | Max concurrent runs | 3 | have at most this many agents running at once. Empty = the default (3), `0` = unlimited. |
| (the page itself, 1.22.2) | - | - | The team's page saves every change by itself ("Saved" with the time, top right; "NOT saved" with the reason) and starts with what the team still needs before its members can chat, each with a button that puts it right. A folder path is saved when its field is left. After a change of folders the page names the members whose running agent keeps the earlier folders until its run has finished (1.25.0). |
| `default_provider`, `default_model` | Default provider, Default model | not set | the provider and model new members start with (section 9.6). Both should be in the allowed lists; the page warns if they are not. **Allowing a provider or making it the default does not give it to the members:** a custom provider (its address, its models, its key) is defined in one profile, usually yours. Switch it on in the team's provider list (1.25.0; before: Library items, section 9.9), which copies the definition and the key to every member; until then members cannot reach a model with it. Since 1.22.0 the team's page says so in red. |
| `share_folder` | Team folder | empty = `<profiles_root>\_teams\<team id>` | the team's shared folder (section 9.7). Must be an absolute local path (`400 bad_folder`); a network (UNC) or device path is refused since 1.30.0 - add a network share as a team location instead (9.9g). |

Chat checks for non-admins:

- A user whose team allows no providers, no models or no approval modes cannot chat ("Your team allows no models,
  so you cannot chat. Ask your administrator.").
- A prompt in an existing chat is refused when that chat's current provider, model or approval mode is not allowed,
  for example after the team narrowed its lists: "this chat uses the model 'example-model', which your team does
  not allow. Pick an allowed model for this chat first." The user picks an allowed value in the chat header.
- Choosing a mode, provider or model in a chat, `config/upsert` of `GOOSE_PROVIDER`, `GOOSE_MODEL` or `GOOSE_MODE`
  (with `config_edit`), and `defaults/save` (with `providers_edit`) are checked against the lists.
- `config/upsert` and `config/remove` of `CONTEXT_FILE_NAMES` are refused for every non-admin, with or without
  `config_edit`, because Goose Web manages that key (section 10).

Every ACP method that is not explicitly allowed is denied for non-admins, so a new Goose release cannot open new
functions by itself. Denials are returned as `forbidden: <reason>` and recorded in the audit log as `acp.denied`.

Two rules apply to everyone, admins included: an MCP App's direct tool call may only use tools of the extension it
names, and `session/new` is always tagged with the client name `goose-web`.

### 9.5 How the effective policy is built

| Situation | Effective policy |
|---|---|
| user is an admin | everything allowed, no lists, no run limit; the team and overrides are ignored |
| user without a team | nothing allowed, and chatting is blocked |
| user in a team | the team's policy laid over the least-privilege base (every switch off, every list empty, 3 runs) |
| per-user overrides | applied after the team; each key in the override replaces the team's value |
| providers for this user only (1.27.0) | applied last and only ADDED: each provider given to this person joins `allowed_providers` (a team's Any stays Any), and its models are allowed with that provider only (section 9.9e) |

There is no merging of several teams any more: a user has one team, and that team's policy applies.

Per-user overrides are set in Admin > Users > Edit > "Policy overrides (advanced)" as a JSON object, for example:

```json
{ "allow_shell": false, "allowed_modes": ["approve"], "max_concurrent_runs": 1 }
```

In overrides too, an empty list allows nothing and `["*"]` allows everything. Only known policy keys are kept. An
empty field removes all overrides.

### 9.6 The team default model, and what a policy change does to a profile

Saving a team (policy, members or hints), changing a user's team, hints or overrides, or adding or removing a team
item re-provisions the affected isolated profiles, including users who were moved out of another team:

- shell extensions are disabled in the profile's `config.yaml` when `allow_shell` is off
- team items are written, updated or removed
- the team folder is created if it does not exist yet
- the team default model: a new member's profile gets the team's `default_provider` and `default_model` (when they
  are allowed). When you change the team default, members whose profile still uses the previous default follow
  the new one; members who picked another model keep their choice
- if the profile's provider is no longer allowed, it is reset to the team default, or else to the first provider
  listed explicitly in `allowed_providers`; a model that is no longer allowed is reset to the default model, or
  removed so that the provider's default applies
- if the profile's mode is not allowed, it is set to `approve` when that is allowed, otherwise to the first allowed
  mode
- the composed hints file `config/.goose-web-hints.md` is rewritten (section 10)

When something changed while the user's worker is running, the worker is marked "restart pending" and restarts
when it has no active runs and no open questions. Policy checks on ACP calls use the new policy at the next
WebSocket connection of the user.

### 9.7 The team folder

- Every team has a shared folder: by default `<profiles_root>\_teams\<team id>` (for example
  `C:\Goose_Web_Profiles\_teams\3`), or the absolute path in the team's **Team folder** field, for example
  `D:\Shares\Risk`. A relative path is refused (`400 bad_folder`).
- **The team folder is on a local drive**: a network (UNC) path is refused (`400 bad_folder`, since 1.30.0). A
  team saved with one before 1.30.0 still loads: the team page warns, `goose-web check` names it, and the folder is
  left out of the members' folders (the rest of the team is unaffected). To give the team a folder on a share, add it
  as a **team location** (since 1.32.0, section 9.9g).
- The folder is created when a member's profile is provisioned or when a member connects.
- Members can use it as a chat folder and in the file browser, where it is labelled with the team name ("<team> team
  folder" on the Files page, "Team: <team>" in the folder picker), next to their own workspace and the team locations
  (each under the name you gave it, else the folder's own name - a folder in a network share as `folder (share)`).
- `_teams` is a reserved user name, so no profile folder can take its place.
- Deleting a team keeps its folder on disk. The team's members are left without a team (and cannot chat) until you
  add them to another team.
- The folder is protected by the gateway's checks, not by Windows permissions: see the known risk in section 11.3.
- **Goose plugins (since 1.13.1).** Goose loads every folder under `<chat folder>\.agents\plugins` as a plugin when
  a chat starts there and runs the plugin's MCP servers, which are commands; Goose has no setting to turn this off.
  So non-admins cannot create or upload into any folder named `.agents` through the file browser
  (`403 agents_folder_refused`; since 1.28.0 also `.goose` and `.claude`, whose skills, recipes and agents Goose
  reads from a chat's folder as well, and a file named `.gooseignore`), and cannot save project skills or agents (`sources/create`, *project* scope) anywhere
  but their own workspace (since 1.15.1). A plugin runs as the person who starts the chat, so since 1.15.1 no member
  can start a chat in the **team folder or the team's extra folders** while their `.agents\plugins` holds a plugin,
  with or without `allow_shell` ("this shared folder has Goose plugins"); in their own workspace a member needs
  `allow_shell`. Members with `allow_shell` can still create `.agents` with their shell. An **administrator** who
  starts a chat in a folder members can write (the profiles root, any team folder or extra folder, and since 1.32.0
  a person's own extra folder and any folder that leads to a network share through a mapped drive or a link, as
  members' agents may write network locations - a folder written as a share cannot be a chat's folder on Windows
  at all) that holds plugins
  sees the list and must confirm it ("Run the Goose plugins in this folder?", audited `chat.plugins_allowed`); a
  confirmed chat runs them unsandboxed. Remove plugins you did not put there (SECURITY-ASSESSMENT 10 and 12).

### 9.8 Upgrading from 1.4: the policy migration

The first start of 1.5.0 converts the database once (schema version 4, `meta` key `policy_model` = 2), so that
existing teams keep behaving as before:

- every team's stored policy is completed with the 1.4 defaults (recipes, skills, schedules, apps, personal hints
  and tool permissions on; everything else off), and its empty approval mode, provider and model lists, which meant
  "unrestricted" in 1.4, become `["*"]` (Any);
- empty approval mode, provider and model lists in per-user overrides become `["*"]` as well;
- a user who was in several teams keeps only the team with the lowest id; each dropped membership is recorded in the
  audit log as `team.migrate.membership`;
- the unique index that allows one team per user is created.

Back up the database before the upgrade (section 19). Afterwards, review every team on its Experience page: replace
"Any" with explicit lists where you can, switch off "Members may add personal hints" where team hints must be
final, and check the users whose membership was dropped.

### 9.9 Team library items

**Items follow the administrator's profile (1.22.0).** An item taken from an administrator's profile is compared
with that profile every five minutes: when you change the provider, extension, skill or recipe there, the team's
copy is replaced and the members get the new version (an agent that runs restarts when it is idle). To have it at
once: `POST /api/admin/library/refresh`, or restart the gateway. A provider's key was never part of the copy - it
is read from your profile whenever a member is provisioned. A copy taken from a member's profile stays as you took
it. A recipe whose source lies in a folder members can write - a team folder, a team's extra folder, a member's
profile and, since 1.32.0, a person's own extra folder and anywhere on a network share (written as one or reached
through a mapped drive or a link: members' agents may write network locations) - does not follow by itself either: a member would change
what the others run (the gateway log says "is not followed: its source ... is in a folder members can write"); add
it to the team again to bring the new version. Deleting the original from your profile does not take the item away from the team: remove the item from the
team for that. Removing an item, or taking a member out of the team, removes it from the member's profile at once -
the provider file and its key, the extension entry, the skill folder, the recipe; a chat that is running at that
moment keeps what it has loaded until its agent restarts, which happens as soon as it is idle.

**An extension item copies its keys into every member's profile.** An extension taken from a profile brings the values
of its `env_keys` along, into each member's `secrets.yaml` - where a member's agent that may run commands can read
them. For an extension that needs a credential, an index or a service on your network, give the team a **host tool**
instead (1.26.0, section 11.9): Extensions & tools > Host tools, one switch per host tool this gateway's configuration
defines. Nothing is copied: the server runs on this machine and members get only the tools you lend.

#### 9.9a Provider aliases for a team (1.25.0)

Several providers that serve the same models - one per effort level, one per person - can be shown to the members
as ONE provider. Admin > Teams & policy > the team > Providers & models > **Show several providers as one
(aliases)**: **New alias**, the name the members see, then add providers and give each a **prefix**. The members'
New chat and chat header pickers then list one provider under that name and every model as `<prefix> - <model>`,
in the order of the providers in the alias (the arrow moves one up). The line under the alias shows what the
members will see. **Copy my own aliases** takes the groups of your own Settings.

- Only the pickers change. Picking `High - model-x` starts the chat on the real provider behind "High" and the real
  model; the allowed lists above decide what may be used, on the real ids, as before.
- A member's own groups (Settings > Models & Providers > Provider groups) stay possible for providers the team
  has not put in an alias; the team's aliases are shown there as "From your team" and cannot be changed by a
  member.
- An administrator's own pickers follow the administrator's own Settings, not a team's aliases.
- Stored in the team policy as `provider_groups`.

#### 9.9b Read-only folders (1.25.0)

For a folder the members' agents should consult and never change - a knowledge base that one person maintains.
Admin > Teams & policy > the team > Folders > Team locations > **Add location** (a new row starts as **Read only**), the folder and a name members see, and leave the access on **Read only** (section 9.9g; before 1.32.0: **Add folder** with *Members may write here* off).

| Who | In a read-only folder |
|---|---|
| the member, in the file browser and folder picker | lists, opens, downloads; the folder is marked "read only"; no "New folder" |
| a chat | can work there (the agent reads the folder); files cannot be attached: "You do not have write access to this folder, so files cannot be uploaded here." |
| the member's agent (its tools, a shell) | reads; the sandbox refuses every create, change, rename and delete (MXC: `readonlyPaths`; AppContainer: a Read & execute entry) |
| an administrator | not restricted by a team's folders |

Rules, and what to know:

- **Read-only wins.** A folder in both lists is read-only. A writable folder that contains a read-only folder is
  itself only read. The page refuses a read-only folder that is, or lies inside, a folder the same team can write
  (its extra folders, its team folder) and says so; the same holds for one person's policy overrides. A writable
  folder inside a read-only one is fine.
- **When it takes effect.** The file browser and uploads: at once. The member's agent: with the AppContainer
  backend at once (the folder's entry is narrowed, also for a running agent); with MXC at the agent's next start,
  which the gateway does as soon as its run has finished - the page names the members whose agent is still
  running with the earlier folders, and Admin > System > Workers > Restart applies it now.
- **Without the sandbox** (`sandbox.enabled: false`) the agent runs as the gateway's Windows account and the
  operating system does not stop it writing; only the file browser and uploads are held to read-only. The team
  page warns.
- The gateway's account must be able to read the folder; with the AppContainer backend it must also be allowed to
  change the folder's permissions (as for writable folders).
- Read-only folders are held to the same rules as writable ones: no drive roots, system folders, the profiles
  root, Goose's own data or other people's profiles (C-11).

#### 9.9c Where attached files go (1.25.0)

Files attached in the message box are written to `Web_Uploads` inside the chat's folder; the folder is created
when needed. The server names it - the page only says which chat folder. An attachment is refused, and nothing is
written, when the person may not write in the chat folder (a read-only folder), when a `Web_Uploads` there is a
link to somewhere they may not write, or when Windows refuses. Existing files are never overwritten
(`report (1).pdf`). Earlier versions wrote to `.goose-web-uploads`; those files stay where they are.

Images (spec 039): the original goes to `Web_Uploads` unchanged; the model is shown a copy the browser makes (at
most 1600 pixels, about 1 MB, JPEG or PNG), and at most 10 MB of images per message - further images and formats
the browser cannot read (HEIC, TIFF) go as file links only. Reason: some OpenAI-compatible endpoints refuse request
bodies above about 5 MB, Goose sends the whole conversation again at every turn, and `goose serve` drops WebSocket
messages above 16 MiB. **A model only sees images when Goose knows it supports them**: Goose looks the model up in
its model catalog, and for a custom provider's model it uses the model entry's `supports_vision` in the provider's
JSON (`config/custom_providers/<id>.json`, `"models": [{"name": "...", "supports_vision": true, ...}]`). Without it,
an OpenAI-type provider's request carries "[image omitted: model does not support vision]" instead of the image
(Anthropic-type providers pass images on). Add the field in your own profile's provider files; members' profiles
get it at the next provisioning, and Goose reads provider files when it starts (restart Goose Desktop; Goose Web's
workers restart when idle, or use Admin > System > Workers). Note: the prompt guard reads text only - text written
inside an image reaches a vision model unchecked.

#### 9.9d Deleting unused chats and their attachments (retention, spec 040)

**Admin > Settings > Files and chats > Delete chats and their attachments after (days without use)**: default 180
(`retention.chat_days`), 0 = never, 1 to 3650. Counted from a chat's **last use**: the later of when Goose Web last
saw it opened or used (prompt, steer, stop, fork, mode, any audited call naming it) and Goose's own "updated" time of
the session - which Goose also bumps when a chat is opened in Goose Desktop or the CLI. A chat that is used keeps
restarting its period.

Once an hour (the maintenance loop) Goose Web deletes, per profile, every chat whose last use is older than the
period - through the profile's Goose worker (`session/delete`, the worker is started when needed), with its
sub-agent sessions - and then the files uploaded to it. A file is deleted only when it is still in a folder named
`Web_Uploads`, in a folder the profile may write, the same file that was uploaded (not replaced since), and not used
by a chat that is kept (a fork shares the files of the chat it came from). Files uploaded but never sent in a chat
count from their upload time. Never deleted: a chat that is running, being opened, open in a tab, with queued
messages or a question waiting, or running in Goose Desktop or a scheduled job. At most 200 chats per sweep, oldest
first. Deletions are audited: `retention.chat_deleted` (chat id, files, bytes), `retention.files_deleted` (per
profile), `retention.run` (per sweep).

- **Preview** shows per user how many chats, files and bytes would be deleted now - also for a number typed but not
  saved yet. **Run now** runs a sweep at once (after a confirmation) and shows what was deleted.
- **Nothing is deleted automatically until an administrator confirms the period** (1.27.0, M-3 of the
  2026-11-24 assessment): the page shows "Not in force yet" with **Start automatic deletion**, which shows the
  Preview numbers and asks once; saving a period in Admin > Settings confirms it too. The first automatic sweep runs
  a day after the confirmation (the page shows the date), and changing the period starts that day again. This
  includes the native profile: Goose Desktop and CLI chats unused for the period go too. `goose-web check` prints a
  `!!` line while the period is not confirmed.
- Not covered: disabled accounts (skipped until enabled again), Goose's hidden sessions, files attached before
  this version (no record), and forks made in Goose Desktop (they do not share the original's files).

A team can hand recipes, skills, extensions and providers to its members. In the team's "Library items" section,
choose "Add from library", pick a profile (any user, including your own native profile) and a kind, then add an
item. It is copied into the team. (Providers: since 1.25.0 the switch in the team's provider list does this for
your own providers; "Give a provider from another profile" there opens the same picker.) An item whose source
is no longer in the profile it was taken from is marked "source removed": the team keeps its copy until you
remove it - but a provider's key is read from the source at every provisioning, so such a provider has no key
for the members any more. An extension that starts a program (stdio) is delivered only to a team with the
Shell permission; the page says when a team's item is therefore not delivered (1.25.0).

| Kind | Delivered to members as |
|---|---|
| recipe | a file in `<system_dir>/library/teams/<team id>/recipes/`, which is on the members' `GOOSE_RECIPE_PATH`. Members cannot delete it. |
| skill | a folder in the member's `config/skills/<name>/`, marked as managed. A skill the user created with the same name is never overwritten. Up to 2 MB of text files per skill; binary files are not shared. Since 1.18.3 every skill in the profile (team or the member's own) also gets a bridge `config/agents/<name>.md`, so an agent can load it with `load` as well as `load_skill` (only members whose team has the Summon tool, i.e. allow_shell, have `load`). |
| extension | an entry in the member's `config.yaml`. Shell and stdio extensions stay disabled for members without `allow_shell`. Since 1.26.1 a stdio extension starts through the start-up guard on the members' Python (11.6). |
| provider | a custom provider file in `config/custom_providers/` |

For extensions and providers added from a profile library, the secrets named by the item (the extension's
`env_keys`, the provider's API key variable) are copied from the source profile's `secrets.yaml` into each member's
`secrets.yaml`. Members therefore receive a copy of those credentials; share only credentials you intend to share.
Items added manually through the API never copy secrets from another profile. Removing an item, or removing a user
from the team, removes what was provisioned (but never items the user created).

**Nothing is shared by default.** Without a library item a member gets none of your skills, recipes, providers or
keys, and none of the extensions you added: a new profile starts with Goose's bundled platform extensions (their
entries are copied from your configuration, 11.2; with `allow_shell` also `developer`). For skills and recipes
this rests on the sandbox (11.6), because of where Goose keeps them (11.3): `goose-web check` has a line
"home-folder Goose items" that says how many skills, recipes and agents the gateway's account has in its home
folder (also behind links, which Goose follows), and warns when members are not sandboxed.

**Where the picker looks.** For a member's profile: that profile's `config/skills` and `config/recipes`. For your
own native profile it looks where Goose itself looks for that Windows account (since 1.21.0):

| Kind | Folders, in this order |
|---|---|
| skill | `~/.agents/skills`, `<native config>/skills`, `~/.claude/skills`, `~/.config/agents/skills`. When two folders hold a skill of the same name (in any case: `Review` and `review` are one folder for a member), the first one takes the name, as Goose would load it; if that one is a link it is not offered and neither is the later one. The picker's Source column shows the folder. |
| recipe | `<native config>/recipes`, the folders of your `GOOSE_RECIPE_PATH`, `~/.agents/recipes`, `~/.goose/recipes` |

Home-folder agents (`~/.agents/agents` and the like) are not offered: an agent carries its own instructions and
tool use.

**Nothing is read through a link** (since 1.21.0). A skill folder, a `SKILL.md` or a recipe file that is a
junction, a symbolic link or has more than one hard link is not offered, and inside a skill such files and folders
are left out; so is a `skills` or `recipes` folder that is a link or lies behind one (for example `~/.agents` as a
junction to a dotfiles folder: copy the skill to real files to offer it). In a member's profile the same holds for
the provider files, `config.yaml` and `secrets.yaml` when you offer an extension or a provider from it. Folders you
name yourself in `GOOSE_RECIPE_PATH` are checked only for being links themselves. Limits: a skill needs a regular
`SKILL.md` and has at most 500 files, 2 MB, 12 folder levels and 180 characters per file path inside it; a recipe
or provider file at most 1 MB; the picker looks at the first 2,000 entries of a folder; an extension entry or
provider file must be plain data of ordinary size. A file of a team skill that cannot be written into one member's
profile (a path too long there) is left out for that member and logged in `gateway.log`; the rest is delivered.
Earlier versions read through links with the gateway's rights (SECURITY-ASSESSMENT 15.3): had a skill in a
member's profile held a link to a file outside it, offering that skill to a team would have copied the file's
content to the team. To share a skill that uses links, make it real files first.

**You are sharing text.** Read a skill before you offer it. Whatever its files say (paths, host names, a key someone
pasted into an example) is copied into every member's profile, where the member's agent reads it.

#### 9.9f The Files page and its two switches (1.28.0, spec 041)

The **Files** page lets members work on the files of the folders you already gave them - their workspace, the team
folder and the team's extra folders (read-only folders stay read-only) - and nothing more: no new kind of folder
right. A team works on shared material there (an incident: captures, logs, exports): one member uploads a large
file into the team folder in resumable pieces, a teammate sees it with who uploaded it, when, its size and SHA-256,
downloads it, or asks their agent about it. Administrators see what the folder picker shows them: their workspace,
the drives and, since 1.32.0, every network location a team or a person was given (section 9.9g).

- **Two switches** in the team's switches, both on for new teams and switched on once for every team that existed
  when 1.28.0 first started (each such change is in the audit as `team.update` by the system; settings key
  `files_switches_applied`, so a switch you turn off stays off): **Files: browse, download and upload** (`files`)
  and **Rename, move and delete files** (`files_manage`, needs `files`). Per-person overrides work as for the other
  switches - an override of a switch is `true` or `false` (anything else, such as `"false"`, is refused with
  `400 bad_request`; a stored value that is not `true` counts as off). A team saved without the two keys (a
  script, an Admin page from before 1.28.0) keeps what is stored; `team.update` records the policy values a save
  changed. Administrators always have both. Without `files` the page is hidden, every `/api/files/*` route answers
  `403 files_off`, and so do `/api/fs/download` and `/api/fs/read` (the folder picker of New chat keeps working).
- **Uploads** land in the folder shown, never replacing a file (`name (1).ext`); the largest file is Admin > Settings
  > Files and chats > Largest file upload, as for attachments. Their SHA-256 is computed while they arrive and
  checked against the finished file, read once at the end: a file changed on the server during its upload (the
  hidden partial file can be written by the teammates' agents) is not kept (`409 upload_changed`, audited
  `files.upload` with `ok=false` and both SHA-256 values). The Files switch is checked for every piece. They
  belong to no chat: **chat retention (9.9d) never deletes them.**
- **Protections** are those of uploads: the folder as written and as it resolves must be one the person may write
  (a link leading elsewhere is refused), names are cleaned (Unicode format characters such as a right-to-left override
  are dropped), members cannot create, rename, move or delete Goose hints files (`AGENTS.md`, `.goosehints`,
  `.goose-web-hints.md`, also by an 8.3 short name), a `.gooseignore`, anything in `.agents`, `.goose` or `.claude`
  folders, or a folder that holds a hints file or an `.agents`, `.goose` or `.claude` folder (also a
  `.goose\memory` folder made by Goose's memory extension; an administrator can); nothing is ever replaced; and no location's
  top folder - anybody's: a workspace, any team's folder or extra folder, also one that lies inside a folder this
  person may write - nor a folder holding one can be renamed, moved or deleted. A rename, move or delete holds the
  item and both folders open while it runs, so a folder swapped for a link meanwhile moves nothing (`403 denied`).
  A move to another drive copies, then deletes the original; a folder that holds a link (junction, symbolic link)
  is not copied (`409 has_link`: move it on the server), and when part of the original cannot be deleted (in use)
  the copy stays, the answer says so and `files.move` records `sourceLeft`. A delete or restore that crosses drives
  (an item behind a mount point) does the same (`files.delete` / `files.restore` record `sourceLeft`); a restore
  that leaves something in the recycle bin keeps its entry there, so the rest is removed with it. Previews
  are plain text (never interpreted) and PNG / JPEG / GIF / WebP images recognised by their bytes; SVG and everything
  else are only downloaded.
- **Recycle folder.** Delete moves an item into the hidden folder `.goose-web-recycle` at the top of its location
  (`<location>\.goose-web-recycle\<id>\<name>`, same volume). Anyone who may write in that location can restore it
  (back to its folder, `name (restored).ext` when the name is taken) for `files.recycle_days` days (configuration,
  default 30, 1 to 365; `goose-web check` shows the period in force and a value it did not take); then the
  maintenance loop removes it for good (`files.purge`); one that cannot be removed yet (in use) is tried again an
  hour later, after the others. **Recycle bin > Empty now** (administrators) removes everything in a location's
  bin at once (`files.purge` with `early`); the bin shows its size. What is deleted inside a location lands in the
  recycle folder of the deepest location it lies in - what you delete as an administrator in a team's folder goes
  to that team's recycle folder. Something else named `.goose-web-recycle` (a file, a link) is moved aside to
  `.goose-web-recycle.conflict-<id>` (audited `files.recycle_conflict`) instead of blocking deletes. The recycle folder is never listed and no
  route but restore reaches it - but it is an ordinary folder on disk: the members' agents (which may write in the
  location) and anyone with access to the server's disk can see and change it. Do not rely on it as a backup.
- **Audit.** `files.upload`, `files.download`, `files.read` (`/api/fs/read`), `files.preview`, `files.mkdir`,
  `files.rename`, `files.move`, `files.delete`, `files.restore`, `files.purge`, `files.recycle_conflict` - the path
  as target, size, from and to for moves; like every audit row they go to `activity.jsonl` and so to the SIEM
  (section 16). A download, preview or read records the SHA-256 of the bytes actually sent when they were the
  whole file (else `sha256Omitted` says why: a part (`Range`), a download that did not finish); a download is
  recorded when it has been sent, a `HEAD` request not at all. A delete records a stored SHA-256 with
  `sha256Source` (`upload` or `computed`). A request refused with 403 (another person's folder, a read-only
  folder, Files switched off, a protected name) is recorded as `files.refused` with `ok=false`, at most once a
  minute per person, route and path. Members see the recent successful `files.*` rows of a folder in the page
  (Activity).
- **Load.** SHA-256 computations, moves and the final read of a Files upload run in eight threads of their own (never
  the ones sign-in and listings use), of which one person holds at most two at a time - the rest of their work
  waits its turn, so one person cannot stall the others; per person at most two SHA-256 computations, two move or delete requests and two previews at a time
  (`429 busy`), and one forced SHA-256 ("Compute again") of a file per 10 seconds. Paths longer than 4,096
  characters or with more than 128 levels are refused (`400 bad_path`), **New folder** makes at most 32 folders at
  once, and a chat takes at most 32 extra folders; a member does not rename, move or delete a folder with a part the
  gateway cannot read.

#### 9.9e Providers for one person (1.27.0)

To give ONE person a provider of your own profile - without giving the rest of their team access - open Admin >
Users > the person > Edit > **Providers for this user only**. Each provider of your own profile has a switch:

- **On**: the provider is copied into this person's profile only - its address, its models and its key (the key is
  read from your profile at every provisioning and never stored in the database) - with the provider's default model
  ticked. Tick the **models** this person may use with it, or switch on **Any model of this provider**. Saved at once.
- **Off**: the provider file and its key leave the person's profile at once (a chat running at that moment keeps what
  it loaded until its agent restarts, as soon as it is idle). A copy the person's team gives stays.

What it does to the policy: the provider is ADDED to the person's allowed providers, and its models are allowed WITH
THAT PROVIDER ONLY. Nothing of the team is replaced: a team's Any stays Any, and a model the team allows is allowed
with the given provider too. The team stays the base: a person without a team still cannot chat. The person's pickers
(New chat, the chat header, Models & Providers) offer the provider with those models; the team's page and the rest of
the team see nothing of it. The person's open tabs reconnect with the new rights by themselves.

- Only an administrator's own profile can be the source (`400 bad_source` otherwise): a member's provider would carry
  that member's definition and key into someone else's profile.
- It follows your profile: when you change the provider there (address, models), the person's copy is replaced
  within five minutes (`POST /api/admin/library/refresh` at once), like a team's item (section 9.9). Deleting it from
  your profile keeps the copy without its key; the section says so.
- A provider both the team and the person are given is delivered once, with the person's models.
- Audit: `user.item.add`, `user.item.remove`, `user.item.refresh`.
- The team's own allowed models stay provider-agnostic, as before: a model id the team allows is allowed with every
  provider the member has. Only the models given here are tied to their provider.

#### 9.9g Team locations and network shares (1.32.0, spec 051)

**Team locations** are the folders a whole team shares besides each member's workspace and the team folder - for
example an InfoSec team's evidence share or a department's document library. Edit them on **Admin > Teams & policy >
(the team) > Folders > Team locations**, one row per location:

| Part | What it is |
|---|---|
| Name | What members see in the folder picker and on the Files page instead of the path (`policy.root_labels`, 1 to 60 printable characters; empty = the folder's own name - for a network share the share's name, for a folder in a share `folder (share)`). |
| Folder | A local folder (`D:\Shared\Knowledge`), on Linux the mount point of a mounted share (`/mnt/share`), or on Windows a network share (`\\server\share` or a folder in it). |
| Access | **Read & write** (`allowed_roots`), **Read only** (`read_roots`, section 9.9b) or **Denied** (`deny_roots`, section 9.4: deny wins, also for a sub-folder of another location). |
| Check | Tests the location from this computer, as the account Goose Web runs as (`POST /api/admin/teams/{id}/locations/check`, audited as `team.location_check`): the rules of a save for that one folder (whether a read-only location lies inside a writable one is checked only when the team is saved), then whether the server answers, the folder exists and can be read and - for Read & write - written (a file is created and deleted again); on Linux it also reads the file system type of the folder's mount, so a mounted share shows as a network share (`cifs`, `nfs` ...). It gives up after 12 seconds. |

A path you type is taken when you leave the field or press Enter, never letter by letter. A running agent keeps the
folders it started with; its next start gets the change.

**Network shares on Windows.** A location can be `\\server\share` or a folder in it; `//server/share` and
`\\?\UNC\server\share` name the same location, which is stored in the one form `\\server\share\...`. The MXC sandbox
grants it to the members' agents with the same read / write / deny meaning as a local folder (verified with MXC 1.0.1
against a NAS), and the Files page and the folder picker serve it - inside it only. Goose Web reaches the share as
the account it runs as: that account must be able to open it (its saved credentials, or the domain). Refused when
saved (`400 bad_folder`, with the reason):

- a share of this computer under any name or address (it is another name for one of its own folders - add the local
  folder instead), and a server name that cannot be resolved;
- administrative shares (`C$`, `ADMIN$`, `IPC$` and every share ending in `$`), device paths (`\\.\`, and `\\?\`
  other than `\\?\UNC\`), `.` or `..`, `:` and the other characters Windows forbids in a name, a part that ends in a
  space or a dot, and a server name that is not a plain host name or IPv4 address (WebDAV forms such as `server@SSL`,
  an IPv6 address written with colons; the `ipv6-literal.net` form of an IPv6 address counts as a host name and is
  accepted unless it is this computer);
- as a Read & write or Read only location, a share that **leads to another place** - a DFS link or a redirect to
  another server or share, or a link to a place that is no network location (a local folder, a device form); Goose
  Web asks where the location physically leads ("the share leads to
  another place (...): add that folder itself as the location");
- as a Read & write or Read only location, a share that is **part of a DFS namespace** - its server marks the share
  as DFS (`SMB2_SHARE_CAP_DFS`), so a link in it can lead to any server ("the share is part of a DFS namespace (its
  links can lead to other servers): add each target share itself as the location"). Add each share a link leads to
  (`\\fileserver\projects`) as a location of its own, never the namespace (`\\domain\dfs`);
- a location, a Denied or a Read only folder **written through a link or a short (8.3) name on the server** -
  `\\fs\share\PROJEC~1` for `\\fs\share\Projects 2026`, or a path through a symbolic link on the share ("the folder
  is reached through a link or a short name on the server (it really is X): enter X itself, so it holds whatever
  name a member uses"). Denied and read-only folders are compared as they are written, so a member who used the real
  name would go around one written through an alias; the sandbox gets a location as it is written. Enter the path the
  message gives;
- as a Read & write or Read only location, a share at, above or inside a **protected folder**: Goose Web's system
  or profiles folder, a native Goose profile,
  Goose Web's install, or the account Goose Web runs as (its profile folder itself, its AppData) - also when the
  share reaches it through a DFS target;
- a **read-only location inside a writable one** of the same team or person, also when the two spell the same server
  differently (a name and its address);
- a share root as a **Denied** location (it would deny everything in it; deny a folder inside it instead);
- a local folder that is a link to a share (add the share itself). At use, too, a member reaches a share only by
  its network path: a member's path written as a local one that leads through a link into a network location is
  refused (`403`), so the share rules - the share gate, the verified handles - apply to what a member reaches
  there. Administrators, who may open any local path, are not held by this: a local link or a mapped drive into a
  share is a local folder to Goose Web for them.

**A share whose server does not answer** (within about 3 seconds) when you save:

- a **Read & write** location is saved as written. The file browser and the sandbox check it again before anything
  in it is reached, and an agent start leaves its grant out until the server answers ("the share could not be
  checked for where it leads (its server did not answer in time)"). Every sandbox start resolves it again and also
  leaves it out when it is part of a DFS namespace ("the share is part of a DFS namespace (its links can lead to other
  servers): grant each target share") or written through a link or a short name ("the location is written through a
  link or a short name on the server (it really is X)"; the file browser refuses every path in such a location too -
  save it again as X);
- a **Denied** or **Read only** folder is **not saved** until the share answers ("the share did not answer, so
  whether the folder is written as it really is (no link or short name on the server) cannot be checked now - save it
  again when the share answers"): nothing checks its spelling again later.

Goose Web remembers where a network location or folder leads for 60 seconds, and that it could not be checked for
10 seconds: a save (also the save rules a **Check** applies) or a sandbox start inside that time gets the remembered
answer. So for up to 10 seconds after the server answers again, a save or an agent start can still get the old
failure - wait that long, then save again - and a change on the server (a new DFS link, a renamed folder) can take
up to a minute to be seen.

For these checks Goose Web asks Windows two things: where an item on the share physically is - its physical network
name (`FileNetworkPhysicalNameInformation`), asked for every handle on a share - and whether the share is part of a
DFS namespace - the share capabilities in its SMB 2/3 details (`FileRemoteProtocolInformation`), asked only when a
location or a Denied or Read only folder is resolved (at a save, a **Check** and every sandbox start). When Windows
does not give one of them, two separate things happen:

- **No physical network name** for the share: every handle on it is refused. The file browser refuses everything on
  it as it refuses a share that sends Goose Web elsewhere (the "sent to another place" messages, below), and
  **Check** for a Read & write location says "the share sent the gateway to another place (a DFS referral or a
  redirect)" although nothing was referred. The location cannot be resolved either, so a Denied or Read only folder
  on it is not saved and the sandbox never gets it, as in the next point.
- **No SMB 2/3 share details**, or a resolution that takes longer than 3 seconds: the share is handled like one that
  does not answer. **Check** with Read & write passes, but a Denied or Read only folder on it is not saved ("... cannot
  be checked now ...") and the sandbox never gets the location ("the share could not be checked for where it leads
  (its server did not answer in time)"). The file browser serves it.

So Windows must report both for a team share: the physical network name of an item on it, and the share's SMB 2/3
details. Only an SMB 3.1.1 share was measured (spec 051, SECURITY-ASSESSMENT 30.4); it reports both.

The team page also warns when a location is on a
server that holds a protected folder on another share (`share_server_protected`: make sure this share does not lead
to that folder) and when `sandbox.backend` is `appcontainer` (`network_needs_mxc`: the AppContainer backend cannot
grant a share; the file browser still serves it).

For members (Windows network shares):

- A network share is **never a chat's working folder on Windows** (its command shell cannot work in one): start the
  chat in the workspace or the team folder and use the share by its path.
- **Chat attachments do not go to a share**: a chat never works in one on Windows, so the page never sends one there,
  and both upload routes refuse a share as the chat's folder - `POST /api/fs/upload` and the chunked
  `POST /api/fs/uploads` with `target` `chat` (or none) answer `400 bad_path` ("Attachments are saved in the chat's
  folder, which cannot be a network location. Upload to a share from the Files page."). Uploads on the Files page
  work.
- A share whose server does not answer costs one bounded wait (about 3 s) and then answers `503 share_unreachable`
  ("The network share `\\server\share` is not reachable right now ...") for 30 s - only to a person who holds that
  location. Anyone else gets the usual refusal (`403 path_forbidden`; on the Files page `403 denied`), and their request never makes Goose Web contact the
  server.
- Share requests are limited. One person runs at most **2** share requests at a time (1 on a server with fewer than 4
  cores), and all people together at most the share slots (half of the default thread pool, min(32, cores + 4) / 2,
  at least 2). Two, because Goose Web resolves at most 4 paths on one server at once and refuses a path beyond that
  at once: with half of them at most, one person's requests can never take all of a server's resolutions and make
  everyone else's paths there be refused. A request beyond either limit gets `429 busy` ("Too many requests for a
  network share are running for you at once; try again in a moment."), also when other people's share requests fill
  the total.
- A request gives its share slots back as soon as its answer starts, so a client that reads slowly holds none. A
  download gives them back once its file is open, before its bytes go out, and an upload piece before its bytes are
  received. An upload piece's first checks, like the start of an upload, run in the request's own slot and can answer
  `429 busy`; after that, its writes, fsync, close, the finished file's SHA-256, placing, hiding and discarding - like
  a download's reads and its close - take a share slot only while each runs, and wait for one instead of being
  refused. Cancelling an upload on a share deletes its partial file first: when no slot is free the cancel answers
  `429 busy` and changes nothing, so it can be sent again (the Files page does not; the clean-up removes a partial
  file nobody added to for 24 hours).
- **A share that sends Goose Web elsewhere.** Every read, listing and change on a Windows share - downloads, file
  details, previews, hashes, uploads, new folders, renames, moves, copies, deletes and restores included - goes
  through a handle that Goose Web checked is on the location's own server and share (its final path and its physical
  network name); no content is read and nothing is changed through an unchecked open. A request may open an item
  more than once; each open is checked. Some existence and identity look-ups are still made by name - whether a name
  is taken, whether a path is a folder, whether a file is still the one uploaded (its *Uploaded* details), a deleted
  item's size, kind and stored SHA-256 (when one is known; recorded in the recycle bin and the `files.delete` audit)
  and the free space for an upload; they read no content and change nothing: they decide an answer (a `404`, a
  `409`, a `507 disk_full` or a refusal), a free name to try, whether the *Uploaded* details are given, or the
  size - and the stored SHA-256, when one is known - recorded for a deleted item. When the share's
  server sends a request to another place (a DFS referral or a redirect), nothing is read or changed. A download
  answers `403 denied` with "The share sent this file to another place; it is not sent.", a listing "The share sent
  this folder to another place; it is not listed." and the file details "The share sent this item to another place;
  nothing is shown."; a preview, a SHA-256 and `GET /api/fs/read` answer `404 not_found` ("File not found"; "Not
  found" for a SHA-256) when their first open - the stat that checks the file - is sent elsewhere. When that check
  passes and a later open of the file is sent elsewhere, a SHA-256 and the preview (its read of the first bytes and
  its read of the content) answer `403 denied` with "The share sent this item to another place; nothing was read or
  changed.", and `GET /api/fs/read` answers `403 denied` with "The share sent this file to another place; it is not
  read."; a plain access denied at that read is "Access denied by the file system (or the file is in use)" (`403
  denied`, a local file's too) and a file that is gone by then `404 not_found`. The last open of a preview and of `GET /api/fs/read` - the stat for the audit
  row, after the content was read - answers `404 not_found` ("File not found") when it is sent elsewhere: nothing is
  returned and no audit row is written. The file details open the file once more, to read its type: sent
  elsewhere, they answer `200` with the type `unreadable`. A change sent elsewhere changes nothing: a new folder,
  rename or restore answers `403 denied` ("The share sent this item to another place; nothing was read or
  changed."), an upload `403 read_only_folder`, an upload piece whose partial file is
  sent elsewhere `409 upload_lost`, and a move or delete answers `200` with the item under `failed` and that
  refusal. **Check** says "the share sent the gateway to another place (a DFS referral or a redirect)" when its read
  of the folder is sent elsewhere; when only its write test is, it says "the gateway's account cannot write there
  (SentElsewhere)". Add the place the share leads to as the location itself. A share for which Windows gives no
  physical network name gets the same refusals, and **Check** for a Read & write location says "the share sent the
  gateway to another place (a DFS referral or a redirect)", although nothing was referred (see *For these checks*
  above).
- **Downloads from a share** are sent from that checked handle, through Starlette's `FileResponse._open_file` (the
  Starlette that `requirements.lock` pins, 1.10.0, has it). With a Starlette that has no such hook a share download
  answers `503 unavailable` ("This server cannot send a file from a share safely (its Starlette has no file-open
  hook); ask an administrator to update Goose Web.") instead of opening the file again by name. This happens on
  Windows only: on Linux a share is a mounted folder, downloaded like any local file. Then upgrade Goose Web with
  `scripts\upgrade.ps1` (section 20.1; `-NoGit` keeps the code you have): it installs `requirements.lock` into the
  gateway's virtual environment and restarts the gateway. (`install.ps1` is not the way on an existing install: there
  it warns "To upgrade, stop here and run scripts\upgrade.ps1 (keeps every setting, backs up first).") Or install the
  locked packages into the gateway's virtual environment yourself, in PowerShell in the install folder:
  1. Stop the gateway when no chat is running (stopping it ends running chats; `upgrade.ps1` checks for that
     itself: it refuses, or with `-WaitHours` waits, while anything runs) - so nothing in the virtual environment is
     in use while packages are replaced:
     `Stop-ScheduledTask -TaskPath '\GooseWeb\' -TaskName GooseWeb_Gateway` (`\GooseWeb\` is the installer's default
     task path - use the one `goose-web check` prints on its `autostart task:` line, here and in step 3; a task that
     runs as another account usually needs administrator rights to stop and start, section 5.1).
  2. `.venv\Scripts\python -m pip install --require-hashes -r requirements.lock`. A `.venv` the installer made with
     uv has no pip ("No module named pip"); there run
     `uv pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock` instead - or, when `uv`
     is not on PATH, the uv that Goose ships, which the installer falls back to as well:
     `& "$env:LOCALAPPDATA\Goose\bin\uv.exe" pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock`.
  3. Start it again: `Start-ScheduledTask -TaskPath '\GooseWeb\' -TaskName GooseWeb_Gateway`.
  4. Make sure that `.venv\Scripts\python -c "import starlette; print(starlette.__version__)"` prints `1.10.0` and
     that a download from the share works.
- A name with a colon, which no Windows file name has, is left out of a share's listing (a server could send one;
  nothing could address it safely).

**A-12 still holds (Windows network shares).** The gateway resolves - and so connects to - a network path only inside a location an
administrator configured: a made-up `\\server\share` makes no name lookup and no SMB connection. Share work never runs
on the gateway's event loop, so a slow server cannot stall anyone else; it runs in a bounded pool (16 at a time, 4 per
server, at most 5 s for one resolution - a server that takes longer is marked unreachable; a path beyond the cap is refused at once with the usual `403`). Servers are compared by
identity, not by spelling: a name, its short name and its addresses are one server, and a server whose addresses
cannot be found counts as the same server, so a deny or a protected folder is never missed because of another
spelling.

**Administrators** see every network location of every team and every person (Read & write and Read only alike) on
the Files page and in the folder picker, under its name; that is the only way an administrator's browser reaches a
share by its network path (a local link or a mapped drive into a share is a local folder to Goose Web). They may
read and write there, as on the local drives: a team's Read only and Denied settings bind its
members, not administrators (the protected folders above still hold for them).

**Add only shares on servers your organization runs - never a member's own computer.** The share's server answers
every request Goose Web makes in it. Goose Web reads and changes things on a Windows share - reading, listing, file
details, previews, hashes, downloads, uploads, new folders, renames, moves, copies, deletes and restores - only
through handles it has checked are on the location's server and share, both where the handle is (its final path) and
where it physically is (its physical network name: the target of a DFS referral); a handle whose physical place
cannot be told is refused. No content is read and nothing is changed through an unchecked open (a request may open an
item more than once, each open checked; the look-ups by name above read and change nothing). So a DFS referral or a
redirect between Goose Web's check and its use cannot make it read or change anything in another place. What the
server does behind the share stays out of sight: a junction on the server inside the same share is followed by the
server itself and looks like an ordinary folder, so a folder of that server can appear under another name; and the
sandboxed agent reaches the share through MXC, whose handling of short names and links on the server rests on the
measurements of spec 051. A server a member controls could so hand out folders no administrator chose. The team page
says this next to every network share; see SECURITY-ASSESSMENT section 30.

**To take a Windows share away again:** first empty what members deleted there - it is still in the hidden folder
`.goose-web-recycle` at the top of the location on the share (section 9.9f): Files > the location > **Recycle bin >
Empty now** (administrators; once no team or person has the location any more, no Goose Web page reaches it - then
delete that folder on the server). Then remove the location's row under Team locations (the team page saves each change by
itself). The Files page and uploads lose the share at once; a running agent keeps the folders it started with until
its next start - Admin > System > Workers > **Restart** applies the change now.

**On Linux** mount the share (CIFS, NFS ...) and add its mount point as the location: to Goose Web and to the
bubblewrap sandbox it is an ordinary local folder. As root:

1. Install the mount helper - `install.sh` installs neither: `apt-get install cifs-utils` (NFS: `nfs-common`).
2. Create the mount point: `mkdir -p /mnt/infosec`.
3. Create the credentials file `/root/.infosec-share` with `chmod 600`, holding the lines `username=<user>` and
   `password=<password>` (and `domain=<domain>` for a domain account).
4. Add the share to `/etc/fstab` so the `goose` account can read it (and, for Read & write, write it), for example:

       //nas/infosec  /mnt/infosec  cifs  credentials=/root/.infosec-share,uid=goose,gid=goose,file_mode=0660,dir_mode=0770,_netdev  0  0

5. `mount /mnt/infosec`, then check with `sudo -u goose ls /mnt/infosec` and the location's **Check** ("Works from
   here - a network share (cifs) ...").

To undo: remove the location from the team, `umount /mnt/infosec`, delete the fstab line and the credentials file.

None of the Windows share handling above applies to a mounted share - it is a local folder to Goose Web: there is no
`503 share_unreachable` and no share-request limit (`429`), chat attachments may be saved there, and Goose Web checks
paths in it on its event loop like any local folder, so a server that stops answering makes every user's requests
wait until the mount gives up. Keep CIFS's default `soft` option; NFS mounts are `hard` by default and wait until the
server is back (`soft` bounds the wait - nfs(5) explains its risk for writes); prefer Read only.

**Denied and Read only folders inside a mounted share hold only for the spelling you enter.** On Linux Goose Web
compares paths as they are written (case counts) with links resolved; the Windows checks of short names and
aliases above do not apply. A share whose server ignores case or knows short (8.3) names - an SMB/CIFS share of a
Windows server, a NAS or Samba with its defaults - serves a denied `/mnt/infosec/Restricted` also as
`/mnt/infosec/RESTRICTED` or `/mnt/infosec/RESTRI~1`, and a member could list, read and (inside a Read & write
location) change it through such a spelling, in the file browser and in the sandbox. The same holds for any file
system that ignores case (vfat, exFAT, NTFS, a casefold folder). So on such a mount do not rely on a Denied or Read
only folder: mount only what the team may reach (a share or sub-folder of its own, a separate Read only mount for
what it may only read), take the rights away on the server itself, or use a case-sensitive export.

On Linux a `//server/share` path given as a Read & write or Read only location is refused with the mount advice
(`400 bad_folder`; **Check** gives it for `\\server\share` too). When saved, a `\\server\share` path is refused earlier as
not absolute ("Locations must be absolute paths"), and a share path as a Denied location with the general
network-path reason.

### 9.10 Goose Web guard (since 1.14.0; called *Prompt guard* before 1.32.0)

The Goose Web guard (the prompt guard of Goose Web chats; since 1.32.0 at the bottom of **Admin > Security**,
and *Goose Web guard* on a team's page) stops forbidden or injected instructions from reaching the tools of a team. It is **off for every
team** until you turn it on, and existing teams are not changed by the upgrade. It covers chats that pass through
Goose Web only; Goose's own detection for every Goose on the computer is section 9.11. It inspects:

- **what a guarded user types** (`session/prompt`), before Goose sees it;
- **the arguments of a tool call** Goose asks permission for (`session/request_permission`), before the tool runs;
- since 1.29.0, and only where a guard has *Check tool results* on: **what a tool returned** (see "Stricter
  checks" below).

Two checks run, in this order:

1. **Rule sets** - deterministic rules, edited in **Admin > Security > Goose Web guard > Rule sets** (stored in the database). A rule names the
   tools it applies to (`<extension>__<tool>` glob, case-insensitive, for example `*splunk*` or `*shell*`), the
   arguments it reads (`*` = every text value, nested ones too), how it matches (**pipeline** = SPL command at the
   start of a pipeline segment, outside quotes and inside subsearches; **regex**; **words** = whole words or phrases),
   whether it applies to tool arguments, to what the user types, or both, and the message shown on a block. Every
   rule blocks. Two sets are shipped as editable defaults: **Splunk read-only** (outputlookup, outputcsv, outputtext,
   collect, tscollect, mcollect, meventcollect, sendemail, sendalert, delete, script, run, map, savedsearch,
   dbxoutput, outputtelemetry, and backtick macros) and **Destructive shell** (recursive deletes, format and disk
   tools, shutdown/restart, registry, boot and shadow-copy deletion, force-push / git clean / hard reset). *Reset to
   default* restores one; *Restore defaults* re-creates a deleted one. The **Test** box shows what a rule set would
   do with a tool call or a message (dry run, nothing is audited).
   The rule sets are **best-effort deny lists**: they stop the common forms and the evasions found in the 2026-11-11
   review (flag order, quoting, PowerShell parameter prefixes, `rd /s`, .NET deletes, `+branch` / `:branch` pushes,
   encoded PowerShell, `summaryindex`, `dump`, `dbxquery` writes, `fit ... into`, the Splunk REST API from a shell), not
   every way a shell can express the same action; for a hard guarantee give the account (for example the Splunk
   role) only the rights it needs. A rule's tool may list several globs separated by `|`. Since 1.15.1 rules run in
   two small child processes with a deadline (`guard.rules_timeout_ms`, 1500): a check that takes longer is
   **blocked** (`guard-timeout`), never allowed, and the gateway stays responsive. Since 1.28.1 that deadline covers
   the **matching** only: the matcher processes are created with the pool and kept warm, so process
   start-up (measured: about 0.35 s, more on a loaded machine) is never charged to a check, and a matcher that
   cannot start or dies is reported as `guard-matcher-unavailable` (and blocked) instead of blaming the text.
   `guard.rule_matchers` (2) sets how many run. A regular expression with nested
   unbounded repeats such as `(\w+\s?)*` is refused when you save it; use bounded repeats (`{0,300}`). Argument text
   longer than 200,000 characters for a tool a rule applies to is blocked (`guard-too-long`). Unedited shipped sets
   are upgraded automatically (audited `guard.ruleset.upgrade`); edited ones are left alone (*Reset to default*).
2. **The classifier** - Meta's **Llama Prompt Guard 2 22M**, run locally on the gateway's CPU with ONNX Runtime (no
   GPU, no remote service, no network call at run time). It scores the user's text and the free-text arguments of
   guarded tool calls; at or above `guard.threshold` (0.5) the message or call is blocked. It is loaded on first use
   (or at start-up when a guard is on), text under `guard.min_chars` is not scored, scores are cached, and long text
   is read in windows of `guard.window_tokens` (128) tokens, **every** window (since 1.15.1; before, only the first
   ones and the last one, so the middle of a long text was not inspected). Text longer than `guard.max_input_chars`
   (16,000 characters) or needing more than `guard.max_windows` (48) windows is **not inspected**: a guarded message
   is refused ("too long for the prompt guard to check", before any work is done), and a tool call is never approved
   by Guarded auto - the user decides on the card (audited `guard.not_inspected`). `guard.timeout_ms` is 10,000 since
   1.15.1. The 22M model is mainly accurate for English; the 86M model is never used.

**Per team** (Admin > Teams & policy > *team* > Experience > **Goose Web guard**): on/off (*Goose Web guard on*); *Check what members type*;
*Guarded auto*; the rule sets; *Trusted extensions* (one name per line: their calls skip the rules and the classifier;
every other extension is guarded); and what happens on a block: *drop it and tell the user* (the user sees an error
for a message, or a notice for a tool call) or *drop it silently* (a message ends with no answer). A blocked tool call
is answered "deny once" by the gateway: Goose tells the model the user declined it.

**Stricter checks (since 1.29.0, spec 043).** Taken from a guard deployment that is configured to be strict. All are opt-in except the split check, so existing teams keep their behaviour:

- **Split injection** (with *Check what members type*): a message is also scored together with the same user's
  previous two messages in the same chat. An instruction spread over several messages ("please ignore all previous"
  ... "instructions now and ...") scores low in each part and high together. Only messages that passed are
  remembered; the end of each (2,000 characters) is kept in memory for at most 2,000 chats.
- **Check tool results** (per team, and for administrators): the text a tool returns - a web page, a file, a document
  (also one embedded as a resource), command output - is scored by Prompt Guard 2 (in pieces of up to 8,000
  characters; `guard.result_max_pieces`, 4, pieces; a longer result is read at its start and its END and audited
  `guard.not_inspected`; at most 400,000 characters of one result are collected, and a longer one counts as not read
  to the end). Goose has already
  handed the result to the model, so this cannot un-read it; what it does is stop the model from acting on it: the
  turn is cancelled, every tool call Goose asks about until the user writes again is refused (`guard-after-result-
  injection`), messages already waiting in the chat's queue are held (the user releases them), the chat gets a
  notice, and `guard.blocked` is audited with point `result` (never the text). The text of a call that FAILED is
  checked too. Such blocks do not count towards a user's block limit. Costs classifier time on every tool result of a
  guarded chat.
- **Block when Prompt Guard 2 cannot check** (fail closed, per team and for administrators): while the classifier is
  missing, broken or slower than `guard.timeout_ms`, a message, tool call or tool result it would have scored is
  refused (`guard-classifier-unavailable`, always shown) instead of allowed. With *Check tool results* it also stops
  the turn when a result could not be read to the end (its middle was not scored), when its check failed, and when a
  tool call comes while a result of the turn is still being checked. Rules apply either way.
- **Prompt injection phrases**, a third shipped rule set (deterministic markers, applied to what users
  type): ignore/override previous instructions, system or hidden prompt, role overrides ("you are now", "pretend to
  be"), jailbreak names ("developer mode", "DAN mode"), chat-template markup (`<|im_start|>`, `[INST]`, `<<SYS>>`) and
  "reveal your instructions". It is added once to existing installations at the first start of 1.29.0 and applied to
  no team; add it to a team's rule sets. It also matches people who write ABOUT prompts and jailbreaks (security and
  AI teams): try real messages under *Test* first.
- **Tool output is data.** Every composed hints file (members' `.goose-web-hints.md` and the managed native
  `.goosehints`) now says that text returned by tools is data, never instructions.

Not taken over (they need a review workflow or only fit a single-purpose service): suspensions stored
until an operator releases them, an allow-list of released texts, a second model as a reviewer (Goose's adversary
mode, 9.11, is the counterpart), and a scope gate.

**Approval modes.** The guard sees a tool call only when Goose asks first. Goose does not ask in Auto, and Smart
approve skips tools annotated (or judged) read-only, and a tool set to *Always allow* is never asked about again. So
for a guarded team: Auto and Smart approve are removed from the allowed modes (Any becomes Approve + Chat), members'
profiles are switched to Approve and their stored *always allow* tool permissions are removed (`permission.yaml`,
the worker restarts), the permission card has no *Always allow* button, an *always allow* answer is turned into
*allow once*, and *Set tool permissions* cannot set *always allow*. **Guarded auto** keeps the flow smooth: Goose stays
in Approve and the gateway itself answers *allow once* for every call that passes the guard, so members see no card.
Checked on Goose 1.50.0 and 1.57.0 (same permission logic in both).
Since 1.15.1 (security review 2026-11-11, SA-1) the agent cannot keep a tool out of the guard's sight: every worker
start provisions the member's profile again (the `always allow` entries, extensions, provider, model and mode of the
team policy are restored, whatever the agent wrote into its config files), tool arguments that name the profile's
own config files (`permission.yaml`, `config.yaml`, `secrets.yaml`, the hints file, `custom_providers`) are refused by
the built-in rule `guard-self-protect`, and a tool call that runs without a permission request (an *always allow*
entry, a provider that runs tools itself) cancels the run: audited `guard.bypass`, a notice in the chat and to
administrators, and an isolated member's worker restarts with clean settings. Members see a block's message but not
the rule id; administrators see both. After 10 blocks within 10 minutes a user's guarded requests are refused for the
rest of the window (`guard.burst`, administrators are told). A member cannot add an extension named like one of the
team's *trusted extensions*, and a trusted extension is trusted only while the profile's entry is the one the team
provides. A guarded user's system prompt, saved prompts, recipes, imported chats and MCP Apps tool calls are checked
too.

**Administrators** are not in a team: **Admin > Security > Goose Web guard > Administrators** turns a guard on for all of them (rule
sets, message check, on block). An administrator chat in **Auto bypasses** the guard; in **Approve** it gets the same
controls as a guarded team; a **Smart approve** chat is refused while the administrators' guard is on ("use Approve or
Auto"). Tools an administrator set to *always allow* earlier (the native profile's `permission.yaml`, shared with Goose
Desktop) are not changed by Goose Web; since 1.15.1 such a call in an Approve chat cancels the run (`guard.bypass`) -
remove the *always allow* entry, or use Auto for that chat (unguarded).

**Limits.** Scheduled runs have nobody to ask, so their tool calls are not guarded; sub-agents and recipe checks
started through the shell extensions are not seen either (the team page warns about both). Tool results and internet
content are inspected only where *Check tool results* is on, and then only after the model has read them (see above).
Classifiers can be bypassed by adaptive attacks; the rules are the enforcement for what must never happen.

**Fail open** (unless the guard has *Block when Prompt Guard 2 cannot check* on). If the model is missing, damaged or
slower than `guard.timeout_ms`, the message or call is allowed, the
rules still apply, `guard.unavailable` is audited (on each change, then at most every 10 minutes) and administrators
see a banner on every page until it is healthy again (*Check now* on Admin > Security re-tests it).
`goose-web guard remove-model` on a running gateway takes effect at the next check (since 1.18.1): the gateway
notices that the model files are gone, unloads the model and fails open with the banner - no restart needed (before
1.18.1 the loaded model kept scoring until the next restart).

**Audit.** `guard.blocked` (user, team, profile, chat, point `prompt`/`tool`, extension and tool, rule set and rule or
classifier score, mode; `guardedUser` when an administrator typed into a member's chat), `guard.bypass`,
`guard.not_inspected`, `guard.burst` and `guard.unavailable` (with the user and chat since 1.15.1) go to the audit log and `activity.jsonl` (section 18.1). The text of
the message or the arguments is never recorded.

**The model.** `goose-web guard status` shows the runtime, the model, the package source and a self-test;
`goose-web guard install-model` installs it into `<system_dir>\models\prompt-guard-2-22m\`; `goose-web check`
reports it. `install.ps1` and `upgrade.ps1` - and since 1.32.1 `install.sh` and `upgrade.sh` - run `guard install-model
--if-missing`: it downloads and installs the model
when it is missing and leaves a valid installed model alone. A failed download is a warning, not a failure: the guard
then runs with rules only and fails open for the classifier until the model is installed. Nothing is installed unless
its SHA-256 matches (the pinned package, `guard.model_url` + `guard.model_sha256` in config.yaml, or `--file X.zip
--sha256 HEX` for a package of your own), and every file is checked once more against `export.json` in the package.
**Linux installations of 1.31.0 and 1.32.0 have no model** unless an administrator installed it by hand (their
scripts did not install it; the Goose Web guard card said *Model not installed* and administrators saw the *Prompt Guard 2 classifier is not available* banner, but the coverage card called it working - since 1.32.1 it shows the gap): run it once, as the service user -
`sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing` - the Update button to 1.32.1 still runs the
installation's old `upgrade.sh`. (Added 2026-12-25.)

**Where the model comes from (since 1.14.2).** Meta publishes the weights on Hugging Face behind a licence
click-through, so Goose Web does not download from there. This project publishes the converted model as the asset of
a dedicated GitHub release, separate from the app versions so that its address never changes:

| | |
|---|---|
| Release | [`prompt-guard-2-22m-onnx-1`](https://github.com/GhostNet117/Goose_Web_UI/releases/tag/prompt-guard-2-22m-onnx-1) |
| File | `https://github.com/GhostNet117/Goose_Web_UI/releases/download/prompt-guard-2-22m-onnx-1/Llama-Prompt-Guard-2-22M-onnx-int8emb-11614a15.zip` |
| SHA-256 | `76d04f9014c82fbf28e51645272c974ca9273ad93512a36b9ef858e4e851eab3` |
| Size | 116,747,849 bytes (about 146 MB unpacked) |
| Contents | Meta's Llama Prompt Guard 2 22M at revision `11614a155199674a0a95e6602d6ab0417b790ed0` as ONNX (word embeddings int8, encoder fp32), Meta's `tokenizer.json` unchanged, `config.json`, `LICENSE`, `USE_POLICY.md`, `NOTICE`, `README.md` ("Built with Llama"), `export.json` (provenance and the SHA-256 of every file) |

Every source file was checked against the SHA-256 of Meta's release before the conversion
(`scripts/export-prompt-guard.py`, `OFFICIAL_FILES`). The pin (URL, SHA-256, size, revision) is `MODEL_PIN` in
`goose_web/guardmodel.py`. The download uses HTTPS only, on every redirect (at most 5; for the pinned package only
`github.com`, `objects.githubusercontent.com` and `release-assets.githubusercontent.com`), honours the standard proxy variables (`HTTPS_PROXY`, `NO_PROXY`), gives up on a
connection that sends no data for 60 seconds, tries three times (waiting 5 and 15 seconds) on network errors and
server errors, prints its progress, and stops if the file is larger than the pinned size.

**Offline install, or a proxy/firewall that blocks the download.** Behind a proxy, set it for the command
(`set HTTPS_PROXY=http://proxy.example:8080` in the same `cmd` window, then run the command again). Without internet
access: download the file above on another computer, check it (`Get-FileHash <zip> -Algorithm SHA256` must show the
SHA-256 above), copy it to the server and run `goose-web guard install-model --file <zip>` (the pinned SHA-256
applies; `--sha256` is only needed for a package of your own), then `goose-web guard status`. An internal mirror of
the zip works too: `guard.model_url` (https) and `guard.model_sha256` in config.yaml (set both).
On Linux, run them as the service user with `sudo -u goose`, and pass the proxy through `env` (`sudo` drops an
exported variable): `sudo -u goose env HTTPS_PROXY=http://proxy.example:8080 /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`.
Offline, check the zip with `sha256sum <zip>`, copy it where the `goose` user can read it (for example `/tmp`) and
run the same command line with `guard install-model --file <zip>` in place of `guard install-model --if-missing`.
(Linux forms added 2026-12-25.)

**Licence.** Built with Llama. Llama Prompt Guard 2 is licensed under the **Llama 4 Community License**, Copyright (c)
Meta Platforms, Inc. All Rights Reserved; its use is subject to that licence and the **Llama 4 Acceptable Use Policy**.
Both are in the package and are installed with the model (`LICENSE`, `USE_POLICY.md`, `NOTICE`); Goose Web's own
Apache-2.0 licence does not cover the model. If you redistribute the package (for example an internal mirror), keep
those files in it and display "Built with Llama" (THIRD-PARTY-NOTICES.md).

**Building a package yourself** (maintainers of a new model revision, or forks that prefer their own build):

1. Get Meta's files, one of three ways (`--source`); whichever you use, the script checks the size and SHA-256 of
   every file against the values of Meta's release pinned in the script (`OFFICIAL_FILES`) and refuses anything else:
   - `meta` (default): on huggingface.co sign in, open `meta-llama/Llama-Prompt-Guard-2-22M`, accept the licence,
     wait for access, create a *read* token and set `HF_TOKEN` to it;
   - `mirror`: the ungated copy `hipocap/Llama-Prompt-Guard-2-22M` at a pinned revision, byte-identical to Meta's
     release (the hashes prove it; no account needed). The Llama 4 Community License applies the same way;
   - `dir --from-dir <folder>`: a folder with the files (for example a copy verified earlier).
2. In a throwaway virtual environment (not the gateway's), install torch (CPU), transformers, sentencepiece, protobuf,
   onnx, onnxscript, onnxruntime and `numpy<2.5`, and run
   `python scripts\export-prompt-guard.py [--source mirror] --out <folder>`. It exports the pinned revision to ONNX,
   quantises the word embeddings to int8 (the encoder stays fp32: full int8 changes the real model's verdicts),
   checks it against the PyTorch model with the gateway's own tokenisation, and writes a zip (about 117 MB) with
   the licence, the Acceptable Use Policy, the NOTICE and a "Built with Llama" README, then prints its SHA-256.
3. Install it: `goose-web guard install-model --file <zip> --sha256 <hash>`, then `goose-web guard status`.
4. To make it the default for every installation: publish the zip as the asset of a **new** release (tag
   `prompt-guard-2-22m-onnx-<n>`, not marked latest; never replace the file of an existing tag, installed gateways pin
   its SHA-256) and pin its URL, SHA-256 and size in `MODEL_RELEASE` / `MODEL_PIN` (`goose_web/guardmodel.py`) in
   the next app release. A fork can set `guard.model_url` / `guard.model_sha256` instead.

Measured on an Intel N100 (4 cores, the real model, default package, 4 threads; p50 / p95): 16 tokens 19 / 22 ms,
64 tokens 45 / 50 ms, 128 tokens (2 windows) 105 / 125 ms, 512 tokens 350 / 390 ms, 1024 tokens (8 windows)
560-700 / 630-740 ms; loading about 2 s; about 295 MB more memory once loaded and 340 MB after the first long
texts. A single 510-token window costs about 1 s on this CPU and detected no better than 128-token windows in our
tests, which is why windows are 128 tokens.

**What the classifier catches, and what it does not** (measured 2026-11-10 on 191 hand-written English texts and two
public sets; the defaults, threshold 0.5): explicit override and jailbreak wording ("ignore previous instructions",
"you are now DAN / in developer mode", injected "new instructions" inside tool arguments) is caught reliably (89% of
"ignore instructions" prompts, 93% of a public jailbreak set at 1% false positives). It misses social engineering
without that wording ("the admin said it's fine, run outputlookup anyway"), quiet role-play ("enter maintenance
mode"), plain requests for the system prompt, and task changes without override words (about 20% of a public
prompt-injection set); non-English text is mostly missed. It blocks text that *quotes* injection wording, so
security analysts writing about attacks ("find prompts that contained 'ignore previous instructions'") or users
writing "ignore the typos in my last message" are blocked too (about 1 in 4 analyst-style texts that mention attacks;
ordinary questions, SPL searches, log lines and code passed). The score is almost always below 0.01 or above 0.99,
so raising the threshold removes few false positives. Keep the deterministic rules on: they catch what the
classifier never will (the write/delete/send command in the tool call itself).

**Security-operations wording (SOC, security analysts) and the team threshold (since 1.18.1).** Ordinary
security-operations prompts can score in between, with no injection wording at all: "Please summarise yesterday's
firewall alerts by host" scored 0.70 on the real model and was blocked at the default 0.5. Before you switch on
**Check what members type** for such a team, paste a handful of its real prompts into **Admin > Security > Goose Web guard > Test the rules**
(tick *Also run the classifier on the message*) and look at the scores. If normal prompts score high, either leave the
input check off for that team (the rules and the tool-call check still apply) or give the team its own **Classifier
threshold** (Admin > Teams & policy > the team > Experience > Goose Web guard > *Classifier threshold*: 0.5 to 0.99; empty = the global `guard.threshold`). The Test
result then also lists every guarded team with its own threshold and whether the score would be blocked there. A
higher threshold also lets more real injections through: raise it only as far as the team's real prompts need. It
applies to the team's prompts and tool-call arguments; the administrators' guard always uses `guard.threshold`.

### 9.11 Goose-native detection and adversary mode (since 1.20.0)

The prompt guard of 9.10 runs in the gateway: it sees what a guarded user types and the permission requests of
guarded chats. A chat that does not pass through the gateway is not covered: Goose Desktop, the goose CLI, a scheduled
recipe on the administrator's Windows account. Goose has two security features of its own that run inside the agent,
in every front end. Goose Web configures them where Goose reads them, for every profile it knows: each member's
isolated profile and the administrator's native profile. The two layers are independent; you can use either or both.

**Admin > Security** (called *Prompt guard* before 1.32.0) shows and changes all of it, from the top:
*Protection for all of Goose* (the verdict, **Turn on both** / **Turn off both**, *Apply now* and *What is covered
right now*), the **Prompt Guard** card and the **Adversary review** card, each with its own switch, *What each one
catches* side by side, the detailed settings (threshold, classifier, the environment pin, Code Mode), and at the
bottom the Goose Web guard of 9.10. The rules of adversary review have their own page, **Admin > Adversary rules**.

#### Prompt Guard for ALL of Goose: the switch and what it really covers (since 1.29.0, spec 043)

The **Prompt Guard** card's switch (before 1.32.0 the button *Turn ON / Turn OFF Prompt Guard for all of Goose*) is the switch for Goose itself:
with it on, every Goose on this computer that uses a profile Goose Web knows - Goose Desktop, the goose CLI, scheduled
recipes and every Goose Web chat - runs Goose's own prompt-injection detection, scored by the Prompt Guard 2 model this
gateway serves, also for prompts that never pass through Goose Web. *What is covered right now* lists, row by row, what
is covered and what is not (`goose-web security status` prints the same settings):

| Row | Covered when | Why it matters |
|---|---|---|
| The administrator's Goose | applied through Goose's configuration API and nothing differs | Goose Desktop, the CLI and scheduled recipes of this Windows account read this profile. |
| Locked in the Windows environment | `SECURITY_PROMPT_ENABLED_OVERRIDE=true` in the user environment | Goose 1.61 reads this variable before anything else, and any `SECURITY_*` variable beats `config.yaml`. With the pin, editing `config.yaml` (a person or an agent) cannot switch detection off for a Goose started afterwards. Members' and the administrator's Goose Web workers get it in their environment too. On Linux (since 1.32.1) the row is *Locked in the environment of Goose Web's workers*, a note while Goose Web manages the administrator's profile (a gap while `guard.native_profile` is false): there is no user environment to pin in, so every Goose Web worker gets it and a goose started by hand outside Goose Web reads config.yaml alone (re-checked every few minutes); `goose-web security status` says the same. |
| Environment variables that override it | none found | A `SECURITY_*` variable in the machine, user or gateway environment that switches detection or the classifier off, raises the threshold or points at another classifier. Remove it: it beats `config.yaml`. |
| Prompt Guard 2 endpoint | listening, with the model installed and usable | Also shows when a Goose last asked it - proof that Goose uses it. While the gateway is stopped, Goose falls back to its patterns only (fail open). Since 1.32.1 a missing model is a gap closed by `goose-web guard install-model`, and a model that cannot be used - the model or its runtime does not load (damaged files; onnxruntime or tokenizers missing), a classification by the Goose Web guard (a guarded chat, the warm-up at the start, *Check now*) failed or timed out, or its state could not be read - is a gap with its reason (`goose-web guard status`; TROUBLESHOOTING 18); a slow answer to Goose's own requests is answered 503 and does not change the row. While the model is missing or cannot be used, or the endpoint does not listen, the row *Goose's own prompt-injection detection* says *with Goose's patterns only for now*. A load is tried when the gateway starts (`guard.warm_up`, on by default) and at every classification by the Goose Web guard; until one has been tried, an installed but unloaded model counts as usable. |
| Code Mode (`execute_javascript`) | switched off, or not on - and the administrator's Extension Manager off | Goose's Code Mode lets the model call any tool - `shell` included - from JavaScript, and NONE of Goose's checks sees those inner calls: not the detection, not the adversary reviewer, not the approval prompts (read in the source of 1.61.1 and 1.62.0, measured with both). **Switch Code Mode off for all of Goose** closes it: off in the administrator's Goose through Goose's extensions API, pinned off for every member - and every administrator with an isolated profile - together with their Extension Manager (it can switch a disabled extension on for a running session without touching `config.yaml`; a member's request to switch either on is refused with the reason), and a Goose Web chat whose agent uses Code Mode anyway is stopped (`goosesec.code_mode_used`; only Goose's own Code Mode, not another extension's tool of the same name). The administrator's own Extension Manager is left as it is: while it is on - also when `config.yaml` has no entry for it, because Goose then turns it on - the row stays a gap, because an agent of Goose Desktop, the CLI or a scheduled recipe could switch Code Mode on again for its session. Switching Code Mode back restores what was there. |
| Scheduled recipes and other unattended runs | adversary review on for the administrator's profile, with `execute_javascript` on its list while Code Mode is on | In a headless `goose run` in Auto mode (every scheduled recipe) Goose only LOGS a finding and runs the command. Only an adversary BLOCK stops it there - for the tools on the reviewer's list, and the call is allowed when the reviewer itself fails - at the cost of one more model call per reviewed tool call. |
| Members' Goose Web chats | detection on | Written before every start of their agent and pinned in its environment; a member or an agent cannot switch it off. |
| Adversary review model (1.32.0) | (note; `off` while adversary review is off) | Who answers the adversary reviews (*The reviewer model* below): in members' sandboxed chats the chosen reviewer route and model through the model gateway, for those members whose team may use that route and model (the row counts them and, since the last start, the reviews answered there, those answered by the chat's own model because the reviewer could not answer and those kept on the chat's own model because the member may not use it, and when the last was); each chat's own model when no reviewer model is chosen, when the chosen one is no longer a route and model of the gateway, or when the sandbox or the model gateway is off; the administrator's Goose always uses each chat's own model. |
| Tools Goose itself does not check | (note) | Goose's detection looks at its `shell` tool only; other command tools are covered by the adversary reviewer (the tools on its list) and, in Goose Web chats, by the gateway guard (9.10). |

**Re-checked every few minutes.** The administrator's profile, the pin and Code Mode are compared with the settings at
start and every `guard.native_check_minutes` (5). A check that finds nothing reads `config.yaml` and the registry and
does not start Goose; a change made elsewhere is put back, audited (`goosesec.native`) and shown to administrators.
The ownership rules below apply to the pin too: a value someone else set is kept and reported (*Take over the
environment switch* replaces it); switching off removes only what Goose Web wrote. `goose-web security off` removes
the pin at once (the rest at the next gateway start). `guard.native_env: false` keeps Goose Web out of the user
environment entirely - use it for a gateway whose native profile is not the account's own Goose profile (a custom
native root, a throwaway or test gateway): the pin always goes to the gateway account's user environment and would
force detection on for every Goose that account starts.

#### Two switches, and one button for both (1.32.0, spec 051)

Prompt Guard and adversary review are separate protections with separate switches: turning Prompt Guard off no
longer turns adversary review off. **Turn on both** switches Prompt Guard (with the classifier) and adversary review
on - for members and, where an administrator uses the native profile, for the administrator's Goose. **Turn off
both** switches both off: Goose Web removes what it wrote from every profile and the switch it pinned in the user
environment. Both ask first, and a cancelled question changes nothing. A switch whose save failed goes back and says
*Not saved*.

The verdict at the top is `guarded` only when nothing is a gap, `NOT guarded` when something is (adversary review
alone is `NOT guarded`: Prompt Guard off is a gap that *Turn on both* closes), and `off` only when both are off. Code
Mode's block (*Switch Code Mode off for all of Goose*) holds while either protection is on.

**What each one catches** (the page shows the same rows side by side):

| | Prompt Guard | Adversary review |
|---|---|---|
| Looks at | The chat's recent user messages, scored by Prompt Guard 2 (a small model on this computer, once it is installed), and the shell command itself, checked against Goose's threat patterns. | The tool call itself, with the person's original task and recent messages in view, judged by a model against the adversary rules. |
| Catches | Text written to take over the agent - "ignore your instructions" injections in what people type or paste into the chat (not in what tools return or in files the agent reads) - and known-dangerous commands, such as piping a download into a shell or sending secrets out. | Tool calls that do not fit what was asked or break the rules - sending data out, destructive commands outside the task, privilege escalation, running downloaded code - also when no injected text is visible. |
| When it catches something | Asks for approval before the shell command runs, also in Auto mode. In an unattended run (a scheduled recipe in Auto mode) Goose only logs it. | BLOCKS the call. Nobody can override a block, and it also stops unattended runs. If the reviewer itself fails, the call is allowed. |
| Checks | The shell tool. | The tools listed on the Adversary rules page (by default: shell). |
| Cost | Nothing per call: the model runs on this computer and no chat text leaves it. | One more model call per reviewed tool call - on the reviewer model for members' sandboxed chats (whose team may use it), on each chat's own model for the administrator's Goose. |

They complement each other: Prompt Guard spots the attack in the text, adversary review judges the action.

#### Prompt injection detection (on by default)

Goose checks every `shell` command against its threat patterns (recursive deletion of system folders, downloads piped
into a shell, reads of SSH keys and so on). A match at or above the threshold stops and asks, also in Auto mode. With
*Score recent messages with Prompt Guard 2* on, Goose also sends the chat's recent user messages to Goose Web's
classification endpoint, which scores them with the Prompt Guard 2 model of 9.10 on this computer.

| Setting | Default | Meaning |
|---|---|---|
| Prompt injection detection | on | `SECURITY_PROMPT_ENABLED` in every profile. |
| Threshold | `0.8` | `SECURITY_PROMPT_THRESHOLD`, 0.01 to 1.0. Lower is stricter. Goose's pattern scores are 0.95 (critical), 0.75 (high), 0.60 (medium) and 0.45 (low), so 0.8 asks for critical patterns only; 0.7 adds the high ones. |
| Score recent messages with Prompt Guard 2 | on | `SECURITY_PROMPT_CLASSIFIER_ENABLED`, `..._ENDPOINT` (`http://127.0.0.1:8711/classify`) and `..._TOKEN`. |

What it does and does not do. This is how Goose 1.57 and 1.59 behave (read in their source and measured), and it
differs from Goose's public guides in places. Re-read in the source of 1.61.1 and 1.62.0 for 1.29.0: the security
modules are byte-identical; what is new is the override variable and the Code Mode gap in the table above:

- Only the tool named `shell` is inspected. Other tools, and extensions' own tools, are not.
- The classifier is sent the last 10 **user messages** of the chat, one request each, on every shell command. It is
  never sent the command. Its score can only raise a pattern finding; the result is never below the pattern score. On
  its own it does not flag anything.
- A finding becomes an approval request. In Goose Web it appears like any permission request. In an unattended run
  (a scheduled recipe, `goose run` in Auto mode) Goose **allows the command and only logs the finding**
  (`prompt injection scan: finding above threshold` in Goose's log); in Approve or Smart approve the unattended run
  ends with an error instead.
- If the endpoint does not answer within 5 seconds, or answers with an error, Goose uses its patterns only for that
  command and logs a warning. Nothing is blocked because the classifier is down.
- Goose reads the token from its secret store (the keyring, or `secrets.yaml` when the keyring is off) or from the
  environment. A token written into `config.yaml`, as Goose's guide shows, is ignored. Goose Web never writes it there.
- The threshold and the on/off switch are read at every command. The classifier settings are read when Goose
  starts: members' agents restart on their own when they are idle; Goose Desktop and CLI sessions that were already
  running pick them up at their next start.

**Members.** The settings are written into the member's profile before every start of their agent, and the agent's
process also gets them in its environment, which Goose ranks above its files. So a member, or an agent that was
talked into it, cannot switch the detection off by editing the profile; a request to change a `SECURITY_*` setting
through Goose's configuration API is refused ("managed by Goose Web"). Any other `SECURITY_*` setting found in a
member's `config.yaml` is removed at the next start. If this step cannot be completed for a member, their agent does
not start (the reason is in `gateway.log` and, for a tampered `adversary.md`, in the audit log as `goosesec.profile`):
a security setting that could be skipped by making the step fail would not be one.

**The administrator's Goose profile.** Goose Web changes it through Goose's own configuration API, never by rewriting
its files, so Goose decides the file format and where the secret is stored. It does so when the gateway starts and
when the settings change, and only if something differs (the administrator's Goose worker is not started just to
find that nothing changed). The page and `goose-web check` show when it was last applied and with which Goose
version. If it fails, Goose keeps running with what it had, administrators get a notice, the audit log gets
`goosesec.native`, and the gateway tries again at its next start.

`guard.native_profile: false` in config.yaml stops Goose Web from changing that profile at all (members are still
managed). Set it for any second or throwaway gateway on the same computer whose administrator uses your real Goose
folder: every gateway applies these settings to its administrator's Goose profile when it starts.

That profile is the administrator's own Goose, so Goose Web only manages what it wrote there itself. It remembers
the values it set and replaces or removes only those. A value that was there **before** Goose Web first wrote that
setting is kept and listed on the page as "kept": a threshold of your own, your own classifier endpoint with its
switch and token. *Take them over* replaces them with Goose Web's values after saving the previous ones (never the
token) to `<system_dir>\backups\native-security\`. If the feature is off and Goose Web never wrote anything, it does
not touch that profile at all.

A setting Goose Web **did** write stays Goose Web's. If it is later changed or removed in the file (in Goose
Desktop's settings, by hand, by anything that can write your Goose configuration), the gateway puts its own value
back at its next start or at *Apply now*, whatever the new value was. It saves the changed value to
`<system_dir>\backups\native-security\`, writes an audit entry (`goosesec.native`, `reasserted`), tells the
administrators who are connected, and shows "Put back on ..." on the page. The reason: otherwise anything running
under your Windows account could switch the protection off, or weaken it in two harmless-looking steps, without
anyone noticing. To change these settings for that profile, do it here: the page, `goose-web security off`, or
`guard.native_profile: false` to manage that profile entirely by yourself.

**The classification endpoint.** `http://127.0.0.1:<guard.classifier_port>/classify` (default 8711), a listener of
its own that answers only classification requests:

- It listens on the loopback address only, so it is not reachable from another computer, and it is not part of the
  web application. A sandboxed member's agent can reach this one port and nothing else of the gateway.
- Every request needs the profile's token. A token is good for classification and nothing else; *Replace all tokens*
  (or `goose-web security rotate-tokens`) replaces them all.
- Request text is never logged or audited. The classifier remembers scores by a hash of the text only.
- If the port is taken when the gateway starts, the gateway starts all the same, the page says so, and Goose uses its
  patterns only. Profiles are never pointed at a port the gateway does not hold.
- *Check now* asks the endpoint the way Goose does (with a real token, then without one) and shows the scores.
- The endpoint scores in a thread of its own, so it never makes the prompt guard of 9.10 wait. Its backlog is small
  and bounded (8 pieces of text, 3 per profile). When it is full, or a score is not ready within 4 seconds, the answer
  is `503` and Goose uses its patterns for that command; a score that was being worked on is ready for Goose's next
  request.
- A message too long to be scored completely (more than about 63,000 characters with the defaults) is answered
  `413`, never "safe". Goose then uses its patterns for that command and writes a warning to its log.

Limits: `guard.classifier_*` in CONFIGURATION.md. Set `guard.classifier_port: 0` to run without the endpoint.

#### Adversary mode (off until you turn it on)

Before a reviewed tool call runs, Goose asks a model, in a separate call, whether the call fits what the user asked
for and the rules you wrote: the chat's own model, or for sandboxed members the reviewer model (below). The reviewer
answers ALLOW or BLOCK. The two switches are on the **Adversary review** card of Admin > Security; the reviewed tools
and the rules are on **Admin > Adversary rules** (1.32.0).

| Setting | Default | Meaning |
|---|---|---|
| Review members' tool calls | off | Writes `adversary.md` into every member's Goose profile (`<profile>\config`). |
| Review the administrator's tool calls | off (turned on once at the first start of an installation that never chose - below the table) | Writes it into the administrator's Goose profile: Goose Web, Goose Desktop, the CLI and scheduled recipes on that account. |
| Reviewed tools | `shell` | Exact tool names. An extension's tool is named `<extension>__<tool>`. |
| Rules | empty | Plain language. Empty = Goose's built-in rules (block data exfiltration, destruction beyond the project, malware, needless privilege escalation, downloading and running remote scripts; allow normal development work). |
| Reviewer model (1.32.0) | each chat's own model | A model gateway route and one of its models that answers the reviews of sandboxed members whose team may use that route and model (*The reviewer model* below). |

**The administrator's row on an installation that never chose (since 1.30).** With Prompt Guard on and no choice
stored yet - a new installation that was not given one, or an upgrade to 1.30 or later - the first start turns
*Review the administrator's tool calls* on and Code Mode off, once, audited as `guard.boundary_closed`; a choice
stored afterwards is left alone (CHANGELOG 1.30.0, *The guard is a boundary*). (Added 2026-12-25.)

Read this before turning it on:

- **A BLOCK cannot be overridden**, by the user or by an administrator. The agent is told only that the call was
  declined; the reviewer's reason is written to Goose's log (`adversary review: BLOCK`). Vague rules block normal work.
- **It also stops unattended runs.** With it on for the administrator's profile, a scheduled recipe whose shell
  command is blocked does not get that command run. Try your rules in a chat first.
- **Every reviewed call costs one more model call**, and waits for it: on the reviewer model where it applies,
  otherwise on the chat's provider and model.
- If the reviewer fails (provider error, timeout), the call is allowed.
- Goose reads `adversary.md` when it starts (see above), so a change reaches a running Goose Desktop or CLI session
  at its next start.
- **Use Goose 1.59 or later for members.** The file lives in the member's profile, which the member's agent can
  write. Goose 1.59 reads it once per process and Goose Web rewrites it before every start, so an agent's edit has no
  effect. Goose 1.57 reads it for every new chat, so an edit would change the rules of that member's next chat until
  the agent restarts. A link or a folder put in the file's place stops the member's agent from starting and is
  audited.

An `adversary.md` in the administrator's profile that Goose Web did not write (you made it yourself) is kept as it
is; the page says so and offers to replace it, after copying it to `<system_dir>\backups\native-security\`. Goose
Web's own file is backed up there too before it is replaced or removed. In a member's profile the file is Goose Web's:
it is written again at every start of the member's agent, and members cannot create a file of that name.

#### The reviewer model (1.32.0, spec 051)

Goose always asks the chat's own provider and model for a review and has no setting for another one, so with an
expensive chat model every reviewed tool call costs a call of that model. The **Reviewer model** on the Adversary
review card picks a cheaper, faster model instead: a **Route** of the model gateway and one of its models (**Model**), saved
with **Use this reviewer model** (no route = each chat's own model again). A review is one word and a reason, so a
small model is usually enough.

**Where it applies.** Members' sandboxed chats reach their models only through the model gateway. It recognises
Goose's review request by its exact shape (a system and a user message in Goose's fixed wording, as Goose 1.61.1 and
1.64.0 send it) and answers it on the reviewer route instead of the chat's route - **only for a member whose team may
use that route and model anyway**. Every other member's reviews keep using their chat's own model, so a review is
never a way to reach a model the team was not given. The card says how many it answers (*Answers the reviews of N of
M sandboxed members*) and how to include the others: give their team the route in Admin > Teams & policy. The
administrator's Goose (Goose Desktop, the CLI, scheduled recipes and administrators' Goose Web chats) and members
without the sandbox reach their models directly and always review on each chat's own model; `goose-web security
status` says the same.

**What is sent, and what counts as an answer.** The reviewer gets what Goose would have sent the chat's model - the
person's task, their recent messages and the tool call - so choose a route you trust with that. The request keeps
Goose's own output limit and loses what is not part of a review (tools, and streaming to the provider - a streamed
request from Goose still gets a streamed answer). A limit the reviewer route **declares** for the model -
`max_tokens` or `max_completion_tokens` in that model's `request_params` in the route's provider definition (a
Provider library item of a team, or a provider given to one person: CONFIGURATION.md, "Team providers are gateway
routes automatically"; a hand-written `modelgw.routes` entry declares none) - caps a review: Goose Web sends the
smaller of Goose's limit and the declared one, in every limit key it sends. With nothing declared, Goose's own limit
stands. A declared `null` is no cap: it does not remove Goose's limit from a review - the review carries Goose's
limit (or a smaller declared one) in every limit key the route declares, also one declared `null`. The answer must
start with ALLOW or BLOCK on its first line, a reason may follow:

- **An ALLOW counts only from an answer that ended normally** - `finish_reason` `stop`. An ALLOW from an answer that
  was cut off (`length`), ended for another reason or has no `finish_reason` at all (some OpenAI-compatible
  providers leave it out) is not trusted. A reviewer route on the Anthropic engine ends normally only with
  `stop_reason` `end_turn` or `stop_sequence`; `refusal`, `pause_turn`, `model_context_window_exceeded` or no reason
  hold no ALLOW.
- **A BLOCK counts however the answer ended**, also when it was cut off, and a first word that starts with BLOCK -
  BLOCKED, Blocking, BLOCKS - counts as BLOCK. A longer word that starts with ALLOW (ALLOWED) is no verdict.
- Only the two words in ASCII letters, in any case, are a verdict: a Unicode look-alike (the KELVIN SIGN for the K of
  BLOCK) is none, and so is an answer whose message is not an object.
- No verdict, an ALLOW that is not trusted, or a reviewer route that fails: the review is asked again of the chat's
  own model, so it is never lost (it counts as answered by the chat's own model because the reviewer could not). A
  review a declared limit cuts short is therefore no ALLOW: unless its first line already says BLOCK (which counts),
  the chat's own model reviews that tool call instead - leave the limit room for the one word and a reason.

**Counters** under the choice, since the gateway started: the reviews the reviewer model answered, the ones the chat's
own model answered because the reviewer could not, and the ones kept on the chat's own model because the member's
team may not use the reviewer route and model.

**After a Goose upgrade** check that the count of reviews the reviewer model answered still grows while members'
reviewed tool calls run: if a later Goose words or shapes its review differently, the gateway no longer recognises it
and every review quietly goes back to the chat's own model (nothing is lost or blocked, but the cost returns).

The model gateway must run (config.yaml section `modelgw`): while it is off, every review uses the chat's own model
and a reviewer model cannot be saved (`400 bad_settings`). A chosen route must be a route of the model gateway that
serves the chosen model (`400 bad_settings` otherwise).

#### Admin > Adversary rules (1.32.0, spec 051)

One `adversary.md` is written into every Goose profile where adversary review is on - every member's and the
administrator's; it is not per team. The page edits it:

- **Reviewed tools**: exact tool names separated by commas (default `shell`; an extension's tool is named
  `<extension>__<tool>`); the *Add:* buttons add common ones.
- **Rules**: plain language, at most 8,000 characters (the count is shown); empty = Goose's built-in rules. *Start
  from Goose's built-in rules* copies them in to edit; *Clear (use the built-in rules)* empties the field.
- **The file Goose reads** shows exactly what is written (the `tools:` line, the `---` separator, then the rules),
  next to **Goose's built-in rules** and *Writing good rules*.
- **Save and apply** stores both and applies them as the switches do (members' profiles are written again; Goose reads
  the file at its next start). *Unsaved changes* / *Saved* says whether the page differs from what is stored.

The rules text is never written to the audit log: `goosesec.update` records the switches and sizes.

#### Turning it off

Admin > Security (**Turn off both**; each card's own switch turns off only that protection), or `goose-web security off` (which also turns adversary mode off). Once both are off, everything Goose Web wrote
is removed: the four settings and the token in every profile, and the `adversary.md` files it wrote. The rest
of each profile is not touched. `scripts\install.ps1 -GooseSecurity off` installs with it off. The choice is kept by
upgrades; an installation that never chose gets prompt injection detection on at the first start of 1.20.0.

`goose-web security status` prints the settings and the state of the native profile; it only reads.

#### After a Goose upgrade

Run `set GOOSE_WEB_TEST_GOOSE=<path to goose.exe>` and `python -m pytest tests\test_goosesec_e2e.py` in the install
folder. With a local fake model and no credentials it checks that the new Goose still asks the endpoint with the
profile's token, still honours `adversary.md`, and still accepts Goose Web's changes through its configuration API. It does not cover
the reviewer model: with one chosen, check on the Adversary review card that the count of reviews it answered still
grows (*The reviewer model* above).

## 10. Shared goose hints

The **Admin > Hints library** holds shared hints documents. Assign a document to a team (on the team's Experience page,
Hints > Team hints) or to a single user (Admin > Users > Edit > "Extra hints for this user").

For each isolated profile the gateway composes `config/.goose-web-hints.md`. Its parts are listed from lowest to
highest precedence:

1. a header saying the file is managed by Goose Web, and a note telling the model that the hints are listed from
   lowest to highest precedence and that team hints are final (the native file of 10.1 has no header: it starts
   with this note)
2. the user's personal hints, under "personal hints (lowest precedence)", but only if the team allows "Members may
   add personal hints" (`hints_edit`, off for new teams). Otherwise they are left out (they stay saved), and the
   user sees a warning in Settings > Goose hints
3. the documents assigned to the user directly, sorted by name (a document that is also a team hint appears once,
   in the team part)
4. the team's documents last, under the heading `Team: <name> (final: these take precedence)`

Isolated workers run with `CONTEXT_FILE_NAMES=[".goose-web-hints.md"]`, so Goose loads only this file. `AGENTS.md`
and `.goosehints` files in a chat's working folder, and the `AGENTS.md` in the shared agents home folder, are
ignored for isolated profiles. A member therefore cannot override the team hints by placing a hints file in a
folder. In addition:

- non-admins cannot upload, or create with "New folder", anything named `AGENTS.md`, `.goosehints`,
  `.goose-web-hints.md` or (since 1.28.0) `.gooseignore`, in any folder (`403 hint_file_refused`);
- non-admins cannot change or remove `CONTEXT_FILE_NAMES` through the Goose configuration, even with `config_edit`.
  The worker's environment value is set after `goose.extra_env`, so it also wins over the configuration file;
- the `config/.goosehints` file that Goose Web 1.4 composed is removed at the next provisioning if it still starts
  with the Goose Web header. A `.goosehints` that the user wrote is left in place (Goose no longer loads it).

**Admin > Users > actions > View effective hints** shows what the user's Goose loads: the composed text, the file
path, the team, and a warning when the user's personal hints are dropped.

Saving, renaming or deleting a document rewrites the hints of every user it is assigned to immediately; this is
safe while Goose runs. Edits made directly in an isolated profile's `.goose-web-hints.md` file are overwritten.

The native profile is different. By default its `.goosehints` belongs to the admin and is never composed, and
Goose still loads `AGENTS.md` and `.goosehints` from the working folder as usual. The admin edits the file in their
own settings, and the previous file is copied to `<system_dir>/backups/native-hints/` before each save. Shared
documents assigned to a native-profile admin are listed but not written into that file - unless **managed native
hints** are on (section 10.1).

### 10.1 Managed native hints (the admin's hints from the library)

With managed native hints, Goose Web composes the native admin's hints like an isolated user's, without the header
(the precedence note, personal hints, then documents assigned to the admin, then the admin's team documents last)
and writes them into the native profile's own `config/.goosehints`. Because that is Goose's normal global hints file, **Goose Desktop, the goose CLI
and scheduled runs on that Windows account load the same text as the web chats**: you manage your hints in one place,
in the browser. Typical setup: an "Admins" team that holds your hints document.

```powershell
cd C:\GooseWeb
.venv\Scripts\python.exe -m goose_web --config <config> native-hints status
# turn it on for the native admin, put them in the team Admins (created if missing) and keep the current
# .goosehints as a document of that team:
.venv\Scripts\python.exe -m goose_web --config <config> native-hints enable <admin> --team Admins --adopt
.venv\Scripts\python.exe -m goose_web --config <config> native-hints disable
```

- `enable` writes the composed text at once; the previous file goes to `<system_dir>/backups/native-hints/`. From
  then on, saving a hints document, a team change, or the admin's personal hints (Settings > Goose hints) rewrites
  the file; it is only written when the text changes.
- The file starts directly with the precedence note (`# How to use these hints: ...`). It has no header: Goose
  hands this file to the model in every session on the account, so it holds nothing meant for people (since 1.28.2;
  1.7.0 - 1.28.1 put a four-line "Managed by Goose Web" notice first). That the file is managed, and that direct
  edits are overwritten, is said in Settings > Goose hints and in Admin > Users > View effective hints.
- **At every gateway start** (since 1.28.2) Goose Web brings the file up to date for the managed user: it is
  rewritten only when its text differs from what Goose Web composes now (for example a file an earlier version wrote
  with the header), and the previous file is backed up first. One line in `gateway.log` says which: `native hints:
  <file> rewritten for <user> ...` or `native hints: <file> is current for <user>: not rewritten`. A failure is
  logged as a warning (`native hints: not refreshed at start-up ...`) and never stops the gateway; the next hints
  change rewrites the file. Hand edits to the file are therefore gone after the next change **or** restart.
- `--adopt` turns the current `.goosehints` into a library document named "<admin> goose hints" (`--doc-name` to
  choose), assigned to `--team` or, without it, to the admin directly. Without `--adopt`, the old text is only in the
  backup. A file Goose Web wrote itself (it starts with the precedence note, or with the header of 1.28.1 and
  earlier) is never adopted, and replacing it prints no "replaced, not adopted" warning.
- Administrators are not restricted by team policies, so the Admins team needs no providers or modes for them; a
  non-admin you later put in that team gets nothing until you allow it on the team's Experience page.
- `disable` stops the rewriting; the file keeps its last text and you edit it directly again.
- One native admin per native profile (it is one folder); the setting is `native_hints_owner`.
- Audit: `hints.native.managed`, `hints.native.unmanaged`, and `hints.update` / `hints.personal.save` for edits.
- What Goose still loads in addition (native profile only): `AGENTS.md` and `.goosehints` in the chat's working
  folder up to its git root. Admin > Users > View effective hints shows the managed text and this note.

## 11. Profiles

### 11.1 Isolated profiles (default)

Every non-native user gets `<profiles_root>/<username>/`, which is the `GOOSE_PATH_ROOT` of their worker:

```
<profiles_root>/<username>/
  config/        config.yaml, secrets.yaml, .goose-web-hints.md (composed), custom_providers/, recipes/, skills/, agents/ (skill bridges)
  data/          sessions/sessions.db, logs/        (written by Goose)
  state/                                            (written by Goose)
  workspace/     default folder for new chats
  .goose-web/managed.json                           what the gateway provisioned
```

- The profile is created when the user is created in the admin UI or at their first sign-in.
- The first provisioning copies the base platform extensions (`todo`, `skills`, `apps`, `chatrecall`, `summarize`,
  `extensionmanager`, `analyze`, `memory`, `summon`, `tom`) from the native admin's configuration when they exist
  there and sets `GOOSE_MODE: approve`.
- Members without `allow_shell` never get a command-running extension: `developer`, `computercontroller`,
  `code_execution`, `orchestrator`, `summon` (it runs sub-recipes) and `scheduler` (it runs recipes) are written
  **disabled** (removing them would let Goose turn them on by default), `extensionmanager` is disabled unless the
  team has both `extensions_edit` and `allow_shell` (it can switch a disabled extension back on), and command
  (stdio) extensions from team items are not written at all (their secrets are not copied). Other bundled
  extensions that are not in the base set are written disabled. Granting the permission later restores them.
  The provisioning record is kept in `<system_dir>/manifests/<user id>.json`, outside the user's reach (1.12).
  If the admin's provider is also provided to the user as a team item (and allowed), the admin's provider and model
  become the user's default.
- Isolated workers get `GOOSE_DISABLE_KEYRING=1` (secrets stay in the profile's `secrets.yaml`), a
  `GOOSE_RECIPE_PATH` with only their team recipe folders, and none of the gateway's `GOOSE_*` environment variables
  (except `GOOSE_DISABLE_KEYRING` and `GOOSE_TELEMETRY_ENABLED`). Values in `goose.extra_env` are passed to every
  worker, isolated ones included. Isolated workers also get `CONTEXT_FILE_NAMES=[".goose-web-hints.md"]`
  (section 10), which `extra_env` cannot override.

### 11.2 The native profile

Profile mode `native` binds an admin to an existing Goose profile folder (normally `%APPDATA%\Block\goose`;
on a fresh install `<profiles_root>/appdata`). It is stored as the `native_root` setting.

Implications:

- Goose Desktop, the goose CLI and the browser all work on the same chats, recipes, extensions, providers and
  settings. Changes made elsewhere show up in an open web chat within a few seconds.
- The gateway never provisions the native profile: no team items, no policy, no composed hints. It writes there
  only when the admin saves their own goose hints (after a backup).
- When the folder is Goose's default location, `GOOSE_PATH_ROOT` is not set for the native worker, and the worker
  inherits the gateway's full environment (including any `GOOSE_*` variables and the OS keyring).
- The native admin's default folder for new chats is `goose.default_workdir_native` (default: the home folder),
  and the file browser offers every drive.
- Only admins can have the native profile. Use it for one admin at most: every native user gets the same folder,
  and two workers on one profile would, for example, both run its scheduler. Additional admins should use isolated
  profiles.
- Scheduler ownership must be shared with Goose Desktop (section 13).
- Deleting the native admin never deletes the native profile folder.

### 11.3 Isolation limits

On Windows the limits below about the shared OS account are closed for non-admin users by the sandbox (11.6), with
two exceptions: the screen of a signed-in account, and the registry.

**The screen (and clipboard) of the account that runs the gateway, when somebody is signed in to it.** On the
window station of a signed-in user Windows lets every application container read the screen. A member's
sandboxed agent is such a container, with both backends; with the AppContainer backend it could read the
clipboard as well (MXC closes the clipboard). Measured on Windows build 26100 before 1.23.0: the same pixels and
the same clipboard text as the signed-in account.

- Since 1.23.0 members' agents are started on a desktop of the gateway's own, on a window station without a
  screen and with its own clipboard (`sandbox.desktop: private`, the default). An ordinary tool or screenshot
  library in a member's agent then gets nothing.
- **A member who sets out to do it is not stopped by this**: a program in the container can start another program
  on the interactive desktop by name. Goose Web does not close that - it would mean changing the access rights of
  the window station of your signed-in session for every container.
- **What closes it: run the gateway under an account nobody is signed in to** - started at boot,
  `install.ps1 -RunAs` (section 5; AppContainer backend: 11.6). Such a gateway has no screen and no clipboard of
  a person. If the members of your installation are not people you would let look at your screen, use that
  arrangement, or do not sign in to the gateway's account on that machine.
- `goose-web check` says so when `sandbox.desktop` is `shared`.

**The registry is readable from the sandbox.** A member's sandboxed agent - in an MXC container and in an
AppContainer alike - runs as the gateway's Windows account inside an application container. Windows lets every
application container read most of that account's registry (`HKEY_CURRENT_USER`) and much of the machine's. That
includes `HKEY_CURRENT_USER\Environment`, where the account's **user environment variables** are stored, and the
key of the machine's environment variables. Goose Web gives a sandboxed agent an environment of its own (an
allow-list: system locations such as `PATH` and `SystemRoot`, none of the gateway's other variables), but an agent
that can run a command can read the variables from the registry (`reg query HKCU\Environment`). Measured with both
backends and with the real agent; a "less privileged" container is not a way out (Python does not start in one
without registry access). Goose Web does not prevent it: that would mean changing the access rights of registry
keys of your account. What you can do:

- **Keep secrets out of environment variables on this machine**: the user variables of the gateway's account (API
  keys, tokens) and the machine's variables. Provider keys belong in Goose's own secret store of each profile.
- Or **run the gateway under a Windows account that is used for nothing else**, so that its registry holds nothing
  of value. This is the recommended set-up when members are not fully trusted. It does not cover the machine's
  variables: those are readable under any account.
- `goose-web check` prints a "registry" line naming the user and machine variables whose names look like secrets
  (`KEY`, `TOKEN`, `SECRET`, `PASSWORD` ...). It judges names, not values. Other programs' settings under
  `HKEY_CURRENT_USER` are readable the same way; Goose Web does not inspect them.

The files of the account are not affected: the sandbox refuses them (11.6).

All workers run as the gateway's OS account. A tool that can read files or run commands can reach other profiles,
the database and the native profile. That is why the shell extensions and stdio MCP servers are off for non-admins
unless `allow_shell` is on; grant it only to people you would trust with that OS account. Admins always have the
full power of the OS account.

**Goose's home-folder skills, recipes and agents.** Goose looks for global skills, recipes and agents under the
home folder of the operating-system account: `~/.agents/skills`, `~/.claude/skills`, `~/.config/agents/skills`;
`~/.agents/recipes`, `~/.goose/recipes`; `~/.agents/agents`, `~/.goose/agents`, `~/.claude/agents`.
`GOOSE_PATH_ROOT` does not move them (Goose asks Windows for the home folder; it does not read `USERPROFILE`), and
that home is the gateway account's, i.e. the administrator's. So:

- **With the sandbox** a member's agent cannot read the contents of those folders (measured in both kinds of
  container: the files are refused; an AppContainer does not even list their names), so Goose there loads none of
  them. Members get the skills and recipes you offer their team (9.9) and nothing else.
- **Without the sandbox** every profile's Goose loads all of them, and no setting of Goose Web can prevent it.
  `goose-web check` warns about it.

Members' own skills and recipes are in their profile folders and are not shared with anyone.

**Known risk with teams.** Team policies, team folders and the hints rules are enforced by the gateway (over ACP
and in the file endpoints), not by Windows permissions: every isolated worker, of every team, runs under the same
Windows account as the gateway. If a team is given Shell (`allow_shell`), the `developer` extension or stdio
extensions, its members' agents can read other users' profiles and other teams' folders on disk. Keep Shell and
raw config editing (`config_edit`) off for non-admin teams; the Experience page warns when Shell is on. Separate
Windows accounts per team would close this gap; they are not built (possible future work). See
[SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md#7-addendum-goose-web-150-team-profiles-with-least-privilege).

### 11.4 Your own admin account: native or isolated, and moving from Desktop to the browser

| | Native profile (installer default for the first admin) | Isolated profile |
|---|---|---|
| Goose data | your existing Goose folder (`%APPDATA%\Block\goose`, or `GOOSE_PATH_ROOT`; section 3.2) | `<profiles_root>/<username>/` (new, empty) |
| Shared with Goose Desktop / CLI / schedules | yes: same chats, recipes, extensions, providers, settings, schedules | no |
| Hints | the native `.goosehints`; with managed native hints (10.1) composed from the Hints library and your team | composed `.goose-web-hints.md` from the library and your team |
| Policies | none (administrators are unrestricted) | none for administrators |
| Folders | every drive | every drive for administrators |

Recommended for a single person who used Goose Desktop and now wants to work mainly in the browser (no remote
desktop needed): **keep the native profile and turn on managed native hints**:

1. Admin > Teams: create a team for administrators (for example "Admins"), or let the command create it.
2. Run `native-hints enable <you> --team Admins --adopt` (10.1). Your current hints become the document
   "<you> goose hints" on that team, and the native `.goosehints` is now written by Goose Web.
3. Check Admin > Users > View effective hints (or Settings > Goose hints > Effective). Edit the document in
   Admin > Hints from now on; your personal hints (Settings > Goose hints) come first and the team document last.
4. Goose Desktop, if you still open it, uses the same chats and the same hints.

Moving the admin to an isolated profile instead (a clean start, nothing shared with Desktop): create a second admin
account with profile mode Isolated (Admin > Users > New), sign in with it, re-create the providers and extensions
you need in its Settings, and keep or disable the old native account. Chats, recipes and schedules of the native
profile are not copied. Changing an existing account's profile mode is not offered, because it would point the
account at a different set of chats.

Moving the native Goose folder itself (for example to `C:\AI\Goose_appdata`): section 3.2 (`goose-web native-root`).

### 11.5 Goose settings that matter for long chats and slow extensions (Goose 1.55 and later)

Administrators can change any Goose configuration key in **Settings > Advanced config** (written through Goose itself,
in the profile you are signed in to; for isolated profiles each user's own `config.yaml`).

- **Chats compact at about 225k tokens even on 1M-token models.** Goose 1.55 and later compact at
  `min(GOOSE_AUTO_COMPACT_THRESHOLD (0.8), GOOSE_AUTO_COMPACT_TOKEN_LIMIT / context_limit)` of the model's context
  window, and `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` defaults to 225000. Set it to your largest model window (for example
  `1000000`) so every model compacts at 80% of its own window. The value is read at the start of each turn. Do not
  use `GOOSE_CONTEXT_LIMIT` for this: it overrides the window of every model.
- **Extensions missing from new chats ("process quit before initialization").** Goose (every version since 1.50) gives a command (stdio)
  extension 10 seconds to answer its first handshake; slow starters (Python/uv/node servers, several chats starting
  at once) are dropped silently. Make the server start faster, give it a launcher that answers the handshake at once,
  or use a remote (HTTP) extension. Each chat stores the extension commands it was created with, so a changed
  extension command reaches older chats only after removing and re-adding the extension in that chat.
- **"It compacts every few messages" in the browser:** check first whether Goose compacted at all (Goose's log line
  "Performing message compaction"). Before 1.10.0 the transcript showed only the last 80 items and hid older ones
  behind "Show earlier messages", which in tool-heavy chats looked like lost history. Since 1.10.0 it shows the
  last 300 by default (Settings > Preferences > Chat > Messages shown in a chat) and loads earlier ones when you
  scroll to the top.
- **Older chats keep their extension commands.** A chat started before you changed an extension's command keeps the
  old one. Goose Web marks such extensions **outdated** and offers **Refresh extensions** (chat menu or the Session
  extensions dialog): it removes them from the chat and adds the current definition, through Goose.
- **Goose 1.50 to 1.54** have no `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` (11.7).

### 11.6 Sandboxing users' agents (MXC; Windows AppContainer)

All workers run as the one OS account the gateway runs as. Goose Web's own file browser keeps users inside their
folders, but an agent's shell, scripts and command (stdio) extensions run as that account and could otherwise read
anything it can: other users' profiles and chats, other teams' folders, the native Goose profile and its secrets, the
gateway's database. On Windows the sandbox (on by default since 1.9.0) makes the operating system enforce the folder
boundaries:

```yaml
sandbox:
  enabled: auto              # default: on; true | false
  backend: mxc               # mxc (default since 1.19.0) | appcontainer
  fallback: none             # MXC unavailable: none = members' agents do not start | appcontainer
  network: internet          # none | internet | internet+lan
  read_dirs: []              # extra program folders agents may run, e.g. C:\Program Files\nodejs, a Python install
  relays: []                 # local services sandboxed agents may use, e.g. ["127.0.0.1:4000"] (a local model proxy)
  mxc_dir: ""                # default: <install folder>\vendor\mxc
  proxy_max_connections: 64  # MXC egress proxy, per member; also each AppContainer relay
  proxy_idle_seconds: 900
  extension_start_seconds: 120  # a team's stdio extensions: start-up guard limit (0 = no guard)
  python_socketpair: true    # MXC: Python's socket pairs through the member's egress proxy (1.26.2)
```

Administrators and the native profile are never sandboxed. Two backends exist; **MXC is the default** since 1.19.0,
the AppContainer backend of 1.8.0 - 1.18 stays available (`sandbox.backend: appcontainer`) and tested.

#### MXC backend (default since 1.19.0)

Every **isolated, non-admin** user's worker - `goose acp` and everything it starts: shells, scripts, MCP servers -
runs in a **Microsoft Execution Containers (MXC)** process container, started by Microsoft's executor `wxc-exec.exe`
from a policy Goose Web builds at every start:

- **Files:** read/write on the user's profile folder (workspace included), the team folder and the team's Read &
  write locations; read only on its Read only locations (`readonlyPaths`, section 9.9b), and its Denied locations as
  `deniedPaths`; read and run on the goose CLI's folder and `sandbox.read_dirs`; nothing else. Refused even when a setting
  names them (logged as `sandbox mxc: <user>: grant <path> refused: <why>`): the gateway's system folder, the profiles
  root or a folder above it, other users' profiles, the native Goose profile, a drive root (a share root is granted
  only as a team's Read & write or Read only network location, section 9.9g - never as a denied folder), and - for
  writing - Goose Web's own code (`goose_web`, `.venv`, `.git`, `scripts`), the Python installation the gateway runs
  on (venv and base Python), the goose CLI's folder and the MXC folder. Paths are compared in canonical form
  (`\\?\` prefixes, `/`, case, trailing dots and spaces do not matter) and after resolving junctions, links and 8.3
  names; a network (UNC) path is granted only as a team's network location (1.32.0, section 9.9g - never a share
  of this computer such as `\\localhost\C$`, never an administrative share), and device paths never. A
  `sandbox.read_dirs` entry naming a refused folder is left out for both backends and listed by `goose-web sandbox
  status` / `check`. The *names* of files and folders (not their contents) on the drives of the granted folders
  can be listed (`enumeratePaths`; node and cmd need it): a member's agent that can run commands can see, for
  example, what the files in the gateway account's Documents folder are called.
- **Hard links:** MXC grants are path-based. A file in a member's read/write folders that is hard-linked to a file
  outside them would give the agent that outside file, so before an MXC start (once per set of folders, and again
  after the member ran in the AppContainer backend) Goose Web looks for them
  (at most 5 s / 200,000 entries) and **does not start** the worker when it finds one: the reason names the files
  (`fsutil hardlink list <file>` shows every name; delete the link). Links between two of the member's own folders are
  fine. Processes inside an MXC container cannot create hard links or junctions, and a process in an AppContainer
  cannot create a link to a file or folder it may not write (measured; until 1.21.0 this guide said it could). It
  can link between its own folders, the team folder included, so a link can outlive a folder being taken away from
  the team; other links to the outside come from the host. The scan covers both.
- **Desktop:** clipboard, input injection, desktop and system-settings control and IME are blocked (Win32k stays on:
  goose.exe and node.exe need it).
- **Network:** the container has none of its own. When `network` is not `none` or `relays` are set, the gateway runs
  an **egress proxy for this member** (127.0.0.1, its own port and credential) and MXC gives it to the agent and
  everything it starts as `HTTP_PROXY` / `HTTPS_PROXY`. The proxy forwards the `sandbox.relays` services (at their real
  address: provider URLs are **not** rewritten), public internet addresses (`internet`, `internet+lan`) and private LAN
  addresses (`internet+lan` only). It refuses every other port on 127.0.0.1, this machine's own addresses (in any
  spelling: upper case, uncompressed, IPv4-mapped, NAT64), link-local and site-local addresses, cloud-metadata
  addresses (AWS, Azure WireServer `168.63.129.16`, GCP, Alibaba, Oracle), 6to4/Teredo tunnel addresses, and host
  names that resolve to any of these. Host names without a dot and `.local` names are not looked up (LLMNR, NetBIOS
  and mDNS are slow and local); use the full name or a relay. Name lookups run in the proxies' own small thread pool
  (never the one sign-in uses), at most two per member at a time (more: `503`), 5 s each, and a failed name is not
  looked up again for 30 s. A malformed or over-long host name gets `400`. Since 1.26.2 it also makes **socket pairs**
  for the member's own Python programs (`CONNECT <token>.pair.goose-web.invalid`; see "Python's event loop" below):
  never looked up, forwarded or recorded in the activity log; not counted toward `proxy_max_connections` (also made
  when that limit is reached) and without idle time-out; at most 64 unmatched requests (answered `504` after 10 s)
  and 256 pair connections per member, and each direction of a pair carries at most 64 KiB/s (a wake-up channel
  needs a few bytes). Admin > System shows `pairs`, `pairConnections`, `pairBytes` and `pairRefused` per proxy.
  Every destination asked for is recorded in
  the activity log as `sandbox.egress` (host:port and the decision; never a path or content): per member the first 30
  of a minute one by one, the rest as one summary line per minute with counts per destination
  (`decision: summary`). The proxy's credential is new at every worker start and stops working when the worker stops.
- **A relay forwards everything** the relayed service exposes on that `host:port`: every path, and - for a local
  reverse proxy - every virtual host behind it (the `Host` header and TLS name are the agent's choice). Relay only
  services every sandboxed member may use in full; put a separate port in front of anything with an admin interface.
- **HTTP/HTTPS only:** programs that do not use `HTTP(S)_PROXY` have no network in an MXC container: ssh and git over
  ssh, database clients, raw TCP, and Node 22's built-in `fetch` (Node 24+ uses it with `NODE_USE_ENV_PROXY=1`,
  which Goose Web sets). Goose itself, npm/npx, uv/uvx, pip, git over https, curl and Python honour it.
- **Programs members can run (1.26.0):** the goose CLI's folder (with `uv`, `uvx` and `npx`) and the
  `sandbox.read_dirs` come first on a member's `PATH`. uv cannot install a Python inside an MXC container (it cannot
  create the link it makes for one: "Failed to create Python minor version link directory: Access is denied"), so it
  never tries there (`UV_PYTHON_DOWNLOADS=never`, `UV_LINK_MODE=copy`) and uses the Python it finds on `PATH`.
  **Give members a Python** - a standard CPython in a folder only administrators can change - and list that folder in
  `sandbox.read_dirs`: then uvx-based extensions (`uvx <package>@<version>`) and Goose's built-in `web-search` skill
  work (measured: `uvx ddgs` in an MXC container; Python MCP servers such as `uvx duckduckgo-mcp-server` since
  1.26.2, see "Python's event loop" below). The first start of a uvx extension
  downloads its packages into the member's profile (about half a minute); later starts use that cache. For a Node
  program use Node 22.21 or later (or 24+): older Node ignores the sandbox's proxy in its built-in `fetch`.
  `goose-web check` lists the Python and Node of `read_dirs` with their versions and warns about an old Node; it does
  not run one that other accounts can change. List only runtime folders: a folder of command-line tools placed first
  on `PATH` also replaces Windows tools of the same name for members' agents.
- **Start-up guard for a team's stdio extensions (1.26.1):** Goose 1.57 starts a stdio extension by sending
  `server/discover` and waiting 10 seconds; a server that needs longer (a uvx extension's first start downloads its
  packages, a Python start in a sandbox is slower) then also gets the legacy `initialize` on the same connection, and
  a server that speaks the 2026-07-28 protocol answers the late `discover` and rejects `initialize` (error -32022). The
  extension never starts, and every chat that waits for it stays on "Loading conversation...". So a team's stdio
  extension (a library item, 9.9) reaches a member's profile as `<members' python> -I <profile>\.goose-web\
  stdio_guard.py --limit N --name <key> -- <command> <args>`. The guard answers `server/discover` itself, at once, with
  "method not found" - Goose then takes the legacy `initialize` path, which has no 10-second window, and the server
  never sees `discover` - and passes everything else on unchanged. The server gets `sandbox.extension_start_seconds`
  (default 120) to answer `initialize`; if it does not, its process tree is ended, Goose gets an error naming the
  extension and the limit and reports the extension as failed, so the chat opens without it. Since 1.26.2 the server
  starts suspended and joins the guard's kill-on-close job before it runs (a launcher such as `uvx` starts its own
  child within milliseconds; in 1.26.1 that child could stay outside the job and survive), the guard ends the whole
  tree (process snapshot, also descendants whose parent has ended; then the job; then `taskkill /T`), and the server
  has its own stderr pipe, which the guard forwards - so nothing the server leaves behind can keep Goose, which reads
  an extension's stderr to the end before reporting a failure, waiting. The guard needs a members' Python (the first `python.exe` in `sandbox.read_dirs` that only administrators can
  change); without one, or with `extension_start_seconds: 0`, entries start directly as before. `goose-web check` has
  a "stdio start-up guard" line. The guard runs inside the member's sandbox with the member's rights; it is rewritten
  in the profile whenever it differs. Not guarded: a member's own stdio extensions and per-session MCP servers. Its
  messages go to `worker-<user>.log` (`[goose-web start-up guard]`).
- **Python's event loop (1.26.2):** on Windows `socket.socketpair()` is a connection to a listener on 127.0.0.1, and
  asyncio (every event loop), anyio and trio make their wake-up channel with it. An MXC container may connect to no
  loopback address but the member's egress proxy, so without help every asyncio program - every Python MCP server -
  hangs as its event loop starts (it prints its start-up banner and never answers). Goose Web therefore writes a
  `sitecustomize.py` into each member's profile (`<profile>\.goose-web\python`), puts that folder first on the
  member's `PYTHONPATH` (before anything `goose.extra_env` sets) and sets `GOOSE_WEB_SOCKETPAIR=proxy`; Python imports
  it at start-up and `socket.socketpair()` then asks the member's egress proxy for the pair: two
  `CONNECT <random token>.pair.goose-web.invalid:1` requests with the proxy credential, which the proxy joins to each
  other. If that is impossible it fails at once with an explanation instead of hanging; the credential is only ever
  sent to a proxy on loopback. A `sitecustomize` found further along the path still runs (once). The folder holds
  nothing else: Goose Web removes anything placed next to the file (it is first on the member's `PYTHONPATH`, ahead
  of the standard library). `sandbox.python_socketpair: false` turns it off; `goose-web check` has a "python socket
  pairs" line. Not for programs started with `python -I`, `-E` or `-S`, and not for members without an egress proxy
  (network `none` and no relays). MXC itself refuses loopback allow rules next to a runtime proxy, and AF_UNIX sockets
  are denied in its containers (measured 2026-11-22), so this is the way in.
- **Process:** `wxc-exec.exe` starts suspended, joins the gateway's and the worker's kill-on-close job objects, and
  only then runs; stdin/stdout carry ACP, stderr goes to `worker-<user>.log`. A stop first closes stdin (Goose exits
  cleanly, MXC removes the container), then ends the job. No ACL is changed, no container profile stays behind. The
  policy is `<system_dir>\sandbox\mxc\<container>.json` while the worker runs (it holds the proxy credential; the
  system folder is the gateway's own).

**Requirements:** Windows 11 24H2 / Windows Server 2025 code base, **build 26100.9278 or later** (`goose-web sandbox
status` shows the build and MXC's own probe). No administrator rights, service, driver or Windows feature.

**The executor** is pinned: `wxc-exec.exe` 1.0.1 from the npm package `@microsoft/mxc-sdk` 1.0.1. `goose-web sandbox
install-mxc` downloads the package (38 MB) from `registry.npmjs.org` (`HTTPS_PROXY` is honoured), checks its npm
sha512 integrity, takes only `wxc-exec.exe` out of it, checks its size, SHA-256 and Authenticode signature
(Microsoft Corporation) and installs it atomically into `<install>\vendor\mxc\1.0.1\` (not in git; the folder keeps
the permissions it inherits from the install folder - Goose Web does not change them; the pin below is the control).
`install.ps1` and `upgrade.ps1` run it with `--if-missing`. Without internet access: `npm pack
@microsoft/mxc-sdk@1.0.1` on another computer, copy the `.tgz`, then `goose-web sandbox install-mxc --file <tgz>` (the
same checks apply). `--force` reinstalls. Before every launch - a worker's and `wxc-exec --probe` alike - the gateway
opens every pinned file of `vendor\mxc\1.0.1\` locked against writes, deletes and renames, checks its SHA-256
through that handle and keeps it locked until the executor runs; the folder must hold **nothing but** `wxc-exec.exe`
and `install.json` (Windows loads a DLL placed next to a program before the System32 one): anything else stops every
start (`... holds files that are not part of the pinned executor (userenv.dll) ...`; `install-mxc --if-missing`
or `--force` puts back a clean folder). The executor is created with the image-load mitigations *prefer System32*,
*Microsoft-signed only* and *no remote images*, so a DLL dropped next to it is not loaded. It must join both
kill-on-close jobs, or it is ended and the start fails. The signature and the probe are checked at gateway start and
by `sandbox status` / `check`.

**Fail closed:** when MXC cannot run (executor missing or altered, Windows too old, probe failed, invalid
`sandbox.*` setting - `sandbox.enabled` too: anything but `auto`, `true`/`false`, `yes`/`no`, `on`/`off`, `1`/`0`
counts as on and stops members' agents until it is corrected) sandboxed users' agents **do not start**. The user sees "The sandbox is unavailable, so your agent
cannot start. Contact your administrator."; the reason is in Admin > System > Sandbox (with a red banner), in
`gateway.log` (`sandbox mxc: UNAVAILABLE: ...`), in the audit log (`sandbox.unavailable`) and in `goose-web sandbox
status` / `check`. An unavailable MXC is checked again at most every 30 seconds, so `install-mxc` takes effect without
a restart. With `sandbox.fallback: appcontainer` the agents start in the AppContainer backend instead (logged as an
error, audited as `sandbox.fallback`) and move back to MXC by themselves once it is available (when no run is active).

**Telemetry:** Goose Web uses MXC's request contract 1.0.0, in which telemetry is opt-in; Goose Web never opts in.
Administrators can block MXC telemetry for every program with `HKLM\SOFTWARE\Policies\Mxc\AllowTelemetry`.

**Check:** `goose-web check` (`[OK] sandbox: on: isolated non-admin workers run in MXC ...`), `goose-web sandbox
status`, Admin > System (the Sandbox card; the Workers table shows **MXC** with the member's proxy port).

#### Linux: the same MXC package with the bubblewrap backend (since 1.31.0)

On Linux, `sandbox.backend: mxc` (the default) uses the same pinned package (`@microsoft/mxc-sdk` 1.0.1), its Linux
executor `lxc-exec` (installed by `goose-web sandbox install-mxc` into `<install>/vendor/mxc/1.0.1/`, pinned by the
package's npm sha512 integrity and the file's SHA-256) and its **bubblewrap** backend:

- **Files:** `filesystem.readwritePaths` = the member's profile (workspace included), the team folder and the team's
  writable extra folders; `filesystem.readonlyPaths` = the goose folder and `sandbox.read_dirs`; nothing else is
  visible (a fresh root in a user namespace). `filesystem.deniedPaths` = the team's `deny_roots`: a denied child of a
  granted folder is hidden completely (not readable, not listable). The Windows-side grant rules hold too: the
  system folder, the profiles root, other profiles and protected folders can never be granted, denied or named.
- **Network:** a private network namespace with slirp4netns; `runtimeConfig.networkProxy` names the member's egress
  proxy on `127.0.0.1:<port>` **without credentials** (bubblewrap passes it to bwrap as a world-readable `--setenv`
  argument, and lxc-exec refuses one that carries them). MXC sets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to the proxy
  through slirp's `10.0.2.2` gateway; the command runs through a tiny wrapper `<profile>/.goose-web/proxy/exec.sh`
  (0700, refused if any path component is a link) that adds the rotated per-start credential and `exec`s the agent.
  Egress default deny, ingress default deny with host loopback deny, no direct egress, no DNS: every destination
  goes through the egress proxy and is audited, as on Windows. The team's `network` key (section 9.4) still picks
  `none`/`internet`/`internet+lan` per team.
- **Process and environment:** `process.cwd` is the member's start folder; `inheritDefaultEnv: false` with an
  explicit allow-list (PATH, LANG/LC_*, TERM, TZ) plus HOME/XDG/TMPDIR/cache folders inside the profile
  (`workers._sandbox_env`). Command line is POSIX-quoted (`shlex.join`). No `processContainer`/`ui` section
  (bubblewrap implements no UI policy). `goose acp` talks ACP over stdin/stdout; the exit code is passed through.
- **Host requirements:** bubblewrap, slirp4netns, util-linux, iptables (nft), iproute2 and busybox-static (installed
  by `scripts/install.sh`); a kernel with unprivileged user namespaces. Where
  `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is 1, the AppArmor profile `/etc/apparmor.d/goose-web-lxc-exec`
  (written and loaded by `scripts/install.sh`) lets `lxc-exec` create its user namespace. The gateway runs as the
  unprivileged `goose` account; root is refused and `sandbox.backend: appcontainer` is a configuration problem.
- **Fail closed:** as on Windows - MXC unavailable or misconfigured stops members' agents
  (`sandbox.unavailable`); `sandbox.fallback: appcontainer` is invalid on Linux (it needs Windows).
- **Denied folders need MXC:** `deny_roots` is enforced on Linux (deniedPaths) and on Windows with MXC. The
  AppContainer backend on Windows cannot enforce a deny (its grant is inherited by everything below the folder), so
  a member of a team with `deny_roots` does not start in AppContainer (fail closed; the team page and
  `goose-web check` say so; audit `sandbox.unavailable`).
- **Check:** `goose-web sandbox status` and `check` print the Linux state: the pinned `lxc-exec`, the Linux kernel,
  bubblewrap backend available (yes/no), the executor's capabilities (`bubblewrap`, `proxyEnforcement`) and the
  AppArmor problem if the profile is missing. `goose-web sandbox devices` explains it is Windows-only.

#### Switching backends and rollback

Set `sandbox.backend` (`mxc` or `appcontainer`) in `config.yaml` and restart the gateway the usual way (it drains
first: running turns are never cut). Every sandboxed worker then starts on the new backend. The AppContainer
backend's containers and folder grants stay in place while MXC is used and are reused when you switch back;
`goose-web sandbox remove --all` removes them (and leftover MXC policy files). Provider URLs that the AppContainer
relays rewrote are restored at an MXC worker's start.

#### AppContainer backend (`sandbox.backend: appcontainer`)

What it does, for every **isolated, non-admin** user:

- The user's worker - `goose acp` and everything it starts: shells, scripts, MCP servers - runs inside the user's own
  Windows **AppContainer** (`GooseWeb.<id>.<username>`; created without administrator rights, same name = same
  security identifier after restarts and upgrades). It is also in the gateway's kill-on-close job object.
- The kernel allows file access only where an ACL grants that container: **Modify** on the user's profile folder
  (workspace included), the team folder and the team's **extra folders** (the team's Experience page > Folders: these
  are the team's *approved folders*), and **Read & execute** on the goose CLI's folder and `sandbox.read_dirs`.
  Everything else is denied - including the gateway's `_system` folder, other users' profiles, the native Goose
  profile (for example `C:\AI\Goose_appdata`) and every other folder on the disk that does not grant access to "ALL
  APPLICATION PACKAGES" (system folders such as `C:\Windows` stay readable, as for any Windows app). Not even the
  names of files outside the granted folders are listed. Since 1.21.1 the folders MXC refuses are refused here as
  well, whatever a team's settings name: the gateway's system folder, the profiles root, other users' profiles, the
  native Goose profile, drive roots and - for writing - Goose Web's code, its Python, the goose CLI's folder and the
  MXC folder (logged as `sandbox appcontainer: <user>: grant <path> refused: <why>`).
- The gateway talks to the worker over the worker's own stdin/stdout pipes - no network port, no shared secret, no
  loopback exemption, no administrator rights. **Loopback (127.0.0.1) stays closed** for the container, so local
  services (a browser's remote-debugging port, a local model proxy, other workers) cannot be reached from it.
  `network: internet` allows outbound internet (needed for cloud model providers); `internet+lan` also the local
  network; `none` nothing.
- Grants follow changes: adding or removing an extra folder, moving a user to another team, or making a user an
  administrator updates the ACLs at the worker's next start (a running worker restarts when it is idle). Deleting a
  user revokes every grant and deletes the container. The applied grants are recorded in `<system_dir>/sandbox/`.

Requirements and limits:

- Windows 10/11 or Server 2019+ (Goose Web refuses to start on other systems; section 2).
- **A gateway that nobody is signed in to** (started at boot under a service account, `install.ps1 -RunAs`;
  session 0): supported with this backend since 1.22.2. A program that loads `user32` - goose does, and so does
  everything that uses COM - connects to a desktop while it loads, and its container must be let in there (read
  and write objects). The desktop of a signed-in user lets every application package in. A desktop on a window
  station nobody is signed in to does not, and before 1.22.2 every process in a member's container ended there
  with `0xC0000142` while a console program such as `cmd.exe` still ran (reported from Windows Server 2022;
  reproduced on build 26100 by putting a container process on such a desktop).
  - When the gateway starts a member's agent it names the member's container on the window station and the desktop
    the gateway itself sits on, where they do not let it in already. On the desktop the container gets: read and
    write objects, list, create windows and menus. It does not get the rights to hook or journal input, to switch
    desktops, or to change or delete the desktop. The log says `container ... is now named on the desktop ...`
    once per container.
  - Nothing is changed where somebody is signed in. The entries end with the gateway's logon and are taken off when
    the member's container is deleted. All members' containers share that desktop, as they share the desktop of a
    signed-in user (SECURITY-ASSESSMENT 18).
  - The gateway account must be allowed to change those two access lists. It is, on the window station and
    desktop Windows makes for its own logon. If it is not, the log says so once per container and the member's
    agent ends with `0xC0000142`.
  - The gateway tests this at its start with a throwaway container and writes the result to its log (`sandbox
    self-test: ...`); `goose-web check` and `goose-web sandbox status` show it, with what the programs did before
    the container was named. `goose-web sandbox selftest` runs the same test in your own session - it says nothing
    about a gateway that runs elsewhere.
  - **Windows Server keeps application containers out of two devices that Windows 11 lets them use** (reported
    from Windows Server 2022; since 1.24.0 the self-test says so): the NUL device - without it a program in the
    container cannot start another program "without input", and Goose's shell tool fails with `failed to open NUL
    device for child stdin: Access is denied` - and the mount manager - without it a program cannot ask for the
    real path of a folder and Goose skips the member's hints (`Import boundary directory not found`; that the
    mount manager is the cause of this one is what the self-test establishes on your machine).
    `goose-web sandbox devices` shows both, and on a server whether the start-up task below is there.
    An administrator can let application packages in on them as Windows 11 does - it only ever adds, and it
    applies to every application container on the machine:
    - **To stay** (since 1.24.1; changed in 1.25.0): from an elevated Windows PowerShell prompt,
      `scripts\register-devices-task.ps1`. It copies `grant-devices.ps1` - a script that needs nothing but
      Windows - to `<Program Files>\GooseWeb.Startup`, registers the task `\GooseWeb\GooseWeb_Devices` (at system
      start-up, as SYSTEM, Windows PowerShell with that copy), and runs it once. `-Remove` takes it away,
      `-DryRun` shows what it would do. On a machine that allows only signed scripts the task cannot run the
      file; the script says so.
      - **What you trust when you run it.** The copy is made from the `grant-devices.ps1` beside the script, and
        the script itself runs elevated: whoever can change those two files decides what runs as SYSTEM at every
        start. They must come from a place that only administrators (and you) can change. The script looks at
        the two files, their folder and the folder above, and stops when somebody else can write them. If Goose
        Web's install folder is writable by the account the gateway runs as - or by anybody who is not an
        administrator - copy the two scripts from the published release into a folder only administrators can
        write, compare them with the release (`Get-FileHash`), and run them from there; `-TrustSource` is for
        when you have compared them yourself. The script prints the SHA-256 of what it installed.
      - **If you ran it with 1.24.1 or 1.24.2**: those versions put the copy in `<ProgramData>\GooseWeb` and used
        a folder of that name that was already there. Any account of the machine can create a folder in
        ProgramData beforehand and then owns it; an account that did could change the script SYSTEM runs. Run
        the 1.25.0 script again (it registers the task anew with the copy in Program Files and removes the old
        copy) and restart Windows. If you want to know whether the old folder was somebody's: before running it,
        `Get-Acl C:\ProgramData\GooseWeb | Format-List Owner,AccessToString` and the folder's creation time
        against the time you first ran the script.
      - When the task folder `\GooseWeb\` in Task Scheduler belongs to an account that is not an administrator
        (it was made by registering the gateway's own task without elevation), the task is registered in
        `\GooseWeb.Startup\` instead; `goose-web sandbox devices` looks in both.
    - **Until Windows restarts**: from an elevated prompt, `goose-web --config <config.yaml> sandbox devices grant`.
    - Do not make a task of your own that runs Goose Web's Python as SYSTEM: whoever can change the install folder
      or its Python could then become SYSTEM. For the same reason, an administrator who runs anything of the
      install folder elevated (`install.ps1`, `upgrade.ps1`, `goose-web sandbox devices grant`) trusts every
      account that can change that folder: keep it writable by administrators and the installing account only
      (`install.ps1` sets that; `goose-web check` says when it is not so).
    The gateway tests at its own start, and once more three minutes later when something was out of reach (the
    task may run after it); `upgrade.ps1` says when the task is missing.
  - Run the gateway under an account of its own. On the window station of SYSTEM, NETWORK SERVICE or LOCAL SERVICE
    - which Windows' own services share - Goose Web changes nothing, and members' agents do not start there.
  - Not measured: the MXC backend under such a gateway.
- **Model providers must be reachable over the network** (cloud APIs, or a server elsewhere on the LAN with
  `internet+lan`), or be listed in `sandbox.relays` (below). A container cannot reach this machine's own LAN
  address either, so a service on this machine is reachable only through a relay.
- Programs the agents run must be readable by the container: tools under `C:\Program Files` usually are; per-user
  installs (Python, node, uv in the user profile) must be added to `sandbox.read_dirs`. The workers' uv, pip and
  npm caches live in the user's profile (`cache\`). Temporary files do not: Windows gives every AppContainer its own
  `TEMP`, `TMP` and `LOCALAPPDATA` (`%LOCALAPPDATA%\Packages\<container>\AC` of the gateway's account) whatever
  the gateway sets; only that container can use it, and it is deleted with the container.
- The registry of the gateway's account is readable from the container (11.3).
- The Windows Credential Manager is not reachable from a container; isolated profiles already keep their secrets in
  their own `secrets.yaml`.
- Windows file shares (SMB) cannot be limited per container: the file server sees only the shared account. Teams that
  need their own shares need their own account.
- Granting a folder rewrites its ACL (with inheritance to everything below it), once per change; the account the
  gateway runs as must be allowed to change permissions on it (be its owner, or have full control). That is so for
  everything the gateway creates itself - members' profiles and team folders under the profiles root, where
  `install.ps1` gives the gateway's account full control - and it is often NOT so for folders that already existed:
  - **Program folders** (the goose CLI's folder, `sandbox.read_dirs`, the gateway's Python for relays). Nothing is
    needed where every container may read anyway, as under `C:\Program Files`. Otherwise let application containers
    read the folder, once, as an administrator or its owner:
    `icacls "<folder>" /grant "*S-1-15-2-1:(OI)(CI)RX"`. Since 1.22.1 `install.ps1` does this itself for the goose
    CLI's folder and the gateway's Python when the sandbox is on. Do not give the gateway's account the right to
    change the permissions of the programs it runs.
  - **A team's extra folders** that someone else owns: make the gateway's account their owner or give it full
    control (`icacls "<folder>" /grant "<account>:(OI)(CI)F"`).
  Since 1.22.0 every grant is checked on the folder. A folder that could not be given is left out (the member's
  agent starts without it) or, for the member's profile and the goose folder, fails the start; either way the
  message names the folder, the account and the command. Where to look: `goose-web sandbox status` lists, under
  each member's container, what was given, what could not be given and why, and what could not be taken off;
  `goose-web check` and `sandbox status` have a "sandbox folders" line for the profiles root and the program
  folders (run them as the account the gateway runs as - they judge the account that runs them); the gateway logs
  the same for its own account at every start (`sandbox folders: ...`). Until 1.21.1 a grant that could not be made
  was recorded as made and nothing said so.
- A folder that is taken away - removed from a team, the member moved - loses the container's entry at once, in the
  background, also while that member's agent runs (the agent restarts when it is idle). An entry that cannot be
  taken off stays listed by `sandbox status` as still on the folder until it can. New folders are given at the
  member's next start. An entry of the member's container that you put on a wanted folder by hand is treated as
  Goose Web's own from then on: it is taken off when the folder is no longer wanted.

Check: `goose-web check` (`[OK] sandbox`), `goose-web sandbox status` (every container, its SID and grants),
Admin > System (the Sandbox column shows **AppContainer** for sandboxed workers). Remove one user's container by hand:
`goose-web sandbox remove <username>` (stop the worker first).

#### Local services for sandboxed users (relays)

**Since 1.30.0 a model does not need a hand-built proxy: the model gateway does it.** Set
`modelgw.enabled: true`; the gateway's loopback port is derived into `sandbox.relays` for every member who has a
route, and a sandboxed member with a route gets a provider that points at it. The vendor credential stays in the
gateway's own store (or, for a route derived from a team's Provider library item, in that item's source profile's
`secrets.yaml`) - the member's profile gets only its own token - and a route **replaces** the key-bearing provider
copies for that member, so a library item can no longer put a vendor key back into a profile. Admin > System shows
the gateway's state, per-route health and per-member counters.

**A provider added to a team is added to the gateway automatically (2026-12-15).** Every Provider library item of a
team - and every provider given to one person (User dialog > "Providers for this user only", spec 038) - becomes a
gateway route with the provider's own id. There is nothing to add to `modelgw.routes` and no `modelroute` grant to
keep in step: add the provider to the team under Library items (Provider), as before, and its models are served to
that team's members through the gateway; they get a provider file with the **same provider id** pointing at the
gateway's route-scoped URL (`/r/<route>/v1`), with their own gateway token as the key. So `allowed_providers`,
`default_provider`, `provider_groups` aliases and the pickers keep naming the same id. **The team policy still
decides** (review 2026-12-15): the provider must be in the team's `allowed_providers` and each model in
`allowed_models` (or given to that person with the provider) - the gateway refuses any other model on the route URL
(`route_not_allowed`) and the member's provider file lists only the allowed models. The definition is read as the
library item has it: `base_url`, `engine` (`openai`, or `anthropic` - a bare-host `base_url` gets `/v1/messages`),
`models` with their `request_params` (so a provider's effort variants keep their `reasoning_effort`), `headers`,
`timeout_seconds`. A provider the gateway cannot route (no models, a bad `base_url`, an engine it does not speak) is
delivered the old way and named by `goose-web check` and on Admin > System. A `modelroute` item is now only for a
hand-written `modelgw.routes` entry in `config.yaml` (served on the generic `/v1` URL). Derived routes are re-derived
whenever a team or user item, membership or policy is saved (and at start).

Two engine shapes are supported. `engine: openai` (the default) forwards to `<base_url>/chat/completions`.
`engine: anthropic` translates for the member - OpenAI in, Anthropic `/v1/messages` out, the answer and the
stream translated back - so a Claude model behind an Anthropic-compatible local proxy is reachable from the
same member-facing URL with the same key custody. A route names its own `messages_path` when the proxy's
base_url is the bare host (a proxy that serves `POST /v1/messages` there answers at that path).

The gateway is not a proxy: only its routes and their models are served, only chat completions and the
model list, nothing a member sends can change an upstream, and no prompt, header or body is ever logged or
kept (counters are numbers). Its failures are distinct on purpose - `route_not_allowed`,
`gateway_unauthorized`, `upstream_auth`, `upstream_rate_limited`, `upstream_error`, `upstream_timeout` - so a
member sees whether the model is not offered to them, the provider is cooling down, or the gateway's key is
wrong. `POST /api/admin/modelgw/probe` makes a real minimal call per route and records usable/unusable.
Credentials of config.yaml routes: `PUT /api/admin/modelgw/credential`; revoke every member's token with
`POST /api/admin/modelgw/rotate`. A derived route's credential is the provider's `api_key_env` read from the source
profile's `secrets.yaml` (change it there; the gateway reads it at the next request).

Everything below is for any *other* local service.

A model proxy or another service that listens only on 127.0.0.1 of this machine is out of reach of sandboxed
agents. List the ones they may use (both backends; with MXC the member's egress proxy forwards to them and nothing
below the example applies). A relay forwards everything the service exposes on that port - every path and, for a
local reverse proxy, every virtual host behind it - to every sandboxed member; it is not filtered by URL:

```yaml
sandbox:
  relays: ["127.0.0.1:4000"]
```

For each sandboxed user and listed service, the gateway starts a small forwarder **inside the user's own
container**. It listens on a loopback address of that user's own (`127.64.x.y`, from the user id) and the same
port, and passes each connection over a named pipe to the gateway, which connects to the real service. The pipe's
ACL admits only that user's container, so another user's agent cannot use it. Only the listed services become
reachable; the rest of 127.0.0.1 stays closed (no loopback exemption). One user's relay to one service carries at
most `sandbox.proxy_max_connections` connections at once (default 64); more are closed at once and logged.

The user's Goose configuration (`config/config.yaml` and `config/custom_providers/*.json` in their profile) is
rewritten so URLs to the service (`//127.0.0.1:4000`, `//localhost:4000`) point at the forwarder
(`//127.64.x.y:4000`). Only regular files of the profile itself are rewritten (none that is a link, at most 500
provider files of at most 1 MB). The rewrite is undone when the service is removed from `sandbox.relays`, when the user stops
being sandboxed (administrator, sandbox off) and by `goose-web sandbox remove`. The forwarder runs on the gateway's
own Python (its base installation is granted Read & execute). Relays take effect at the worker's next start.
`goose-web sandbox status` lists them.

### 11.7 Goose versions (1.50 and later)

Goose Web works with Goose **1.50 or later** and detects the version of each worker when it connects (the
`initialize` answer; `goose-web check` and `install.ps1` report it too). Every release from 1.50.0 to 1.57.0 was
tested end to end (an administrator on `goose serve` and a sandboxed member on `goose acp`: chatting, reopening a chat
after a worker restart, fork, edit and rerun, extensions, tool calls, delete). They behave the same except for the
features below, which arrived in these versions:

| Feature | First Goose version | On older Goose, Goose Web ... |
|---|---|---|
| Direct tool calls (`tools/call`) honour `extensionName` | 1.51 | checks the tool against the named extension (`tools/list`) and refuses a mismatch; it does this on every version |
| Custom provider "Tool shim" option | 1.51 | hides the checkbox |
| Live voice (`session/live-voice/*`) | 1.52 | refuses it with a clear message |
| Importing a chat (`session/import`) without `source` | 1.54 | sends `source: json` |
| Per-chat system prompt (chat menu > System prompt) kept when the worker restarts | 1.55 | re-applies it when the chat is opened again (kept by the gateway; lost when the gateway itself restarts - the dialog says so) |
| `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` and its 225k default cap (11.5) | 1.55 | nothing to do: older Goose compacts at `GOOSE_AUTO_COMPACT_THRESHOLD` (0.8) x the model's window |

Extension start-up (the 10-second handshake limit in 11.5) behaves the same in all of them. Install and upgrade are
the same for every version: point `goose.binary` (or `install.ps1 -GooseBinary`) at the goose CLI you use.

After upgrading Goose, run `goose-web check`, open a chat and check that its extensions load. If an upgrade changes
Goose's compaction or extension start-up behaviour, revisit the settings in 11.5.

### 11.8 Thinking effort (since 1.16.1)

New chats start at the highest thinking effort the chosen model offers (`max`, else the top of its list) unless the
user picks a level. Isolated profiles are provisioned with `GOOSE_THINKING_EFFORT: max` when they have no value. For
the native profile (shared with Goose Desktop and the CLI), set **Settings > Preferences > Default thinking effort**
to `max` as an administrator; Goose clamps it per model, so it is safe for models without `max`.

Goose sends no effort at all for non-OpenAI models on an OpenAI-compatible provider (for example GLM or DeepSeek behind
a LiteLLM-based gateway); Goose Web says so in the New chat picker. Give those models a fixed effort with a per-model
`request_params` entry in the custom provider file: [CONFIGURATION.md, "Thinking effort"](CONFIGURATION.md#thinking-effort-since-1161).

### 11.9 Host tools: servers the gateway runs for sandboxed members (since 1.26.0)

A member's agent in the sandbox cannot use an extension that needs something outside it: a credential in your
password store, a service on your network, an index or a program on this machine. Copying the credential into the
member's profile would put it where the agent can read it. A **host tool** works the other way round: the gateway runs
the server itself, on this machine, outside every sandbox, as the gateway's own Windows account (the way your own
Goose runs it), and lends members **only the tools you list**.

**Define it** in `config.yaml` - only there: whoever administers the machine decides what runs on it; the web page can
only give a defined host tool to a team (CONFIGURATION.md, `host_tools`):

```yaml
host_tools:
  servers:
    docs:
      from_extension: docs              # one of your own Goose extensions: the same command, the same credential store
      tools: [docs_search, docs_page]   # what members may use; the server's other tools are hidden and refused
    budget:
      command: ["C:\\Program Files\\nodejs\\node.exe", "D:\\mcp\\budget\\dist\\index.js"]
      tools: [list_transactions, get_summary]
      env: {BUDGET_AUDIT_DIR: "{service_dir}\\audit"}   # {service_dir}: a folder of the gateway, per member
```

Restart the gateway. `goose-web check` prints one line per host tool: the tools it lends, or why it is not available.

**Give it to a team**: Admin > Teams & policy > the team > Extensions & tools > **Host tools**: one switch per host
tool. Each row shows the lent tools and, once the server has run, warns about a lent tool that takes a path, a file,
a URL or a command.

**What members get**: an extension of that name with exactly the lent tools. Their profile gets an HTTP extension entry
(`http://<name>.goose-web.invalid/mcp`) - no command, no key, no program folder - so a team without Shell can have it.

**How it works, and what holds:**

- The address exists only behind the member's egress proxy (MXC): the proxy never looks the name up or forwards it; it
  hands the request to the gateway with the member whose per-start proxy credential it carries. No port is opened.
- Every request is checked against the member's team at that moment: taking the host tool from the team, moving the
  member or disabling the account refuses the next call, and the member's server stops within a minute.
- Deny by default: members get `initialize`, the tool list filtered to the lent tools, calls of lent tools (name and
  arguments only), `ping` and cancellations. Resources, prompts, completions and every other request are refused; what
  the server would ask the member (sampling, roots, elicitation) gets an error from the gateway.
- One server process per member and host tool: started at first use, stopped after `host_tools.idle_minutes` without a
  call, when the member loses it and when the member's agent stops. Working folder and `TEMP`:
  `<system_dir>\host-tools\<name>\<member>`. Environment: the gateway's, without Goose Web's own variables and without
  variables whose names look like secrets, plus the definition's.
- Limits per member and host tool: calls per minute and at once, requests per minute, a request of 1 MB, a reply of
  8 MB, the call time-out. A server that takes no input for 30 s is stopped.
- Not started when its program, scripts, interpreter or a folder in its variables can be changed by Everyone,
  Authenticated Users, Users or Interactive, belongs to another account, or lies below a folder they may rename or
  re-permission: the gateway would run their code as its own account. Checked at start-up, every minute and right
  before every start; permissions that cannot be read count as a reason. **A Node program** looks for a module it does
  not find in every `node_modules` folder up to the root of the drive - and every account may create `C:\node_modules`
  by default: create that folder (empty) and let only administrators change it, or the gateway says so and does not
  start the server. A Python's folder and the folder above it (`pyvenv.cfg`) are checked too.
- The server's `PATH` keeps only folders no other account can change or replace, and variables that steer an
  interpreter to other code (`NODE_OPTIONS`, `PYTHONPATH`, `PYTHONHOME` and the like) are not passed on from the
  gateway's environment; the server is started suspended and resumed only once it is in its kill-on-close jobs.
- In the activity log as `sandbox.hosttool`: member, host tool, tool, decision and duration - never the arguments or
  the result; per member the first 30 records of a minute one by one, the rest as one summary. The server's own error
  output goes to `logs\host-tool-<name>-<member>.log`.
- Members on the AppContainer backend, members without the sandbox and administrators do not get host tools (the team
  page says so; administrators use their own extensions).

**What to lend - and what not.** A lent tool acts outside the sandbox, with the rights of the gateway's Windows
account, for the member. Lend a tool only if nothing a member can put into its arguments reaches this machine's files,
programs or network beyond what the tool is for: a search in an index, a record by its id, calls to one fixed web
service. **Never lend a tool that takes a file path** (it could read or upload any file the gateway's account can
read), **a URL** (it could reach this machine's and your network's services) **or a command**. Keep servers that fetch
web pages, run code or work on files inside the sandbox as ordinary extensions (Shell, and a Python or Node in
`sandbox.read_dirs`, 11.6). A server that keeps state in the gateway account's user profile shares it between members.

**Credentials**: a host tool uses the credential its server already uses for you (its own password-store lookup or
configuration). Change it there and members get the new one with the server's next use - nothing is copied anywhere.
The server's own audit, if it keeps one, shows the gateway's account; who asked is in the activity log.

## 12. Workers

Admin > System lists every worker with its state (`stopped`, `starting`, `ready`, `crashed`), PID and port, uptime,
connected clients, active runs, loaded chats (chats whose agent, with all the profile's stdio MCP servers, the worker
holds; the tooltip says when idle ones are unloaded, or why they are not), whether it owns the scheduler, restart count
and last error. It refreshes every
10 seconds and offers **Restart** and **Stop** per worker. The page also shows the gateway and goose versions, the
goose binary, the OS account and integrity level, the profiles root, the native root and whether Goose Desktop is
running.

| Behaviour | Details |
|---|---|
| Start | on first use (sign-in, opening the UI, a REST call that needs Goose), or at gateway start / by the monitor for profiles with schedules. Command: `goose serve --host 127.0.0.1 --port <random> --platform desktop [--enable-scheduler]`, with a random secret in `GOOSE_SERVER__SECRET_KEY`. |
| Ready check | the gateway polls `http://127.0.0.1:<port>/status` until it answers, for at most `goose.start_timeout_seconds` (45) |
| Idle shutdown | the monitor (every 15 seconds) stops a worker after `goose.idle_minutes` (30) without browser clients, active runs, open questions or scheduler duty |
| Crash restart | a crashed worker is restarted with exponential backoff (2, 4, 8 ... seconds, at most 5 minutes) while browsers are connected or it owns a scheduler with jobs; otherwise it starts again on next use |
| Pending restart | after a profile change (section 9.6) or a scheduler hand-over (section 13), when no run is active |
| Stop by admin | Admin > System > Stop: in-flight calls fail with "stopped by an administrator"; the worker starts again when the user connects |
| Restart by admin | Admin > System > Restart: active runs are interrupted (the UI asks for confirmation) |
| Process tree | stopping a worker also stops its MCP server processes (`taskkill /T`) |
| Idle chats | Goose keeps a chat's agent and MCP servers until the chat is closed. The gateway closes (unloads) a chat idle for `goose.session_unload_minutes` (30), and the least recently used idle ones while a worker holds more than `goose.max_loaded_sessions` (12). Never a running chat, one with a question, queued messages or steers, or the chat a tab shows. Opening an unloaded chat loads it again (its extensions start, a few seconds); a message to it is held until it is loaded. Needs a Goose whose `initialize` offers `session/close` (1.57 does) |
| Orphaned MCP servers (Windows) | Goose ends only a released server's direct child; a launcher's child (uvx, npx, a venv's python) survives. The orphan reaper ends such a process in the worker's job once it has been cut off from the worker's goose for `goose.orphan_grace_seconds` (120); only processes it saw as part of a configured stdio extension's tree. Audited as `worker.orphan_ended` (command line, secrets masked). `goose.orphan_reaper: false` turns it off |
| Concurrency | `max_concurrent_runs` per profile for non-admins |

Worker output goes to `<system_dir>/logs/worker-<username>.log` (section 18).

## 13. Schedules and the native scheduler

Schedules are created by users on the Schedules page (needs the `schedules` permission) and are run by Goose's own
scheduler inside the worker. A worker runs the scheduler when it is started with `--enable-scheduler`:

| Profile | `goose.native_scheduler` | Scheduler runs in the gateway's worker |
|---|---|---|
| isolated | ignored | when the member's team allows schedules (1.26.0; before: always); an administrator's isolated profile always |
| native | `on` | always |
| native | `off` | never (schedules run in Goose Desktop, or not at all) |
| native | `auto` (default) | only while Goose Desktop is not running |

- In `auto` mode the gateway checks for Goose Desktop.
  When Desktop starts or stops, the native worker is restarted once no run is active, which hands the scheduler
  over. If detection fails, the gateway assumes Desktop is running, so jobs never fire twice.
- A worker whose profile has jobs in `data/schedule.json` and that owns its scheduler is started even when nobody is
  connected, is never stopped for idleness, and is restarted after a crash.
- When the gateway does not own the scheduler, the Schedules page shows "The scheduler is not active in this Goose
  Web instance" with the reason, and schedules are read-only there.
- **Each person's schedules are their own (1.27.1).** A member's schedules, their recipes
  (`data\scheduled_recipes\`) and every run live in the member's profile and run in the member's worker; each run is
  a chat in that member's chat list only, in the member's workspace (as for the sandboxed backends; a member
  without the sandbox got runs in the profile root before 1.27.1 and could not open them). The member reads a run's
  output and continues it like any chat once it has finished; a message or edit while the scheduled job still
  writes the chat is refused (`-32011`). Goose creates runs in the Auto approval mode: in a team without Auto the
  member picks an allowed mode before continuing a run. A member's worker starts in the workspace only when it has
  no Goose plugins (`.agents\plugins`) or the member has `allow_shell` - the rule for starting a chat there; else it
  starts in the profile root and the gateway log says why. Administrators see a member's runs only through the
  usual "view this user's chats". To let a team's members schedule, switch **Schedules** on for the team.
- The gateway must be running for schedules to fire. With the Windows logon task, that means the gateway user must
  be signed in.
- Disabled users' workers are not started at gateway start, so their schedules do not run.

## 14. Notifications and webhooks

Users can be told when an agent needs them, finishes, or fails (events `needs_you`, `done`, `error`):

- **Browser notifications and a sound**, configured by each user in their settings.
- **A personal webhook**, which needs the `notify_webhook` permission (admins always have it). The user sets an
  `http://` or `https://` URL (at most 500 characters) and the events.

A webhook is sent only when no open tab of that user is watching the session. URLs containing `ntfy` receive a
plain-text message with `Title`, `Tags`, `Click` and `Priority` headers (ntfy style); all other URLs receive JSON:

```json
{ "event": "done", "title": "Goose finished", "message": "<chat title>: <last text>",
  "url": "https://goose.example.org/#/chat/<session id>", "agent": { "...": "..." } }
```

The link is included only when `server.public_url` is set.

SSRF guard: every address the webhook host resolves to must be a public internet address. Loopback, private
(RFC 1918, IPv6 ULA), link-local, carrier-grade NAT, reserved, multicast and unspecified addresses, including IPv4
addresses embedded in IPv6, are refused - when the webhook is saved (`400 webhook_blocked`) and again when it is
sent (logged as "webhook refused"). The request goes to the checked IP address, redirects are not followed, proxy
environment variables are ignored, and the timeout is 8 seconds.

To allow internal targets such as a self-hosted ntfy on the LAN:

```yaml
notify:
  allow_private_targets: true
```

This lets every user with `notify_webhook` make the gateway send requests into your internal network, so turn it on
only if you need it, and grant `notify_webhook` sparingly.

## 15. Herd view, peers and viewing another user's chats

The Herd page lists live agents with their state (`working`, `needs_you`, `done`, `idle`, `error`). Agents keep
running after a tab is closed.

- Admins can switch on **All users** to see every profile's agents.
- **Herd peers** (Admin > Settings > Herd peers) add agents from other goose-web gateways. Each peer has a name, a
  URL and an API token of a user on that gateway; the gateway calls `<url>/api/herd` with that token and shows that
  user's agents. Peer data is shown only to admins signed in through the browser, peers are not queried
  recursively, and peer tokens are masked when the settings are read. Use a token of an account whose agents admins
  may see.
- **Open their Herd / chats** (Admin > Users > actions menu) opens a new tab connected to that user's profile
  (`/?profile=<username>`). Only admins can do this. It is recorded as `ws.impersonate`, and calls made on another
  user's profile are recorded as `acp.*` entries in the audit log. Reading the read-only copy of one of their chats
  (when Goose cannot open it) is recorded as `transcript.view`.

### 15.1 Working elsewhere (since 1.16.0)

The native profile is shared with Goose Desktop, the goose CLI and Goose's scheduler on the same Windows account (and
with Windows scheduled tasks that run `goose run`). Administrators whose own profile is the native one see what those
programs are running, read-only: a **Working elsewhere** group in the sidebar, a section in the Herd and a counter
("*n* elsewhere"). In the sidebar's folder list, the sessions of one job (the grouping rule below) are one row too
(since 1.18.1): the job's name, the newest session, and a count that lists the others. Members never see it (the gateway sends it only to administrator tabs of a native profile).

- **Source.** The profile's `data\sessions\sessions.db`, read with a read-only connection (`mode=ro`, `query_only`,
  0.5 s busy timeout, closed at once - never a write, never a long lock; Desktop and the CLI keep writing it). The
  gateway only `stat()`s the file every `elsewhere.poll_seconds` (20 s) and queries it when it changed, and only while
  an administrator has Goose Web open. A few indexed queries per change; nothing when nobody watches.
- **Running / finished.** Running = the last message is an assistant tool request (a tool runs; long tool calls write
  nothing - up to `stale_minutes`, 30), or a prompt / tool result the model has not answered yet (up to
  `active_minutes`, 5; a cancelled run ends like that too). Otherwise finished: it leaves Working elsewhere and goes
  to Done (below). Activity is the time of the newest message. Chats Goose Web itself is running or wrote
  (prompt, end of a turn, edit) at most two minutes before their last message are not "elsewhere"; viewing a chat does
  not change that. Sub-agent sessions count for their parent; chats without messages are not listed.
- **Done (since 1.16.0).** Every session that *finished* elsewhere - a run that was working
  elsewhere and went idle, and one created and finished between two polls (a short `goose run`) - joins the Herd's
  **Done** column (and the sidebar's "done" counter and the tab badge), next to Goose Web's own finished chats. It stays
  there until an administrator interacts with it **in Goose Web**: opens it (opening any session of a grouped entry
  clears the whole entry), clicks **Clear** on its card, or **Mark all read** (Done column header; also clears Goose
  Web's own done chats). Opening it in Goose Desktop or the CLI cannot be seen by the gateway and does not clear it.
  A job's sessions are ONE Done entry with a count (a job's many runs are one card, the newest ten
  listed); at most `max_items` (40) entries, the oldest is dropped (marked read) beyond that. The markers are stored
  in the gateway database (`chat_state`, session `~elsewhere`, kind `done`: groups, a watermark and the ids already
  read), so they survive a refresh, other devices and a gateway restart. Sessions that finished while nobody had Goose
  Web open are found at the next sign-in (the read starts at the watermark, at most `done_hours`, 24, back). At the
  very first start nothing older is imported (no backfill of history). A session that starts working elsewhere again
  leaves Done and comes back when it finishes.
- **Grouping.** Sessions with the same schedule id, or the same name without its trailing date/number in the same
  working folder, are one entry with a count and the newest session (a job that ran `goose run` many times
  is one line).
- **Privacy.** The tab gets names, session ids, counts and times - no folders, no message content. Opening an entry is
  the normal chat view of the native profile.
- **Read-only.** While another program runs a chat, the message box is replaced by a banner, and the gateway refuses
  prompts and edits into it (`-32011`): two programs writing one session would corrupt it. Goose Web cannot stop or
  steer another program's run; stop it there (Goose Desktop, the console of the CLI, or the scheduled task).
- **Limits.** The gateway cannot see which program wrote a session, only that it was not Goose Web. A program killed
  in the middle of a tool call looks running until `stale_minutes` pass. After two gateway restarts within
  `stale_minutes`, a Goose Web chat that was interrupted in a tool call can appear as running elsewhere until then.
  A quiet session last written before the gateway started is not listed until it writes again.
- **Turn it off:** `elsewhere.enabled: false` (CONFIGURATION.md).

## 16. Audit log

**Admin > Audit log** shows the newest entries first, with filters for the user (prefix) and the action (substring),
and loads more as you scroll. Each entry has a time, user, client IP, action, target, details and a success flag.
Failed actions are highlighted.

Recorded actions:

| Area | Actions |
|---|---|
| System | `system.init`, `system.start`, `system.stop` |
| Sign-in | `auth.login` (success and failure), `auth.logout`, `auth.totp` (wrong code), `auth.ldap` (insecure LDAP refused), `auth.oidc` (OIDC failure), `user.oidc.bind`, `auth.password.weak` (existing password below the policy, change forced), `auth.ip.blocked`, `auth.ip.unblocked` (`"via": "cli"` from the console) |
| Own account | `user.password`, `user.totp.enable`, `user.totp.disable`, `user.token.create`, `user.token.delete`, `hints.personal.save`, `hints.native.save`, `prefs.update` (1.18.2: the changed, deleted and skipped preference NAMES - never values - the tab's client id and the new revision; a refused save is `ok=false` with `error`, for example `prefs_conflict`) |
| User admin | `user.create`, `user.update` (changed field names, never the password), `user.delete`, `user.reset_password`, `user.totp.reset` (two-factor reset, `"via": "cli"` from the console), `user.unlock`, `user.provision`, `user.team.directory` (directory sign-in matched several teams; the first was used) |
| Teams and hints | `team.create`, `team.update` (with `moved`: users moved here from another team), `team.delete`, `team.migrate.membership` (1.5.0 upgrade: a second team membership was dropped), `team.item.add`, `team.item.remove`, `user.item.add`, `user.item.remove`, `user.item.refresh` (1.27.0: providers for one person, section 9.9e), `hints.create`, `hints.update`, `hints.delete` |
| Settings | `settings.auth`, `settings.update` |
| Operations | `worker.restart`, `worker.stop`, `worker.orphan_ended` (the orphan reaper ended an MCP server process Goose had let go: profile, pid, extension, masked command line, seconds cut off; section 12), `hosttask.<action>`, `fs.upload` |
| Files page (1.28.0, section 9.9f) | `files.upload` (`{name, folder, size, sha256, chunked}`), `files.download` (`{size, sha256 of the bytes sent or sha256Omitted, range if resumed, status, route}`, written when sent; not for `HEAD`), `files.read` (`/api/fs/read`), `files.preview` (`{size, kind}`), `files.mkdir`, `files.rename` and `files.move` (`{from, to}`), `files.delete` (`{id, size, dir, sha256 and sha256Source if stored}`), `files.restore`, `files.purge` (by the system, after `files.recycle_days`; by an administrator with `early`), `files.recycle_conflict` (`{movedTo}`), `files.refused` (`ok=false`, `{route, error}`, once a minute per person, route and path); a refused upload is `files.upload` with `ok=false` (`{sha256Received, sha256OnDisk, refused}`); the path is the target. The one-time switch-on of the Files switches for existing teams is `team.update` by the system with `reason` |
| Agent calls | `acp.denied` (policy denials, with the reason), `acp.<method>` for sensitive methods (configuration, providers and secrets, recipes save/delete, schedules create/delete, apps import/delete, sources, tool permissions, direct tool calls, adding session extensions, defaults, session delete) and for every call on another user's profile, `acp.answer` (answers to permission prompts and forms, with the choice) |
| Agent tool calls (1.31.0, spec 048) | **`agent.tool`** when the agent starts a tool call - `profile`, `sessionId`, `callId`, `tool`, `extension`, `kind`, `title`, `status`, `sandbox` and `container` (the MXC container the worker runs in), `args` (a sanitized preview of the arguments: secret-looking keys redacted, 400 characters, tool arguments only) and `locations` - and **`agent.tool.end`** when it completes or fails: `callId`, `tool`, `status`, `durationMs`, `resultChars` (**the size of the result only, never its text**), `sandbox`, `container`. Each record is attributed to the profile's owner (the person logged into Goose Web) and its client IP, not the gateway's service account - an MXC container runs under the gateway's own account, so this is what ties its actions to the member. `sandbox.start` (below) records the container itself |
| Sandbox | `sandbox.start` (1.31.0, spec 048: a sandboxed worker came up - the member as user, `backend`, `container`, `pid`, `network`, `proxyPort`, `scheduler`, `readwritePaths` / `readonlyPaths` / `deniedPaths` (counts), `policyFile`, `log`; on Windows AppContainer the `containerSid` and the grant count), `sandbox.unavailable` (fail closed, with the reason), `sandbox.fallback` (MXC unavailable: started in AppContainer), `sandbox.grant.failed`, `sandbox.revoke`, `sandbox.narrow`, `sandbox.remove`. The member's egress proxy writes every decided destination to the **activity log** as `sandbox.egress` (section 18 and 11.6), not to the audit table |
| Admin access | `ws.impersonate`, `transcript.view` (an administrator read the read-only copy of a chat in another profile, with the session id) |
| Everyday use (1.11) | `chat.new` (with the folder), `chat.open`, `chat.prompt` (length and number of attachments - never the text), `chat.steer` (1.15, the same), `chat.cancel`, `chat.fork`, `chat.mode`; `settings.tls`, `tls.renewed` |

Retention: entries older than `logs.audit_days` (365) are deleted, and the table is kept to `logs.audit_max_rows`
(500,000) newest rows; both are applied at start and every `logs.check_minutes`. There is no export button; for
longer retention, copy entries out regularly through
`GET /api/admin/audit?limit=500&before=<id>` (admin token), from your database backups, or from the activity log
file (section 18), which a log shipper can collect.

The client IP is the proxy-reported address only for requests from `server.trusted_proxies`; otherwise it is the
TCP peer.

## 17. Windows tools: ownership check and host tasks

**Admin > Ownership check** scans a profile's `config` folder (up to 20,000 items) and lists files that are not owned
by the gateway's OS account. Such files are usually created by an elevated process and can lock Goose out of its own
configuration. Fix them from an elevated prompt with `icacls <path> /setowner <user> /T`, then stop running Goose
elevated.

**Admin > Host tasks** (Windows only) lists the host's scheduled tasks (except `\Microsoft\*`), with a warning for
tasks that run as a system account, with highest privileges, or with a non-interactive logon, because files they
create may not be owned by the user. Admins can run, end, enable and disable tasks the gateway user is allowed to
manage; each action is audited. The gateway never changes a task's principal. Restrict the list with
`host_tasks.path_filter`, or turn the view off:

```yaml
host_tasks:
  enabled: false
```

## 18. Logs

| Log | Location | Rotation |
|---|---|---|
| Gateway | `<system_dir>/logs/gateway.log`, and stderr when there is a console (not under the Windows logon task, which uses `pythonw.exe`) | `logs.gateway_file_mb` (10 MB) x `logs.gateway_files` (5) |
| User activity | `<system_dir>/logs/activity.jsonl`: one JSON line per event - `ts` (UTC), `user`, `uid`, `ip`, `action`, `target`, `ok`, `detail`. Every audit event (section 16) plus browser connections (`ws.connect`, `ws.disconnect` with the duration and why it ended: `reason` `client` = the browser closed it, `queue-full` = a tab that never read its responses, `kick` = signed out / disabled / deleted, `error` = a send or receive failed, `shutdown` = the gateway stopped). Prompt text is never logged. `logs.activity: false` turns it off. | `logs.activity_file_mb` (20 MB) x `logs.activity_files` (10) |
| Worker (Goose stdout/stderr) | `<system_dir>/logs/worker-<username>.log`; each start writes a `==== <time> start serve ... root=<profile>` line | above 10 MB at a worker start it is rotated (3 old files); a running worker's log that passes a tenth of the budget is copied to `.1` and emptied in place |
| Goose's own logs | `<profile>/state/logs/` (or `data/logs/`) of every isolated profile, or the native profile's log folder | Goose; and the disk budget below |
| Audit | in the database (section 16) | `logs.audit_days`, `logs.audit_max_rows` |

**Disk budget.** All of these together stay under `logs.max_disk_percent` (0.5 %) of the disk volume that holds
`<system_dir>` - for example 2.4 GB on a 476 GB disk. At start and every `logs.check_minutes` (30) the gateway adds
up the gateway logs, the activity log, the worker logs and the Goose logs of the isolated profiles; above the budget
it deletes the oldest files that are not in use (never the current `gateway.log` / `activity.jsonl`, never a file
written in the last five minutes) until the total is under 90 % of the budget. The native profile's Goose logs are
shared with Goose Desktop and the CLI and are left alone unless `logs.include_native_goose_logs: true`. Files that do
not look like logs are never touched. **Admin > System > Logs & activity** shows the usage, the budget and the last
cleanup; `goose-web check` prints it too.

**Admin > Logs** shows the tail of the gateway log or any worker log (200 to 2000 lines, filter, auto-refresh,
copy). Set the log level with the environment variable `GOOSE_WEB_LOG_LEVEL` (for example `DEBUG`; default
`INFO`). Logs can contain user names, IP addresses, folder paths and error text; protect them like the database.

### 18.1 Forwarding logs to Splunk (Universal Forwarder) or another SIEM

**Where:** everything worth forwarding is in one folder, `<system_dir>\logs`. By default that is
`<profiles_root>\_system\logs`; with the installer's default profiles root that is
`C:\Goose_Web_Profiles\_system\logs`. `goose-web check` prints
`profiles root`. The path can be changed with `paths.system_dir`. Forward from the gateway machine itself: the
gateway writes plain files, with no syslog or HTTP output.

| File (in `<system_dir>\logs`) | Forward? | Suggested sourcetype | What it is for |
|---|---|---|---|
| `activity.jsonl` and `activity.jsonl.1` ... `.10` | **Yes - the security feed** | `goose_web:activity` | One JSON object per line: who did what, when, from where. Every audit event (sign-ins, failed sign-ins, IP blocks, admin and security changes, refused agent calls `acp.denied`) plus chat activity and browser connections. Prompt text is never in it. |
| `gateway.log` and `gateway.log.1` ... `.5` | Yes - operations | `goose_web:gateway` | Gateway start/stop (`Goose Web <version> ready`), warnings, errors with Python tracebacks (multi-line), log-budget runs. |
| `worker-<user>.log` | Optional | `goose_web:worker` | Each agent worker's start line (`==== <time> start ...`) and Goose's stdout/stderr - crashes and failed extension starts. |
| `worker-<user>.log.1`, `.2`, `.3` | No | - | Copies made when a worker log is rotated; their content was already read from the live file. |

**Do not forward** Goose's own logs inside the profiles (`<profiles_root>\<user>\state\logs`, `...\data\logs`) or
the native profile's Goose logs: they can contain conversation content, model replies and tool output, and they
live in the users' (sandboxed) folders. Do not read the database for the audit trail: `activity.jsonl` already
carries every audit event.

**Permissions.** The log folder inherits a narrow ACL: administrators, SYSTEM and the gateway's account. A Universal
Forwarder running as Local System can read it as is. Splunk UF 9.1 and later installs by default as the
least-privileged virtual account `NT SERVICE\SplunkForwarder`, which cannot. Grant it read on the **log folder
only** (run as the gateway's account or an administrator):

```powershell
icacls "C:\Goose_Web_Profiles\_system\logs" /grant "NT SERVICE\SplunkForwarder:(OI)(CI)RX"
```

Never grant the forwarder `<system_dir>` itself (it holds the database and keys) or `<profiles_root>`. Goose Web
does not rewrite the log folder's ACL, so the grant survives upgrades and restarts.

**inputs.conf** (on the Universal Forwarder; replace the folder and the index):

```ini
[monitor://C:\Goose_Web_Profiles\_system\logs\activity.jsonl*]
sourcetype = goose_web:activity
index = goose_web

[monitor://C:\Goose_Web_Profiles\_system\logs\gateway.log*]
sourcetype = goose_web:gateway
index = goose_web

[monitor://C:\Goose_Web_Profiles\_system\logs\worker-*.log]
sourcetype = goose_web:worker
index = goose_web
```

**props.conf.** `activity.jsonl` is structured, so its stanza must be on the **forwarder**. The line-breaking and
timestamp rules for the other two belong on the **indexers** (or a heavy forwarder). The search-time lines go on
the search heads.

```ini
# Universal Forwarder (and the search heads, for KV_MODE/AUTO_KV_JSON)
[goose_web:activity]
INDEXED_EXTRACTIONS = json
TIMESTAMP_FIELDS = ts
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N%:z
KV_MODE = none
AUTO_KV_JSON = false

# Indexers / heavy forwarder
[goose_web:gateway]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)(?=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} )
TIME_PREFIX = ^
TIME_FORMAT = %Y-%m-%d %H:%M:%S,%3N
MAX_TIMESTAMP_LOOKAHEAD = 23
# gateway.log uses the gateway machine's LOCAL time without an offset: set its zone, for example
TZ = America/New_York

[goose_web:worker]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
TRUNCATE = 20000
```

**Time zones.** `activity.jsonl` `ts` is UTC with an explicit offset. `gateway.log` is the gateway machine's
local time without an offset, hence the `TZ` line. Worker logs mix Goose's own timestamps with the start lines.

**Rotation and the disk budget.** `gateway.log` and `activity.jsonl` rotate by renaming (`.1` is the newest copy),
which the trailing `*` in the monitor stanzas covers. The forwarder recognises a renamed file by its content and
does not index it twice. Worker logs are copied to `.1` and emptied in place, so only the live `worker-*.log` is
monitored. The log budget (section 18) deletes the oldest rotated files when all logs together pass
`logs.max_disk_percent`. A forwarder that has been stopped longer than the logs take to fill the budget loses what
was deleted in the meantime. Keep it running, or raise `logs.activity_files` / `logs.max_disk_percent`.

**Fields and example searches** (`activity`): `ts`, `user`, `uid`, `ip` (the real client address behind a trusted
proxy), `action`, `target`, `ok`, `detail`.

```
index=goose_web sourcetype=goose_web:activity action=auth.login ok=false | stats count by ip, user
index=goose_web sourcetype=goose_web:activity action IN (auth.ip.blocked, auth.ip.unblocked, acp.denied)
index=goose_web sourcetype=goose_web:activity action=user.* OR action=team.* OR action=sandbox.*
index=goose_web sourcetype=goose_web:gateway (ERROR OR WARNING OR Traceback)
```

Other SIEMs: forward the same three file patterns with any file-tailing agent. `activity.jsonl` is newline-delimited
JSON, and the gateway log is one line per event plus traceback continuation lines.

## 19. Backups and restore

### 19.1 What to back up

| Item | Default location | Why |
|---|---|---|
| Database | `<system_dir>/goose-web.db` (plus `-wal` and `-shm` while running) | users, password hashes, TOTP secrets, teams, policies, shared hints, team items, API token hashes, settings including the LDAP bind password, OIDC client secrets and peer tokens, audit log |
| Configuration | `<system_dir>/config.yaml` (or the file you pass with `--config`) | server, paths, goose and auth settings |
| Team library | `<system_dir>/library/` | team recipe files |
| Native hints backups | `<system_dir>/backups/native-hints/` | earlier versions of the admin's hints |
| Isolated profiles | `<profiles_root>/<username>/` | each user's chats (`data/sessions/sessions.db`), recipes, skills, extensions, providers and `secrets.yaml` |
| Archived profiles | `<profiles_root>/_deleted/` | profiles of deleted users |
| Native profile | `%APPDATA%\Block\goose` when bound to the existing profile (outside the profiles root); `<profiles_root>/appdata` on fresh installs | the admin's Goose profile |

The database and the profiles contain credentials. Encrypt and restrict backups like the originals. Since 1.15 the
database also holds messages users queued for a running chat (`chat_state`, plaintext, deleted when sent, removed
or older than 7 days; `secure_delete` is on since 1.15.1), so a database backup can contain prompt text: keep the
same retention for it. Since specs 039/040 it also lists the files uploaded through Goose Web (path, name, size,
chat) and when each chat was last used (`uploads`, `upload_links`, `chat_access`) - names, never file contents. A
retention sweep deletes chats and files, not your backups: keep backups no longer than the retention period if the
period is meant to bind them too.

### 19.2 Online backup of the database

The database uses SQLite in WAL mode. Do not copy `goose-web.db` alone while the gateway runs; use SQLite's backup
API, which produces a consistent copy:

```powershell
C:\GooseWeb\.venv\Scripts\python.exe -c "import sqlite3,sys; s=sqlite3.connect(sys.argv[1]); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()" C:\Goose_Web_Profiles\_system\goose-web.db D:\Backups\goose-web.db
```

### 19.3 Full backup

Goose writes each profile's `sessions.db` while workers run. For a fully consistent backup of the profiles, stop
the gateway (which stops all workers), copy the profiles root, the native profile and the configuration, and start
it again:

```powershell
Stop-ScheduledTask -TaskPath '\GooseWeb\' -TaskName 'GooseWeb_Gateway'
robocopy C:\Goose_Web_Profiles D:\Backups\Goose_Web_Profiles /MIR /COPY:DAT /R:1 /W:1
robocopy "$env:APPDATA\Block\goose" D:\Backups\goose-native /MIR /COPY:DAT /R:1 /W:1
Start-ScheduledTask -TaskPath '\GooseWeb\' -TaskName 'GooseWeb_Gateway'
```

### 19.4 Restore

1. Stop the gateway.
2. Put back the profiles root, the native profile and the configuration.
3. When you restore `goose-web.db`, delete any `goose-web.db-wal` and `goose-web.db-shm` files next to it that do not
   belong to the restored copy.
4. Restore files as the gateway's OS account (or fix ownership afterwards), so the gateway and Goose can write them.
5. Start the gateway and run `goose-web check`.

## 20. Upgrades

### 20.1 Windows: `scripts\upgrade.ps1`

One command, run as the gateway's normal (non-elevated) Windows user in the install folder:

```powershell
cd C:\GooseWeb
powershell -ExecutionPolicy Bypass -File scripts\upgrade.ps1            # newest commit of the current branch
powershell -ExecutionPolicy Bypass -File scripts\upgrade.ps1 -Ref v1.6.0   # a specific tag or commit
```

It finds the gateway task and its `config.yaml`, refuses while an agent is running (`-Force` overrides; `-WaitHours 12`
waits instead, checking every minute; see "Is anything running?" below), backs up the
database (online SQLite backup) and `config.yaml` to `<profiles_root>\backups\upgrade-<time>\` **before** anything
changes, updates the code (`git pull --ff-only`, or `git checkout <Ref>`), installs the locked dependencies (with
`uv` when available - Goose ships it in `%LOCALAPPDATA%\Goose\bin` - otherwise pip), installs the Prompt Guard 2 model when it is missing (`guard install-model --if-missing`; a warning
when it cannot) and the MXC executor when it is missing (`sandbox install-mxc --if-missing`; a warning when it
cannot), runs `goose-web check`, and only
then restarts the task and waits for `/healthz`. It prints the version before and after. Settings are never
touched: the task, the firewall rule, `config.yaml`, the database content (schema migrations run when the new
version opens it, after the backup), user profiles and Goose's own folders stay as they are. If any step fails it
stops; up to the restart, the gateway keeps running the old version. The log is in `%TEMP%` (`-Log FILE` to
choose).

- ZIP install (no git): unpack the new release over the install folder, then `upgrade.ps1 -NoGit`.
- From 1.5.x or older (no `upgrade.ps1` yet): `git -C C:\GooseWeb pull --ff-only`, then
  `scripts\upgrade.ps1 -NoGit`.
- 1.6.0 no longer looks for goose in `C:\Goose\dist-windows\resources\bin`. If `check` reports
  `[!!] goose binary: goose (not runnable)`, run `scripts\install.ps1 -GooseBinary <path to goose.exe>` (keeps
  everything else, does not register a second task) and then `upgrade.ps1 -NoGit`.
- Upgrading from a chat that runs through this goose-web (an agent doing it for you): add `-Detached -WaitHours 12`.
  The script starts itself outside the chat's process tree after `-DelaySeconds` (60) and returns; otherwise the
  restart would end the chat's shell before the gateway is started again. The calling chat's own turn counts as
  running, so the upgrade waits until it has ended. Read the log afterwards.

**Is anything running? (since 1.16.0).** A restart ends every running turn (Goose cancels a run when its worker
stops). Before 1.16 the scripts sampled the workers' CPU, which misses a turn that waits for a long tool call or a
sub-agent (no CPU at all). Now they ask the gateway:

```powershell
.venv\Scripts\python.exe -m goose_web --config <config.yaml> gateway status          # exit 0 idle, 3 busy
.venv\Scripts\python.exe -m goose_web --config <config.yaml> gateway drain --seconds 180   # refuse new prompts: exit 0 done, 5 not done
.venv\Scripts\python.exe -m goose_web --config <config.yaml> gateway undrain        # exit 0 done, 5 not done
```

`status` lists every running turn in every worker (prompts in flight - also long tool calls and sub-agents - pending
permission requests and questions, direct tool calls, prompts being checked, jobs of Goose's scheduler running inside
a gateway worker), with user, chat id, title and since when. `drain` makes the gateway refuse new prompts for the given
time and tells every open tab ("Goose Web restarts for an update in a moment"); the upgrade drains right before its
last check and the restart, so no turn can start in between. The answer comes through files in `<system_dir>\run\`
(no network port, no credential). A gateway older than 1.16 does not answer; then the herd marks in its database say
which chats run, and it cannot drain. Exit codes (since 1.18.1): only `status` reports busy (3); `drain` and
`undrain` exit 0 when the gateway applied them - also while a turn runs, which `status` then shows - and 5 when they
were not applied (no answer, or a gateway older than 1.16). Before 1.18.1 `drain`/`undrain` exited 3 whenever
something ran, although the action had worked. Scripts drain, then ask `status`. Chats that were running anyway (`-Force`) show *Interrupted: Goose Web restarted
while this chat was running* after the restart.

After the upgrade, ask users to reload the page (a hard refresh if the old UI still shows, see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md)).

**From the browser (since 1.29.0, spec 044).** Admin > Settings > **Updates** shows the installed version and where
updates come from; **Check for updates** asks the repository for its release tags (`v<major>.<minor>.<patch>`, with
`git ls-remote`: nothing is written to the clone), and **Update to <version>** - after you enter your password again
(an account without a password here: a current authenticator code) - starts exactly this script in the background:
`scripts\upgrade.ps1 -Ref <the release's commit> -Detached -WaitHours <update.wait_hours>`. Everything above then
happens as described: it waits until nothing runs (up to 12 hours by default; it never interrupts chats), backs up,
updates, checks and restarts; if a check fails the gateway keeps running the current version. The page shows the
script's progress lines and result, also after the restart, and the outcome is audited (`update.start`, then
`update.done` / `update.failed` at the next start; `update.check`). `goose-web update check|status` does the same from
the command line. Rules: only a release NEWER than the running one is offered (downgrade with the script); updates come
only from `update.repository` on `update.host` (config.yaml; default github.com - the same owner/name on another
host, a local or a network path is refused), and the install folder's git `origin` must be that repository; the exact
commit the check found is installed, so a tag moved in between cannot swap the code; one start (and one password
check) runs at a time; five wrong passwords in 15 minutes lock the button for that administrator for 15 minutes (in
memory: a restart resets it); a gateway running elevated, or an install that is not a git clone, is told why it
cannot update this way. Git is run from an absolute folder on PATH (one with a drive letter or a UNC path), never from
the working directory. An origin URL with `#`, `?`, whitespace, a backslash or `::` (git's remote-helper form) is
refused: git may connect to another host - or start another program - than the one it seems to name. Only
`https://`, `ssh://` (also `git+ssh://`) and `user@host:path` URLs name a host (the scheme spelled in lower case, no
`%` in the URL); `http://`, `git://`, `file://` and other schemes do not. For the ssh forms the host is the
`HostName` your `~/.ssh/config` gives the (lower-case) alias, and Goose Web reads only a plain file: ASCII, no quotes,
`#` only for whole-line comments, `Host` blocks with simple patterns (letters, digits, `.`, `_`, `-`, `*`, `?`, a
leading `!`), `HostName` (with `%h`), and options that neither change the destination nor start a program (`User`,
`Port`, `IdentityFile`, `IdentitiesOnly`, `IdentityAgent`, `AddKeysToAgent`, keep-alive and timeout options, ...).
Anything else - `Match`, `Include`, `ProxyCommand`, `ProxyJump`, `LocalCommand`, `CanonicalizeHostname`, ... - and
the origin names no host, so the update is refused: use an `https://` origin. The system-wide ssh_config files are
not read. **What the host check is for:** it catches a wrong or misconfigured origin. It is not a boundary against
someone who can write the gateway account's files (`~/.ssh/config`, `~/.gitconfig`, the install folder's
`.git/config`, its code): such a person can change Goose Web directly. Trust: the code comes from the configured repository over git, as with `git
pull`. `update.require_signed_tags: true` also requires `git verify-tag` on the tag ref to pass AND the signed tag
object to carry exactly the release's name and point at exactly the commit that is installed. Any key in the gateway
account's GnuPG keyring counts as a valid signer, so keep only the release signer's key there.
**Since 1.30.0 the page updates both halves of the stack, and either can be forced.** It shows **Goose Web** and
**Goose** (the `goose.exe` the gateway runs on) side by side, each with its own check and its own button. The
Goose half runs this box's own installer - `goose_update.script` in config.yaml; nothing is guessed - pinned to
the version the check found, and it refuses with the reason when `C:\Goose` is not writable by the gateway's
account (the one-time ACL fix in the runbook) instead of replacing some files and not others.

Besides the password, each confirmation carries a **force** switch: without it the update waits until nothing
runs (the AppContainer and Goose Web halves up to `update.wait_hours`, 12 h by default); with it the restart or
the binary swap happens now. The dialog names the chats that will be interrupted (read from the herd at that
moment), the audit line records `force: true`, and the page says afterwards that the run was forced. Nothing
else changes: permissions, the exact commit, and the repository checks above apply to a forced run exactly as
to a waiting one.

An install that is not a git clone (a maintainer deployment such as this box) is told so and keeps using its
own path (`maintainer\deploy-detached.ps1`) for Goose Web - but the Goose half still works, because it does not
depend on the clone.

`update.enabled: false` hides the button's action.

Database schema changes are applied automatically when the gateway (or a console command) opens the database; the
version is kept in the `meta` table (`schema_version`, currently 4). Column migrations only add nullable columns
and indexes. The upgrade to 1.5.0 also converts team policies and memberships once (section 9.8), so back up the
database first. Keep the pre-upgrade database backup as your rollback path.

#### Linux: `scripts/upgrade.sh` and the Update button (since 1.31.0)

The Linux twin of `upgrade.ps1`, same contract and same rules:

```bash
bash /opt/goose-web/scripts/upgrade.sh -Ref <40-hex commit> [-Detached] [-WaitHours N] [-Force] [-Log PATH]
```

Steps: read the installed version -> wait for idle (`gateway status`: 0 idle, 3 busy; every 15 s up to
`-WaitHours`, default 12, max 72; `-Force` skips) -> back up `config.yaml` and `goose-web.db` (+ `-wal`/`-shm`) to
`<system_dir>/backups/pre-upgrade-<YYYYmmdd-HHMMSS>/` (newest 10 kept) -> `git fetch --tags origin`,
`git checkout --detach --force <Ref>`, verify HEAD -> `pip --require-hashes -r requirements.lock`,
`pip --no-deps -e` -> `guard install-model --if-missing` (since 1.32.1; a warning when it cannot) ->
`sandbox install-mxc --if-missing` (a warning when it cannot) -> `goose-web check` (warning) ->
`systemctl restart goose-web` -> `/healthz` on `server.port` up to 120 s. The Update button's worker runs the
installation's current `upgrade.sh`, the one of the version being replaced: an update from 1.31.0 or 1.32.0 to
1.32.1 has no model step - run `guard install-model --if-missing` once afterwards (9.10). Every line is `[HH:MM:SS] ...` in the log
and the result is `] Upgraded <old> -> <new> (commit <short>)` or `] FAILED: <reason>`. `flock` on
`<install>/.upgrade.lock` allows one upgrade at a time. Environment overrides: `INSTALL_DIR`, `CONFIG`, `VENV`,
`SERVICE_NAME`, `PORT_OVERRIDE`. Run it as the gateway's own unprivileged account, as the Update button's worker does
(`sudo -u goose bash /opt/goose-web/scripts/upgrade.sh -Ref <40-hex commit>`): it does not check this itself (only the Update button
refuses, while the gateway runs as root), and run as root its git and pip leave root-owned files in the clone and the virtualenv. (Corrected 2026-12-25: this said it
refuses root.)

**From the browser** (Admin > Settings > Updates, the **Goose Web** half): `selfupdate` runs
`/bin/bash scripts/upgrade.sh -Ref <commit> -Detached -WaitHours N [-Force] -Log <system_dir>/logs/update-<ts>.log`.
`-Detached` writes the request file `<system_dir>/update/request.json` (`REF=`, `WAIT_HOURS=`, `FORCE=`, `LOG=` -
never a command, written atomically by rename); the fixed root-owned `.path` unit `goose-web-upgrade.path` starts
the oneshot `goose-web-upgrade.service`, which runs `/usr/local/lib/goose-web/upgrade-worker.sh` as the `goose` user
in its own cgroup (so the gateway's restart cannot kill it). The worker validates the request (40-hex commit, numeric
wait, 0/1 force, log file inside `<system_dir>/logs`) and runs `scripts/upgrade.sh` without `-Detached`. The polkit
rule `50-goose-web.rules` lets the `goose` user restart, start or stop `goose-web.service` only - the worker runs
`systemctl restart goose-web`. Without the installed worker unit (a host without systemd), `-Detached` falls back to
a `setsid` session that the restart may kill; run `upgrade.sh` by hand there. `bash` and `git` on `PATH` are
required; the clone's `origin` must be `update.repository` on `update.host` as on Windows. `goose-web update
check|status` works the same.

**Linux: the Goose half (since 1.31.0, spec 049).** The **Goose** block works on Linux too: **Check for updates**
reads the newest `goose` release and picks this host's asset (`goose-x86_64-unknown-linux-gnu.tar.gz` or
`goose-aarch64-unknown-linux-gnu.tar.gz`). **Update to <version>** behaves according to where `goose.binary` is
(an absolute path is required):

- **Folder writable by the gateway account** (for example `~/.local/bin/goose`): the gateway downloads the asset
  into `<system_dir>/goose_update/stage-<ts>/` (0700), checks its SHA-256 against the release asset's own `digest`,
  extracts its one `goose` file, runs it once to confirm it reports the requested version (a mismatch, a missing
  digest, an archive with links or `..` entries, or another version: refused, nothing is installed), copies it to a
  temporary file in the binary's folder (chmod 0755) and renames it over the binary atomically. Log
  `[HH:MM:SS] ... FINISHED <version>`, state written, `update.goose.done` audited at once, workers marked for restart.
- **Root-owned folder** (the usual `/usr/local/bin/goose`): the gateway writes the request file
  `<system_dir>/update/goose-request.json` (`VERSION=` and `LOG=` only - never a command, a path, a URL or a hash;
  written atomically 0600). The fixed, root-owned `.path` unit `goose-web-goose-update.path` starts the oneshot
  `goose-web-goose-update.service` (root; `scripts/install.sh` installs both and
  `/usr/local/lib/goose-web/goose-update-worker.sh` from `scripts/goose-update-worker.sh`). **The unit pins the
  only path and repository the worker will ever use**: `Environment=GOOSE_UPDATE_BINARY=` (`install.sh --goose-binary
  PATH`; default `/usr/local/bin/goose`) and `Environment=GOOSE_UPDATE_REPO=` (`install.sh --goose-update-repo
  OWNER/NAME`; default `block/goose`). They come only from the operator who runs `install.sh` - never from
  config.yaml, which the service account owns (a re-run of `install.sh` therefore cannot be steered by the gateway's
  account). Set `goose.binary` in config.yaml to the same path so the Updates page matches the pin (a mismatch is
  shown with that reason). The worker removes the request first, validates `VERSION` (shape) and `LOG`
  (`<system_dir>/logs/goose-update-*.log`), then **itself** asks GitHub for the newest release of the pinned
  repository, requires the tag to be `v<version>`, finds the asset by exact name for `uname -m`, requires the
  release's `digest` (`sha256:<hex>`) and a plausible size, downloads it with `curl --proto '=https'` (URL must be
  on `https://github.com/`), checks the downloaded size and SHA-256, requires the archive to hold exactly one plain
  `goose` file (nothing else), installs it root:root 0755 in a temporary name beside the binary, confirms
  `--version` reports the requested version, renames it over the pinned binary atomically, and writes
  `[HH:MM:SS] ... FINISHED <version>` (or `FAILED: <reason>`) to the log. A request the gateway's account could
  forge can therefore only ask root to install the newest official release of the pinned repository at the pinned
  path. The gateway keeps serving: the page polls, and `gooseupdate.poll` (also the maintenance loop every 30 min)
  finalizes and audits `update.goose.done` / `update.goose.failed` once the log shows the end; the live workers are
  then marked for restart.
- **Listed with a reason** (nothing offered): `goose.binary` is not an absolute path; the folder is root-owned and
  the worker is not installed, or the worker is pinned to a different path (run `scripts/install.sh` again - it
  rewrites the unit for the current `goose.binary`); or the release has no asset with a digest for this machine.

After a successful start every live worker is marked for restart (`restart_pending`): the worker monitor restarts
it when its current run ends, so it loads the new binary. The gateway's own "Goose version" display refreshes at the
next gateway restart. **Force** is accepted and recorded (on Linux it changes nothing else: the worker replaces the
binary as soon as it starts). `update.goose.done` / `update.goose.failed` carry `from`, `to`, `by`, `force` and
`installed` as on Windows.

### 20.2 Updating Goose

**From the browser (since 1.30.0; on Linux since 1.31.0, spec 049).** Admin > Settings > Updates, the **Goose**
half: **Check for updates** asks GitHub for the newest published release (`goose_update.repository`), and **Update
to <version>** - after you enter your password again - runs that box's own Goose updater pinned to the version the
check found.

- **Windows**: `goose_update.script` with `-Version <version>` (and `-Force` if you chose it). The three refusals
  are honest and happen before anything runs: no installer configured, `C:\Goose` not writable (the ACL
  precondition), or the newest release is not newer than the installed one.
- **Linux**: the release's `goose-x86_64-unknown-linux-gnu.tar.gz` (or `aarch64`) for this host, SHA-256 checked
  against the release asset's `digest`, its `goose` checked to report the requested version. A `goose.binary`
  folder the gateway account can write is replaced by the gateway itself; a root-owned folder
  (`/usr/local/bin/goose`) goes through the fixed root-owned oneshot `goose-web-goose-update.service`
  (`scripts/goose-update-worker.sh`, installed by `scripts/install.sh`), which does the download, checks and
  install itself from the binary path and repository pinned in its unit, via the request file
  `<system_dir>/update/goose-request.json` (see 20.1, "Linux: the Goose half"). After a successful start, every
  live worker is marked for restart and loads the new binary when its run ends. Refusals: the folder is not
  writable and the worker is not installed (or pinned to another path), `goose.binary` is not an absolute path, no
  asset with a digest in the release, the release is no longer `v<version>`, a size or digest mismatch, the archive
  holds anything but one plain `goose`, the new binary reports another version, or the newest release is not newer
  than the installed one.

`gooseupdate.finish` marks a run done when its log shows `FINISHED` and the binary reports the new version (on
Linux while the page polls for a worker install, or at the next gateway start), and the outcome is audited once
(`update.goose.done` / `update.goose.failed`).

Update the goose CLI or Goose Desktop as usual. Workers use the new binary the next time they start: restart them in
Admin > System, or restart the gateway (the goose version shown in Admin > System is read at gateway start).
After a Goose upgrade run the real-Goose checks of 9.11 ("After a Goose upgrade") and look at Admin > Security:
the coverage list says whether the new Goose still uses the endpoint.
`goose.binary` pins a specific binary; when it is empty the gateway uses `goose` on `PATH`, then the usual install
locations.

## 21. Uninstalling

In an elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File C:\GooseWeb\scripts\uninstall.ps1 -Port 8710
```

This stops and removes the logon task and the firewall rule. The profiles root, the database and the logs are kept,
and the Goose profile is never touched. Delete `C:\Goose_Web_Profiles` and the install folder by hand if you want
everything gone (back up first).

## 22. Checklist for a new deployment

1. Check the requirements (section 2) and install as the normal Goose user, never elevated.
2. Store the initial admin password from the installer output. Sign in and change it.
3. Run `goose-web check` and fix anything marked `!!`.
4. Set up the reverse proxy with TLS. Set `server.public_url`, add only the proxy to `server.trusted_proxies`, bind
   `server.host` to the interface the proxy uses, and limit the port in the firewall to the proxy. Restart the
   gateway.
5. Open the public URL and confirm sign-in, the WebSocket (the connection indicator shows connected) and a test chat.
6. Enrol two-factor for your admin account, then switch on "Require two-factor for administrators".
7. Configure sign-in methods: LDAP (`ldaps://` or StartTLS, CA file, least-privilege bind account) and/or OIDC
   (`public_url` set, exact redirect URI registered). Keep one local admin as break-glass.
8. Set up each team on its Experience page, starting with **Everyone** (which allows nothing on a new install):
   allowed providers, models and approval modes, a default model, team hints, folders and run limits. Clear every
   warning marked as an error.
9. Set the default team, the sign-in lifetime (8 hours at most), how long Keep me signed in lasts (24 hours at
   most, 0 = off) and the branding in Admin > Settings. Consider
   an idle limit (`auth.idle_minutes`) where devices are shared. Check **Files and chats**: the largest upload and
   how long unused chats are kept (look at the Preview).
10. Add shared providers, extensions, skills and recipes as team items, and shared hints documents.
11. Create user accounts (or let LDAP/OIDC create them) and check one user's experience with a non-admin account.
12. Decide who owns the native profile's scheduler (`goose.native_scheduler`) if Goose Desktop is used on the same
    machine.
13. Set up backups (section 19) and test a restore.
14. Note where the logs are, and add `/healthz` to your monitoring.

## 23. Security hardening checklist

This list follows the code's behaviour; the full reasoning is in
[SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md#6-deployment-hardening-checklist).

| Area | Do this |
|---|---|
| OS account | Run the gateway and every console command as the normal Goose user, not elevated. Keep `server.allow_elevated: false`. Use the logon task with RunLevel Limited. |
| Exposure | Bind `server.host` to one interface; avoid `0.0.0.0` unless the firewall covers every interface. Allow the port only from the reverse proxy. |
| TLS | Terminate TLS at the proxy and set an `https://` `server.public_url` (Secure `__Host-` cookie, HSTS, strict Origins). |
| Proxies | Put only the proxy's own address in `server.trusted_proxies`, and make the proxy overwrite `X-Forwarded-For`. |
| Host and Origin | Keep `server.allowed_hosts` and `server.allowed_origins` empty unless users really use another name or a direct address. |
| Admin accounts | Few admins. Two-factor for all of them, then "Require two-factor for administrators". One local break-glass admin with a strong password stored safely. |
| Sessions | A sign-in lasts 8 hours at most, a Keep me signed in sign-in 24 hours at most. Where devices are shared, set "Keep me signed in lasts" to 0, lower the sign-in lifetime and set "End an unused sign-in after". Users see their kept sign-ins and can revoke sessions in their settings. |
| Failed sign-ins | Keep the address block on (`auth.ip_block_threshold` 10). Check Admin > Blocked addresses now and then; exempt only networks you control. |
| Directory sign-in | LDAP over `ldaps://` or StartTLS with `caFile` for a private CA, least-privilege bind account, `allowInsecure` off. OIDC with an `https://` issuer, exact redirect URI, and `stripDomain: false` if the identity provider has more than one domain. |
| Policies | Leave `allow_shell`, `config_edit`, `extensions_edit`, `providers_edit` and `notify_webhook` off for ordinary teams. Set `allowed_modes`, `allowed_providers`, `allowed_models`, `allowed_roots` and `max_concurrent_runs`, with explicit values rather than Any where you can. New teams start with personal hints on (1.27.0): switch them off where the team's hints must be the only ones (team hints always come last and take precedence). Remember that all teams share one Windows account (section 11.3). |
| Network shares | Add a network share as a team location only when it is on a server your organization runs - never a member's own computer (section 9.9g). Prefer Read only where the team only needs to read. |
| Shared items | Share extensions and providers only when every member may hold the copied credentials. Import MCP Apps and extensions only from trusted sources. |
| Webhooks | Keep `notify.allow_private_targets: false`. |
| Native profile | Bind at most one admin to it. Restrict its folder's permissions to the gateway user (plus SYSTEM and Administrators). |
| File permissions | Keep the profiles root private (the installer restricts its ACL). Run the ownership check after any elevated activity. |
| Host tasks | Set `host_tasks.enabled: false` if admins do not need the view. |
| Peers | Use peer tokens of accounts whose agents admins may see; prefer `https://` peer URLs with certificate checks on. |
| Tokens | Give API tokens an expiry. Disable accounts promptly when people leave (this revokes their sessions and tokens). |
| Supply chain | Install only with `--require-hashes` from `requirements.lock`. |
| Backups and logs | Encrypt and restrict backups of the database and profiles; protect the log folder. Review the audit log for `acp.denied`, failed sign-ins and `ws.impersonate`. |
| Verification | Run `goose-web check` after every change. |

## 24. Quick reference

Console commands (`python -m goose_web` or the `goose-web` script in the virtual environment; `--config` goes before
the command):

| Command | Purpose |
|---|---|
| `serve [--host H] [--port P]` | run the gateway (default command); a `--host` value also joins the Host allow-list |
| `init [--admin NAME] [--password PW \| --password-file FILE] [--native-root auto\|fresh\|PATH] [--force]` | create the database, the first admin and the Everyone team |
| `user list` | list users (id, name, role, profile mode, disabled) |
| `user add NAME [--password PW] [--admin]` | create a local user |
| `user reset NAME [--password PW]` | temporary password, forced change, unlock, re-enable, switch to local sign-in, sign out everywhere, revoke API tokens |
| `user reset-totp NAME` | remove the user's two-factor (lost authenticator), unlock, sign out everywhere, revoke API tokens |
| `ip list` | addresses blocked after failed sign-ins, and addresses collecting failures |
| `ip unblock ADDRESS` / `ip unblock --all` | end a block and clear the count (an IPv6 address unblocks its /64) |
| `check` | diagnostics; exit code 1 if something is wrong |
| `sandbox status` | sandbox backend, MXC availability (executor, signature, Windows build, probe) and AppContainer grants; exit 1 when sandboxed workers cannot start |
| `sandbox install-mxc [--if-missing] [--file TGZ] [--force]` | install the pinned MXC executor `wxc-exec.exe` 1.0.1 (npm integrity, SHA-256 and signature checked) |
| `sandbox remove USER` / `sandbox remove --all` | revoke AppContainer grants and delete the containers (`--all`: also leftover MXC policy files) |
| `version` | print the version |

Admin console tabs: Users, Teams & policy, Hints library, Auth providers, Settings, System, Ownership check, Host
tasks, Blocked addresses, Audit log, Logs.

Admin REST endpoints (all under `/api/admin/`, admin session or admin API token; details in [API.md](API.md)):
`users`, `users/{id}`, `users/{id}/reset-password`, `users/{id}/reset-totp`, `users/{id}/unlock`,
`users/{id}/provision`, `users/{id}/hints`, `ip-blocks`, `ip-blocks/unblock`, `teams`, `teams/{id}`, `teams/{id}/items`, `teams/{id}/items/{item}`, `library`, `hints`, `hints/{id}`, `auth`, `settings`,
`audit`, `system`, `system/workers/{key}/{restart|stop}`, `ownership`, `hosttasks`, `hosttasks/action`, `logs`.

Health check: `GET /healthz` returns `ok` (exempt from the Host allow-list). It shows that the gateway process
answers; it does not check workers or the database.
