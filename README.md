<div align="center">

<img src="goose_web/static/icons/goose-maskable.svg" alt="Goose Web" width="96" height="96">

# Goose Web — the #1 all-in-one, multi-team, enterprise-grade wrapper for Goose

**Highly secure, self-hosted, multi-user AI agent platform with built-in protections — one install, many teams, every action guarded and audited.**

[![CI](https://github.com/GhostNet117/Goose_Web_UI/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/GhostNet117/Goose_Web_UI/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-1.32.2-7c5cff)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-22d3ee)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-2ea44f)](#windows-and-linux)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)

[What's new in 1.32.0](#whats-new-in-1320) · [Quick start](#quick-start) · [Capabilities](#capabilities) · [How security is achieved](#how-security-is-achieved) · [Technical documentation](#technical-capability-documentation) · [Limitations](#limitations)

</div>

**Goose Web is a multi-team, highly secure, all-in-one Enterprise wrapper for Goose** — one self-hosted installation
that lets many people and teams share one [Goose](https://github.com/aaif-goose/goose) from the browser, with
**built-in protections**. Every member's agent runs inside its own operating-system sandbox (Microsoft Execution
Containers), and every ACP call a member's browser makes passes a default-deny policy firewall. **Prompt Guard**
(Goose's own prompt-injection detection) is on by default for every Goose profile - scored on this computer by
Prompt Guard 2 while Goose Web runs and its model is installed, otherwise by Goose's own patterns; adversary review
and the Goose Web guard can check tool calls as well (Admin > Security) once an administrator turns them on (the
first start turns adversary review on for the administrator's own Goose where no choice was stored). Every agent
action is recorded against the signed-in user, and both Goose Web and Goose update from the admin page on Windows
and Linux. Open source (Apache-2.0), on your own hardware, with your own model providers.

## What's new in 1.32.0

**1.32.1** (2026-12-25) installs the Prompt Guard 2 model on Linux too (`install.sh`, and `upgrade.sh` from 1.32.1 on),
and the coverage card no longer calls a missing model working. **A Linux installation of 1.31.0 or 1.32.0 runs one
command after the update** - the update still runs its old `upgrade.sh`:
`sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`
([CHANGELOG 1.32.1](CHANGELOG.md#1321---2026-12-25), [ADMINISTRATION 9.10](docs/ADMINISTRATION.md)).
**1.32.2** (2026-12-26) is 1.32.1 with two of its test checks fixed, so its release tag's CI is green; Goose Web itself
is unchanged ([CHANGELOG 1.32.2](CHANGELOG.md#1322---2026-12-26)).

- **Prompt Guard and adversary review, each with its own switch.** Admin > Security turns **Prompt Guard**
  (Goose's own prompt-injection detection, scored by Prompt Guard 2 on this computer once its model is installed)
  and **adversary review** (a
  model judges each reviewed tool call against your rules) on and off separately - turning Prompt Guard off no
  longer turns adversary review off - and **Turn on both** / **Turn off both** do both at once. Two cards and a
  side-by-side table say what each one looks at, catches, does and costs.
- **A cheaper reviewer model.** Choose a model gateway route and one of its models - for example a small, fast
  one - to answer adversary reviews instead of each chat's own model. It answers only for sandboxed members whose
  team may use that route and model anyway; an ALLOW counts only from a complete, well-formed answer, a BLOCK
  counts even from one that was cut off, and when the reviewer cannot answer, the chat's own model does. The page
  shows how many sandboxed members it answers for. It recognises Goose's review request as Goose 1.61.1 and 1.64.0
  send it; otherwise reviews stay on each chat's own model.
- **Admin > Adversary rules.** One page for the one `adversary.md` of every Goose profile where adversary review
  is on (not per team): the reviewed tools, the rules (with a character count), the exact file Goose reads,
  Goose's built-in rules, **Save and apply**.
- **Team locations, also on network shares.** A team's folders get a name members see, an access -
  **Read & write**, **Read only** or **Denied** - and a **Check** button that tests a location as Goose Web sees it
  (reachable, readable and, for Read & write, writable). On Windows a location can be a folder on a network share
  (`\\server\share\folder`): the MXC sandbox grants it like a local folder, and Goose Web reads its content, lists it and
  changes it only through a handle verified to be on that server and share - a share that sends Goose Web somewhere
  else (a DFS referral, a redirect) gets nothing read or changed. On Linux, mount the share and add
  the mount point. Add only shares on servers your organization runs.
- **Every page, polished.** WCAG AA contrast in all eight themes, every control named for screen readers, a skip
  link and an accessible command palette, 44 px touch targets on touch screens, no sideways scrolling at 390 or
  1440 px, one type and spacing scale with Inter self-hosted, and motion that eases in and out (behind
  `prefers-reduced-motion`). The words follow [UI-VOICE](docs/UI-VOICE.md): one word for one thing.
- **Reviewed hard, tested hard.** Four security review loops - each round fresh read-only AI reviewer agents -
  went over the whole change; the last, the release review (every changed test file read whole, the supply chain
  and the documentation too), ended clean. Of the
  1,996 tests - among them seeded fuzz and property tests (15,000 reviewer verdicts against an independent oracle,
  the Windows folder-listing parser on 2,000 hostile buffers) - 1,969 passed on Windows (27 skipped) and 1,696 on
  Linux (300 skipped) at the release. Every Windows skip is a test for Linux or one that needs a real Goose, the MXC
  executor, uvx or the symbolic-link privilege; after the release all 27 ran on their own (the POSIX-only and
  symbolic-link ones on the Linux VM) and passed.
  Detail: [CHANGELOG 1.32.0](CHANGELOG.md#1320---2026-12-24),
  [SECURITY-ASSESSMENT section 30](docs/SECURITY-ASSESSMENT.md).

## What sets it apart

- **Secure by design, not by advice.** Each non-admin member's agent runs in its own **MXC sandbox** — `wxc-exec` on
  Windows, the same Microsoft package's `lxc-exec` with the **bubblewrap** backend on Linux. It can see only its
  own profile, its team folder and the folders its team grants; a **denied folder is hidden completely** (on Linux: for the spelling entered; on a network share: as far as its
  server allows); loopback
  is closed; every byte of network traffic goes through an **audited per-member egress proxy**. If the sandbox
  cannot run (executor missing or altered, invalid configuration) the member's agent does not start (fail closed).
- **Enterprise multi-team from day one.** One team per member decides everything: allowed providers, models and
  approval modes, **team locations** (**Read & write** / **Read only** / **Denied**, also folders on network
  shares), the team's **network mode** (`none`, `internet`,
  `internet+lan`), Shell and other capabilities (off by default), concurrency, team recipes, skills, extensions and
  providers — least privilege, nothing allowed until you allow it.
- **Every agent action is on the record, tied to a person.** `agent.tool` / `agent.tool.end` audit records for
  every tool call (arguments redacted, result size only), `sandbox.start` for every container, every egress
  destination in the activity log — attributed to the member who is signed in, never to the service account.
  Ready for your SIEM.
- **Prompt-injection defence in depth.** The **Goose Web guard** for Goose Web chats - editable tool-argument rules
  plus Meta's **Llama Prompt Guard 2 22M** running locally on the CPU; for every Goose profile **Prompt Guard**
  (Goose's own prompt-injection detection) and **adversary review** (a model checks each reviewed tool call against your
  rules), each with its own switch and **Turn on both**, with a coverage verdict that says `guarded`, `NOT
  guarded` or `off`; a cheaper **reviewer model** for sandboxed members' reviews; Prompt Guard pinned in every Goose Web
  worker's environment (on Windows also in the administrator's user environment) and re-checked every few minutes -
  a safeguard, not a guarantee: the sandbox and the policy firewall are the boundaries.
- **One place to update both halves.** Admin > Settings > Updates checks and updates **Goose Web** and **Goose**
  side by side on Windows and Linux — SHA-256 verified against the GitHub release, a fixed root-owned worker on
  Linux, a **force** option that names the chats it interrupts and is audited.
- **Same capability set on Windows and Linux.** MXC sandbox, teams and policies, Prompt Guard, model gateway,
  audit, Files, PWA and the Updates page on both.
- **Works with the Goose you already have.** The administrator keeps their native Goose profile (for example
  `%APPDATA%\Block\goose`): Goose Desktop, the goose CLI and Goose Web see the same chats, recipes and settings.
- **Self-hosted and open.** No cloud service, no vendor account; model traffic goes only to the providers you
  configure. PyPI dependencies are installed from a hash-locked `requirements.lock`.

## Contents

- [What's new in 1.32.0](#whats-new-in-1320)
- [What sets it apart](#what-sets-it-apart)
- [Quick start](#quick-start)
- [Capabilities](#capabilities)
- [How security is achieved](#how-security-is-achieved)
  - [Defence in depth at a glance](#defence-in-depth-at-a-glance)
  - [A risk you may be worried about, and what stops it](#a-risk-you-may-be-worried-about-and-what-stops-it)
  - [How we keep it secure](#how-we-keep-it-secure)
- [Technical capability documentation](#technical-capability-documentation)
  - [Platform support](#platform-support)
  - [Sandbox and folder grants](#sandbox-and-folder-grants)
  - [Network and the model gateway](#network-and-the-model-gateway)
  - [Prompt injection defence](#prompt-injection-defence)
  - [Identity and access](#identity-and-access)
  - [Audit, activity and logging](#audit-activity-and-logging)
  - [Updates](#updates)
  - [Interface and integrations](#interface-and-integrations)
  - [Documentation](#documentation)
- [Architecture](#architecture)
- [Windows and Linux](#windows-and-linux)
- [Deployment](#deployment)
- [Reverse proxy](#reverse-proxy)
- [Configuration](#configuration)
- [Limitations](#limitations)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Quick start

You need Goose 1.50 or later (the `goose` CLI, or Goose Desktop, which bundles it; every release since 1.50.0 is
tested; a few features need 1.51-1.55, see [ADMINISTRATION 11.7](docs/ADMINISTRATION.md)) and Python 3.11+ or
[uv](https://docs.astral.sh/uv/).

There is no default password. `goose-web init` creates the first admin with a **random initial password and prints
it once**. The installer shows it at the end of its output. Store it, sign in, and choose a new password (the
change is enforced). If you lose it, reset it with `goose-web user reset NAME`, which prints a new temporary
password.

**Windows** — from a **normal, non-elevated** PowerShell in the repository folder (the installer refuses to run
elevated):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
scripts\start-gateway.cmd          # or sign out and in again: the logon task starts it
```

Then open <http://127.0.0.1:8710> and sign in as **your Windows user name (`%USERNAME%`)** with the initial
password the installer printed at the end. You must change it right away.

**Linux** (Ubuntu 26.04, Debian 12+ with its security updates, x86_64; bubblewrap 0.11 or later for sandboxed members), as root:

```bash
sudo bash scripts/install.sh --admin NAME      # apt packages, goose user, venv, config, unit, AppArmor, update worker
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml \
     sandbox install-mxc --if-missing         # the pinned lxc-exec executor (bubblewrap backend)
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml \
     guard install-model --if-missing         # Prompt Guard 2 model: install.sh does it since 1.32.1 - run it if it warned
```

Then open `https://<host>:8710` (built-in HTTPS, [ADMINISTRATION 6.3](docs/ADMINISTRATION.md)) and sign in as
`NAME`. `scripts/install.sh` details: [Deployment](#deployment).

## Capabilities

| Capability | What you get | Detail |
|---|---|---|
| **Per-member sandbox** | MXC process container per non-admin agent: `wxc-exec` (Windows) / `lxc-exec` bubblewrap (Linux); only granted folders exist; fail closed | [ADMINISTRATION 11.6](docs/ADMINISTRATION.md), [SECURITY-ASSESSMENT 13, 29](docs/SECURITY-ASSESSMENT.md) |
| **Teams and least-privilege policy** | One team per member: providers, models, approval modes, team locations Read & write / Read only / Denied (also network shares), network mode, Shell off, run limits, team library | [ADMINISTRATION 9](docs/ADMINISTRATION.md) |
| **Team locations and network shares** | Named team folders with **Read & write** / **Read only** / **Denied** access and a **Check** that tests a location as Goose Web sees it; on Windows also folders on network shares - granted by the MXC sandbox like local folders, content read, listed and changed only through a handle verified to be on that server and share; on Linux mounted shares (local folders to Goose Web) | [ADMINISTRATION 9.9g](docs/ADMINISTRATION.md), [SECURITY-ASSESSMENT 30](docs/SECURITY-ASSESSMENT.md) |
| **Denied folders** | `deny_roots`: a folder hidden from the Files page, the file API, the chat firewall and the sandbox (`deniedPaths`) — **DENY WINS** over any grant, also for a sub-folder | [ADMINISTRATION 9.4](docs/ADMINISTRATION.md) |
| **Per-team network** | `none` (only relayed services), `internet`, `internet+lan`, chosen per team; every destination through the member's egress proxy and audited | [ADMINISTRATION 9.4, 11.6](docs/ADMINISTRATION.md) |
| **Model gateway** | Optional loopback OpenAI-compatible endpoint: per-member tokens, route-scoped, vendor credential never leaves the source profile; team providers become routes automatically | [CHANGELOG 1.30.0](CHANGELOG.md), [ADMINISTRATION 11.6](docs/ADMINISTRATION.md) |
| **Goose Web guard** | Per-team rules on tool arguments + Llama Prompt Guard 2 22M classifier on prompts (and tool results) of Goose Web chats; can fail closed; blocks audited without content (called *Prompt guard* before 1.32.0) | [ADMINISTRATION 9.10](docs/ADMINISTRATION.md) |
| **Prompt Guard and adversary review for all of Goose** | Admin > Security: two switches and **Turn on both** put Goose's own prompt-injection detection (scored by Prompt Guard 2 on this computer once its model is installed) and adversary review on every Goose profile, re-check them every few minutes and name any gap; verdict `guarded`, `NOT guarded` or `off` | [ADMINISTRATION 9.11](docs/ADMINISTRATION.md) |
| **Reviewer model** | A model gateway route and model answer the adversary reviews of sandboxed members whose team may use them, instead of each chat's own model; ALLOW only from a complete answer, BLOCK even from a cut-off one; recognises the review request as Goose 1.61.1 and 1.64.0 send it; counters on the page | [ADMINISTRATION 9.11](docs/ADMINISTRATION.md) (*The reviewer model*) |
| **Adversary rules** | Admin > Adversary rules: the one `adversary.md` for every Goose profile where adversary review is on (not per team) - reviewed tools, the rules (with a character count), the exact file Goose reads, Save and apply | [ADMINISTRATION 9.11](docs/ADMINISTRATION.md) (*Admin > Adversary rules*) |
| **Audit and activity log** | Audit log (sign-ins, admin changes, `agent.tool` / `agent.tool.end`, `sandbox.start`, every sensitive ACP call) + JSON-lines activity log (incl. `sandbox.egress`); SIEM recipe | [ADMINISTRATION 16, 18.1](docs/ADMINISTRATION.md) |
| **Sign-in and SSO** | Local accounts, LDAP/Active Directory, OpenID Connect, TOTP two-factor (required per team or for all), API tokens, rate limits, IP block, 8-hour sessions | [ADMINISTRATION 7, 8](docs/ADMINISTRATION.md) |
| **Built-in HTTPS** | Local CA and auto-renewed server certificate for every name of the host (`tls auto`), your own PEM files, or off behind a reverse proxy | [ADMINISTRATION 6.3](docs/ADMINISTRATION.md) |
| **Updates** | Admin > Settings > Updates: Goose Web and Goose, check + update, optional **force** after password re-entry, both Windows and Linux | [ADMINISTRATION 20](docs/ADMINISTRATION.md) |
| **Files** | Browse, preview, upload (up to 5 GB), download, rename, move, delete, recycle bin, SHA-256, hand a file to Goose | [ADMINISTRATION 9.9f](docs/ADMINISTRATION.md) |
| **Chat and live activity** | Streaming chat, tool-permission cards, thinking + live tool output, recipes, skills, schedules, MCP Apps inline, extension status, session search/fork/pin | [USER-GUIDE](docs/USER-GUIDE.md) |
| **Herd and peers** | Every live agent with its status (working, needs you, done, error); watch agents on other machines | [ADMINISTRATION 15](docs/ADMINISTRATION.md) |
| **Host tools and runtimes** | Servers the gateway runs for sandboxed members, lent tool by tool (MXC members); Python/Node/uv runtimes for members' agents | [ADMINISTRATION 11.9](docs/ADMINISTRATION.md) |
| **Accessible, consistent interface** | WCAG AA contrast in all eight themes, every control named for screen readers, skip link, accessible command palette, 44 px touch targets on touch screens, motion behind `prefers-reduced-motion` | [CHANGELOG 1.32.0](CHANGELOG.md#1320---2026-12-24), [UI-VOICE](docs/UI-VOICE.md) |
| **PWA** | Installable app, browser notifications, optional sound, per-user webhooks (Slack/Teams/ntfy style) | [USER-GUIDE](docs/USER-GUIDE.md) |

**Chat**: streaming responses, tool calls, and tool-permission cards (approve or deny, first answer wins across all
your tabs). Recipe parameters and elicitation forms. Mode, provider, model and thinking-effort switching, also on
the New chat screen before the first message. File upload into your workspace.

**Live activity** (as in Goose Desktop): the model's thinking, every tool call with its input, live output and
result, and a live bar with the current step, tool-call count and elapsed time. How much stays open is a per-user
preference.

**Sessions grouped by folder** (as in Goose Desktop), with pinning, search, rename, archive and fork. **Recipes,
skills, schedules, MCP Apps and extensions**, each with its own page. MCP Apps run in a sandboxed frame at an opaque
origin, both standalone and **inline in the chat** when a tool has an app UI (as in Desktop). **Extension status** in
every chat: "N/M extensions" in the header, with a warning and the error text when one fails to start, and Retry.
**Live sync with Goose Desktop, the CLI and schedules**: a chat continued elsewhere refreshes in the open web chat
within about 2 seconds, and the session list re-sorts. **Settings**: providers and models, system prompts, goose
hints, tool permissions, preferences, themes, notifications, account security. **Shared hints library**: hints
documents assigned to teams or users - team hints come last and take precedence; personal hints are used only when
the team allows them; hints files in working folders are ignored. **Herd dashboard** (inspired by
[herdr.dev](https://herdr.dev)): every live agent with its status, so you see which agent needs you. Agents keep
running after you close the tab, because the gateway owns the Goose connection; reopening a chat replays it. Peers
let you watch agents on other machines. **PWA**: installable, with browser notifications, an optional sound, and
per-user webhooks for "needs you", "done" and "error".

**Windows ownership safety**: the gateway refuses to run elevated and relaunches itself with a normal-user token. It
has an ownership check for profile files and an elevation audit of the host's scheduled tasks.

## How security is achieved

Goose Web assumes the agent is the most likely thing to be attacked (or to go wrong): a model can be talked into
things by anything it reads. So the security is in the boundaries around the agent, not in the prompt. Every layer
below is enforced by code you can read in this repository, and each one has a document with the detail and the
limits.

### Defence in depth at a glance

| Layer | What enforces it | Where the detail is |
|---|---|---|
| **1. The OS sandbox** | Every non-admin member's `goose` worker runs in its own **MXC** process container (`wxc-exec.exe` 1.0.1 on Windows; `lxc-exec` with bubblewrap on Linux). The gateway builds the policy at every start: read/write only the member's profile, team folder and writable team locations (or the person's own folders from per-person overrides; on Windows also folders on network shares, which need MXC); read-only the Read only team locations and program folders; **denied folders hidden completely** (`deniedPaths`; on Linux for the spelling entered, on a network share as far as its server allows - see [Limitations](#limitations) and the risk table); host loopback denied; default-deny egress and ingress. The executor is pinned (npm sha512, file SHA-256, Authenticode on Windows) and re-verified; **fail closed** when it cannot run. The AppContainer backend (Windows, `sandbox.backend: appcontainer`) is an alternative; `deny_roots` needs MXC. | [ADMINISTRATION 11.6](docs/ADMINISTRATION.md), [SECURITY-ASSESSMENT 13, 16, 29](docs/SECURITY-ASSESSMENT.md) |
| **2. Least-privilege teams** | A team decides everything a member may do; nothing is allowed until the admin allows it. Shell and stdio extensions are **off** unless `allow_shell`; raw config editing is off; approval modes, providers and models are explicit lists (empty = cannot chat). Per-person overrides replace the team's value key by key. | [ADMINISTRATION 9](docs/ADMINISTRATION.md) |
| **3. The ACP policy firewall** | Every non-admin ACP call goes through a default-deny method firewall (`goose_web/policy.py`): folder confinement (symlinks and junctions resolved), server-side checks on the folder for `session/new` and every file route, Shell off unless allowed. Denials are audited (`acp.denied`). | [ADMINISTRATION 9.5](docs/ADMINISTRATION.md), [ARCHITECTURE](docs/ARCHITECTURE.md) |
| **4. Network control** | A sandboxed member's only way out is its **egress proxy**: per-team `none` / `internet` / `internet+lan`, default-deny, every destination decided and written to the activity log (`sandbox.egress`). Loopback is closed. Nothing is reachable except the gateway's relays (allowed models, host tools). | [ADMINISTRATION 9.4, 11.6](docs/ADMINISTRATION.md) |
| **5. Prompt-injection guards** | The **Goose Web guard** on Goose Web chats: rule sets on tool-call arguments (shipped: *Splunk read-only*, *Destructive shell*, *Prompt injection phrases*); Meta's **Llama Prompt Guard 2 22M** ONNX classifier on what users type (also split over messages) and optionally on tool results; it can fail closed. **Prompt Guard** and **adversary review** for all of Goose - two switches and **Turn on both** - put Goose's own prompt-injection detection and a model's review of tool calls (rules: Admin > Adversary rules; for sandboxed members optionally a cheaper **reviewer model**) on every profile; a coverage card states `guarded`, `NOT guarded` or `off` and, for each gap, the button or command that closes it - or that nothing on the page does. | [ADMINISTRATION 9.10, 9.11](docs/ADMINISTRATION.md) |
| **6. Web and session hardening** | scrypt password hashes; random session and API tokens stored as hashes; HttpOnly SameSite=Strict (`__Host-`/Secure) cookies; CSRF header + Origin check on writes and WebSocket; allow-listed `Host` (DNS-rebinding guard); strict CSP; DOMPurify for Markdown; MCP Apps at an opaque origin limited to their own extension's tools. | [SECURITY-ASSESSMENT 1](docs/SECURITY-ASSESSMENT.md), [SECURITY.md](SECURITY.md) |
| **7. Identity** | No default password (random, shown once, change enforced); strong-password policy; rate limit and account lockout plus an IP block after 10 failures; TOTP with replay protection (required per team or for all); LDAP/AD with TLS required by default; OIDC bound to issuer + subject; API tokens only in the `Authorization` header; sign-in lasts at most 8 h (24 h with Keep me signed in). | [ADMINISTRATION 7, 8](docs/ADMINISTRATION.md) |
| **8. Process boundaries and updates** | Workers listen on loopback only, each with a random port and a secret that changes on every start. The gateway never runs elevated (root is refused on Linux). Updates: signed-tag option, SHA-256 from the release `digest`; on Linux the root-owned goose-update worker pins the binary path and repository in its unit and only ever installs the newest official release of that repository; the root update worker runs as the service user; the gateway's own update uses the installer's script. | [ADMINISTRATION 3.3, 20](docs/ADMINISTRATION.md), [CHANGELOG 1.31.0](CHANGELOG.md) |
| **9. Accountability** | Every user action is attributable (user, client address, time): audit log + a JSON-lines activity log; **`agent.tool` / `agent.tool.end`** tie each agent tool call to the signed-in member (arguments sanitized, secret-looking keys redacted; result size only, never the text); **`sandbox.start`** names the container, pid, network and policy; logs stay under 0.5 % of the disk; SIEM forwarding documented. | [ADMINISTRATION 16, 18, 18.1](docs/ADMINISTRATION.md) |
| **10. Supply chain** | Python dependencies from a hash-locked `requirements.lock` (`pip install --require-hashes`); vendored browser libraries checked against `SHA256SUMS` by the tests; the MXC executor pinned by hash and signature; GitHub Actions pinned by commit SHA. | `requirements.lock`, `goose_web/static/vendor/SHA256SUMS`, [CONFIGURATION](docs/CONFIGURATION.md) |

### A risk you may be worried about, and what stops it

| Risk | What stops it |
|---|---|
| One member's agent reads another member's chats or secrets | The MXC sandbox: only the member's own profile, team folder and granted folders exist inside it; a denied folder is hidden (`deniedPaths`); the ACP firewall and the file API refuse anything else (symlinks resolved) |
| A prompt-injected agent runs a destructive command | Shell off for the team by default; approval modes and tool-permission cards; the Goose Web guard's rule sets on tool-call arguments (shipped: *Destructive shell*); adversary review against the rules of Admin > Adversary rules; the sandbox limits what any command can reach |
| Data leaves the machine to somewhere it should not | Default-deny egress proxy with per-team `none`/`internet`/`internet+lan`; loopback closed; every destination logged; a personal webhook cannot reach internal addresses unless `notify.allow_private_targets` is on |
| A member sees a provider API key | The **model gateway**: the vendor credential stays in the source profile; the member's provider file carries only the member's own route-scoped token |
| Someone renames a folder to escape a deny or a grant | A denied folder cannot be renamed, moved or deleted through the Files page; the firewall resolves links; the sandbox policy is rebuilt at every start |
| A config typo or an altered executor weakens the sandbox | Fail closed: an invalid `sandbox.*` setting, a missing or altered executor, or `fallback: none` stops members' agents and says why; the executor is hash- and signature-pinned and re-verified; `goose-web check` and the admin Sandbox card show the state |
| A stolen session or CSRF from another site | `__Host-` Secure cookies, CSRF header + Origin check, `Host` allow-list, strict CSP, 8-hour session cap, TOTP, IP block on failed sign-ins |
| An unattended or scheduled run is not guarded | The coverage card names every uncovered path (Code Mode, unattended runs) and gives the button or command that closes it where one exists; with Prompt Guard on and no stored choice, the first start - of a new installation or of an upgrade to 1.30 or later - closes them once (adversary review for the administrator's Goose on, Code Mode off; audited `guard.boundary_closed`) |
| Someone tampers with the updates | The release's SHA-256 must match the asset `digest`; the new binary must report the requested version; on Linux the root-owned worker ignores everything the request says except the version and log; optional signed tags (`update.require_signed_tags`) for Goose Web updates |
| A network share sends Goose Web somewhere else (a DFS referral, a redirect) | On Windows Goose Web reads content on a share, lists it and changes it only through a handle verified to be on the location's server and share, where it is and where it physically is (some existence, identity and size look-ups are made by name; they read no content and change nothing); anything sent elsewhere gets nothing read or changed. Refused: shares of this computer, administrative shares and, as a Read & write or Read only location, shares that lead elsewhere or are part of a DFS namespace. What the server does behind the share - a junction inside it, and the sandboxed agent's own access through MXC - rests on the server: add only shares on servers your organization runs. On Linux a share is mounted and is a local folder to Goose Web ([ADMINISTRATION 9.9g](docs/ADMINISTRATION.md)) |
| A cheaper reviewer becomes a way to a model the team was not given | The reviewer model answers only for sandboxed members whose team may use that route and model; every other member's reviews stay on their chat's own model; an ALLOW that is not a complete, well-formed answer is asked again of the chat's own model |

### How we keep it secure

- **Tested.** The test suite (1,996 tests in 1.32.0, among them seeded fuzz and property tests) runs on every push
  in GitHub Actions on Windows (Python 3.11 and 3.13); for the release it also ran on Linux (an Ubuntu 26.04 VM: 1,696
  passed, 300 skipped), with live checks there - the API checks 10/10, with a CIFS-mounted Samba share as a team
  location, and MXC 6/6 in a real bubblewrap sandbox; the Windows share handles were checked against a real SMB
  3.1.1 share during the release work. The hub tests use a fake ACP agent and need no
  Goose. `goose-web check` diagnoses a deployment.
- **Reviewed repeatedly by fresh AI reviewer agents.** The threat model, STRIDE analysis, every finding (48 in the v1.0.0
  assessment) and the hardening checklist are in [SECURITY-ASSESSMENT.md](docs/SECURITY-ASSESSMENT.md), with
  addenda for the security-relevant releases. Releases go through read-only security reviews by AI reviewer agents that did not
  write the change, and every code change through a **security review loop**: a fresh reviewer agent, findings
  fixed, another fresh one — until a round reports nothing. For 1.32.0 four loops went over the whole change: the first two stopped at their round limit
  with every finding fixed, and the release review - the fourth, with every changed test file read whole and the
  supply chain and the documentation reviewed too - ended clean ([SECURITY-ASSESSMENT 30](docs/SECURITY-ASSESSMENT.md)).
- **Honest about limits.** The [Limitations](#limitations) section and SECURITY-ASSESSMENT section 5 say what the
  sandbox does not protect against; nothing is called guarded when it is not.
- **Report privately.** A vulnerability goes through GitHub Security Advisories on the repository's Security tab,
  never a public issue: [SECURITY.md](SECURITY.md).

## Technical capability documentation

### Platform support

| | Windows | Linux |
|---|---|---|
| Versions | Windows 10/11, Windows Server 2019+ | Ubuntu 26.04, Debian 12+ with its security updates (bookworm-security brings bubblewrap 0.12.0; bookworm's own 0.8.0 is too old), x86_64, systemd; bubblewrap 0.11+ for sandboxed members (Ubuntu 24.04 ships 0.9.0: they do not start) |
| Installer | `scripts\install.ps1` | `scripts/install.sh` |
| Service | logon task (non-elevated) + firewall rule | `goose-web.service` as the unprivileged `goose` user |
| Sandbox backend | **MXC** `wxc-exec.exe` 1.0.1 (Windows build 26100.9278+), or AppContainer (`sandbox.backend: appcontainer`) | **MXC** `lxc-exec` 1.0.1, **bubblewrap** backend (user namespaces; AppArmor profile on hosts with `apparmor_restrict_unprivileged_userns=1`) |
| Denied folders (`deny_roots`) | MXC only (AppContainer fails closed) | yes (`deniedPaths`) |
| Gateway account | a normal Windows user (never elevated) | `goose` system user (root refused) |
| macOS, Docker | not supported (no per-user sandbox; old files in git history ≤ 1.12.0, unsupported) | not supported |

### Sandbox and folder grants

- **Grants are per member and come from the team** (and per-person overrides): workspace (the member's profile),
  the **team folder**, **team locations** - folders with a name members see, as **Read & write** or **Read only** -
  and **Denied** folders (`deny_roots`). A location's **Check** button tests it as Goose Web sees it (reachable,
  readable and, for Read & write, writable). The team page saves each change by itself: to test a folder before
  members get it, ask the API, which saves nothing (`POST /api/admin/teams/{id}/locations/check`;
  [TROUBLESHOOTING 21](docs/TROUBLESHOOTING.md#21-network-shares-and-team-locations-since-1320)).
- **Network shares** (1.32.0): on Windows a team location can be a folder on a network share
  (`\\server\share\folder`), granted by the MXC sandbox with the same read / write / deny rules as a local folder
  (the AppContainer backend never grants one); Goose Web reads content there, lists it and changes it only through
  a handle verified to be on that server and share (some existence, identity and size look-ups are made by name; they read no
  content and change nothing). The sandboxed agent reaches the share through MXC, and a junction
  on the server inside the share is followed by the server itself - so add only shares on servers your organization
  runs ([ADMINISTRATION 9.9g](docs/ADMINISTRATION.md)). On Linux mount the share and add the mount point (a local
  folder to Goose Web).
- **DENY WINS.** A denied folder overrides any read or write grant, including for a sub-folder of a granted folder;
  a folder that is both granted and denied is removed from the grants on save. The deny applies in the Files page
  (both listings hide it, every route refuses, and a folder holding or inside a denied one cannot be renamed, moved
  or deleted), the chat-folder firewall, and the sandbox (`filesystem.deniedPaths`).
- **What the sandbox sees**: read/write the member's profile, team folder and writable team locations (or the person's own
  folders from per-person overrides); read-only the
  Read only team locations, the program folders and `sandbox.read_dirs`; everything else is invisible; a fresh root in a user namespace on Linux.
  Windows AppContainer is the alternative backend (`sandbox.backend: appcontainer`); the sandbox itself is on by
  default since 1.9.0.
- **Network**: default-deny egress through the member's egress proxy; host loopback denied; a private network
  namespace with slirp4netns and a credential-injecting wrapper on Linux. Team `network` picks `none`, `internet`
  (default) or `internet+lan`. `sandbox.relays` lets a member reach a named local service (for example a local
  model proxy); the **model gateway** and **host tools** are relayed the same way.
- **Host tools** (`host_tools.servers` in config.yaml): the gateway runs a server outside every sandbox and lends a
  team only the listed tools, checked against the team at request time; credentials never enter the member's
  profile. **Runtimes**: Python, Node and uv in `sandbox.read_dirs` are on the member's PATH (`goose-web check`
  reports them).
- **Fail closed**: MXC unavailable or misconfigured -> members' agents do not start; `sandbox.unavailable` is
  audited; `goose-web sandbox status` and the admin Sandbox card show why.

### Network and the model gateway

- **Per-team network**: `none` (only the gateway's relayed services), `internet` (default), `internet+lan`; every
  destination still goes through the member's egress proxy and is audited (`sandbox.egress`).
- **Model gateway** (off by default): an OpenAI-compatible endpoint on loopback, derived into `sandbox.relays`. A
  provider added to a team (or given to one person) becomes a **route** automatically; the member's profile gets a
  provider pointing at the member's route-scoped URL with the member's own token; the vendor **credential** is read
  from the source profile at request time and never copied. Every request is checked against the member's effective
  policy; nothing a member sends is logged or kept (counters are numbers).

### Prompt injection defence

- **Goose Web guard, rules** (per team): editable rule sets matched against tool-call arguments; shipped sets *Splunk read-only*,
  *Destructive shell*, *Prompt injection phrases*.
- **Goose Web guard, classifier**: Meta's Llama **Prompt Guard 2 22M** (ONNX, CPU, runs locally; about 117 MB, SHA-256 checked,
  from this repository's release `prompt-guard-2-22m-onnx-1`; offline: `goose-web guard install-model --file`). It
  scores what users type (also split over messages) and, optionally, what tools return; a block stops the turn;
  blocks are audited without content; the guard can fail closed.
- **Prompt Guard and adversary review for all of Goose** (Admin > Security: two switches, and **Turn on both**):
  Goose's own prompt-injection detection, scored by Prompt Guard 2 on this computer, and **adversary review** - a
  model judges each reviewed tool call against the rules of Admin > Adversary rules and blocks what does not fit
  — on for every Goose profile — Goose Desktop, the CLI, scheduled recipes and every Goose Web chat —
  re-checked every few minutes (Prompt Guard's switch is also pinned in the environment,
  `SECURITY_PROMPT_ENABLED_OVERRIDE=true`). A cheaper **reviewer model** (a model gateway route
  and model) can answer the reviews of sandboxed members whose team may use that route and model, instead of each
  chat's own model (the other members keep their chat's own model). The coverage card gives a verdict: `guarded`
  only when there is no gap, `off` when both switches are off, `NOT guarded` otherwise, with the button or command that closes each gap - or that nothing on the page does.
- Terms and wording: [UI-VOICE](docs/UI-VOICE.md); detail: [ADMINISTRATION 9.10, 9.11](docs/ADMINISTRATION.md).

### Identity and access

- **Sign-in**: local accounts, **LDAP / Active Directory** (TLS required by default), **OpenID Connect**
  (accounts bound to issuer + subject; needs `public_url`), optional **TOTP** two-factor (admins can reset it);
  **API tokens** for automation and herd peers (sent only in the `Authorization` header).
- **Protection**: scrypt hashes; random tokens stored as hashes; strong-password policy (12+ characters, all four
  classes); no default password; rate limit, account lockout, IP block after 10 failed sign-ins in 30 days
  (Admin > Blocked addresses); sessions last 8 h at most (Keep me signed in: 24 h at most).
- **Roles**: `admin` (everything) and `user` (team policy + overrides). Users without a team can sign in but cannot
  chat.

### Audit, activity and logging

- **Audit log** (Admin > Audit log; `logs.audit_days` 365, up to 500,000 rows): sign-ins and failures, admin changes,
  impersonation, sensitive ACP calls, **`agent.tool` / `agent.tool.end`** (every agent tool call, attributed to the
  signed-in member, arguments sanitized with secret-looking keys redacted, result size only), **`sandbox.start`**,
  `sandbox.unavailable`, Files page actions with SHA-256, update outcomes, and more: [ADMINISTRATION 16](docs/ADMINISTRATION.md).
- **Activity log** (`activity.jsonl`): everyday activity and sandbox decisions including **`sandbox.egress`** (member,
  host, port, allow/deny) and `sandbox.hosttool`.
- **SIEM**: monitor `<system_dir>/logs` with a Splunk Universal Forwarder (or any shipper) — inputs.conf, props.conf
  and the read permission it needs are in [ADMINISTRATION 18.1](docs/ADMINISTRATION.md).
- **Log budget**: all logs together stay under `logs.max_disk_percent` (0.5 %) of the disk; the janitor trims the
  oldest first.

### Updates

- **Admin > Settings > Updates**: **Goose Web** and **Goose** side by side, each with **Check for updates** and
  **Update to <version>** (after the admin enters their password again). Both can be **forced**: the confirmation
  names the running chats, and a forced start is audited as forced.
- **Goose Web**: the installer's upgrade script (backup, checks, restart); only `v<semver>` tags newer than the
  installed version, from `update.repository` on `update.host`, one start at a time, 5 wrong passwords lock it for
  15 minutes, optional signed tags (`update.require_signed_tags`). Linux: `scripts/upgrade.sh` through the fixed
  root-owned `goose-web-upgrade.service`/`.path` worker and a narrow polkit rule.
- **Goose**: on Windows `goose_update.script -Version <version>`; on Linux the root-owned
  `goose-web-goose-update.service`/`.path` worker (`scripts/goose-update-worker.sh`, installed by `install.sh`,
  pinned to `--goose-binary` and `--goose-update-repo`). The worker asks GitHub itself for the newest release,
  requires the tag `v<version>`, the asset's size and `digest` (SHA-256), an https GitHub URL and an archive with
  exactly one plain `goose` file, checks `--version`, replaces the binary atomically and writes `FINISHED`. A
  writable `goose.binary` folder (for example `~/.local/bin`) is updated by the gateway directly.
- After a Goose update, every live worker is marked for restart and picks up the new binary when its run ends.
  Details: [ADMINISTRATION 20](docs/ADMINISTRATION.md).

### Interface and integrations

- **Web UI**: build-free ES-module SPA with the **Files** page, **Herd**, chats with live activity, **Recipes**,
  **Skills**, **Schedules**, **MCP Apps** (sandboxed, opaque origin, standalone and inline), **Extensions**,
  **Admin** console (users, teams and their locations, providers, **Security** - Prompt Guard, adversary review,
  the reviewer model and the Goose Web guard - **Adversary rules**, sandbox, updates, system, audit log),
  **Settings**; installable **PWA** with notifications and webhooks.
- **Accessible and consistent** (1.32.0): WCAG AA contrast in all eight themes, every control named for screen
  readers, a skip link, an accessible command palette, 44 px touch targets on touch screens, no sideways scrolling
  at 390 or 1440 px, one type and spacing scale (Inter, self-hosted), motion behind `prefers-reduced-motion`, and
  the words of [UI-VOICE](docs/UI-VOICE.md).
- **API**: REST under `/api` and JSON-RPC over `/ws`: [docs/API.md](docs/API.md); ACP methods used:
  [docs/acp-reference.md](docs/acp-reference.md). API tokens; herd **peers** between gateways.
- **CLI**: `goose-web init`, `user`, `check`, `version`, `sandbox status|install-mxc|devices`, `guard
  install-model`, `tls status|renew|export-ca|trust`, `ip unblock`, `gateway status|drain|undrain`.

### Documentation

| Guide | For |
|---|---|
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | Everyone who signs in: every screen, chat, live activity, recipes, schedules, settings |
| [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md) | Whoever runs the gateway: install, users, teams, policies, sandbox, guard, backups, upgrades, audit, SIEM |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every configuration key, CLI, profile layout, scheduler rules |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptom, cause and fix |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Developers: how it works inside, boundaries, file map |
| [docs/API.md](docs/API.md), [docs/acp-reference.md](docs/acp-reference.md) | REST/WebSocket contract and the Goose ACP methods used |
| [docs/SECURITY-ASSESSMENT.md](docs/SECURITY-ASSESSMENT.md), [SECURITY.md](SECURITY.md) | Threat model, findings, addenda per release, hardening checklist, how to report a vulnerability |
| [docs/UI-VOICE.md](docs/UI-VOICE.md) | The exact words every screen uses |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release, and security fixes to upgrade for |

## Architecture

```mermaid
flowchart LR
  B["Browser / PWA (many users, many tabs)"] -- "HTTPS" --> RP["Reverse proxy (TLS)"]
  RP -- "HTTP: REST /api + /ws JSON-RPC" --> GW["goose-web gateway :8710<br/>auth, policy firewall, hub, herd, audit"]
  GW --- DB[("SQLite<br/>_system/goose-web.db")]
  GW -- "one persistent ACP websocket per profile<br/>ws://127.0.0.1:random/acp + per-worker secret" --> W1["goose serve<br/>admin, native profile"]
  GW -- "ws://127.0.0.1:random/acp" --> W2["goose serve<br/>GOOSE_PATH_ROOT=profiles_root/alice"]
  GW -- "ws://127.0.0.1:random/acp" --> W3["goose serve<br/>GOOSE_PATH_ROOT=profiles_root/bob"]
```

- The browser talks JSON-RPC over `/ws`. The hub rewrites request ids and holds **one** upstream ACP connection
  per profile, shared by all of that user's tabs. A closed tab never cancels a run.
- Workers start on first use, on loopback, with a random port and a random secret. They stop when idle and restart
  with backoff after a crash. On Windows a kill-on-close Job Object ties them to the gateway. Each non-admin
  worker runs in its own sandbox (MXC).
- Every non-admin ACP call goes through a default-deny method firewall (`goose_web/policy.py`).
- Each person gets an isolated Goose profile: `GOOSE_PATH_ROOT=<profiles_root>/<user>`, so their chats, recipes,
  skills, extensions, providers and secrets stay in their own folder. The admin keeps their native Goose profile
  (for example `%APPDATA%\Block\goose`), with all of its chats, recipes and settings; nothing is copied around and
  Goose Desktop keeps working on the same profile.

REST and WebSocket contract: [docs/API.md](docs/API.md).

## Windows and Linux

Goose Web runs on **Windows** (Windows 10/11 and Windows Server 2019 or later) and, since 1.31.0, on **Linux**
x86_64 as a systemd service (`scripts/install.sh`); `goose-web serve` refuses any other system (macOS has no
per-user sandbox). Each non-admin user's agent runs in its own container, so the operating system enforces the
folder boundaries between users and blocks loopback ([ADMINISTRATION 11.6](docs/ADMINISTRATION.md)):

- **Windows**: Microsoft Execution Containers (MXC, the default since 1.19.0) needs **Windows build 26100.9278 or
  later** (Windows 11 24H2 / Server 2025 code base); on older Windows set `sandbox.backend: appcontainer` (or
  `sandbox.fallback: appcontainer`). Without either, sandboxed users' agents do not start (fail closed).
- **Linux**: the same pinned MXC package (`@microsoft/mxc-sdk` 1.0.1, the `lxc-exec` executor) with its
  **bubblewrap** backend: a user-namespace sandbox per member (profile, team folder and writable team locations or the person's own folders read/write;
  Read only team locations and program folders read-only; a denied folder hidden completely - for the spelling entered, see [Limitations](#limitations)), the egress proxy as the only way out.
  `scripts/install.sh` installs the apt packages, the unprivileged `goose` system user, the git clone with its
  virtualenv, the systemd unit `goose-web.service`, the AppArmor profile `goose-web-lxc-exec` (for hosts where
  `kernel.apparmor_restrict_unprivileged_userns` is 1) and the fixed root-owned update workers
  (`goose-web-upgrade.service` / `.path` + a polkit rule for restarting `goose-web.service` only, and
  `goose-web-goose-update.service` / `.path` for Goose).

Linux and macOS/Docker: macOS and other systems have no equivalent per-user sandbox in Goose Web; releases up to
1.12.0 in the git history contain an old Linux/macOS installer and Docker files, unsupported.

## Deployment

goose-web is installed natively on Windows (`scripts\install.ps1`) or on a Linux server (`scripts/install.sh`). The
gateway runs in a Python virtual environment next to the Goose you installed yourself. On Windows the admin can
share the existing Goose Desktop profile (`%APPDATA%\Block\goose`), so Desktop and the browser see the same chats,
recipes and settings. The installers install the Python dependencies from the hash-locked `requirements.lock`
(`pip install --require-hashes`), and then goose-web itself with `--no-deps`.

On Linux (Ubuntu 26.04, Debian 12+ with its security updates; bubblewrap 0.11 or later for sandboxed members), as root:

```bash
sudo bash scripts/install.sh --admin NAME      # apt packages, goose user, venv, config, unit, AppArmor, update workers
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml \
     sandbox install-mxc --if-missing         # the pinned lxc-exec executor (bubblewrap backend)
sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml \
     guard install-model --if-missing         # Prompt Guard 2 model: install.sh does it since 1.32.1 - run it if it warned
```

The gateway runs as the unprivileged `goose` user under systemd (`systemctl status goose-web`). Put the goose Linux
binary (`x86_64-unknown-linux-gnu`) at `goose.binary` in the config (for example `/usr/local/bin/goose`). Admin >
Settings > Updates updates both halves of the stack from the browser on Linux too: **Goose Web** through
`scripts/upgrade.sh` (the root-owned update worker) and **Goose** through the root-owned goose-update worker
(`install.sh` installs it, pinned to `/usr/local/bin/goose` and `block/goose` unless given `--goose-binary PATH` /
`--goose-update-repo OWNER/NAME`; it downloads the release's `goose-x86_64-unknown-linux-gnu.tar.gz` itself, whose
SHA-256 must match the release's `digest`, and replaces the pinned binary). Set `goose.binary` in config.yaml to the
same path. `install.sh` refuses to run from a folder the service account can write: on a re-run, run it from a
root-owned clone (`sudo git clone https://github.com/GhostNet117/Goose_Web_UI.git /root/goose-web-src && sudo bash
/root/goose-web-src/scripts/install.sh ...`). Details: [ADMINISTRATION 3.3](docs/ADMINISTRATION.md).

On Windows: the admin profile is found automatically at `%APPDATA%\Block\goose`. If it is not there, the installer
asks for the folder; if you leave the answer empty, you get a fresh profile in `C:\Goose_Web_Profiles\appdata`. The
installer registers a logon task (runs as you, non-elevated) and a firewall rule through **one** elevation prompt;
use `-NoService` to skip that. LAN or reverse proxy example (gateway host `192.168.1.10`, proxy `192.168.1.2`):
`scripts\install.ps1 -BindHost 192.168.1.10 -PublicUrl https://goose.example.org -TrustedProxy 192.168.1.2 -FirewallRemoteAddress 192.168.1.2`

## Reverse proxy

The gateway has built-in HTTPS (`tls auto`: a local CA and an auto-renewed certificate for every name of the host;
[ADMINISTRATION 6.3](docs/ADMINISTRATION.md)), your own PEM files, or plain HTTP behind a reverse proxy that
terminates TLS. With a proxy, Caddy example (it proxies WebSockets and sets `X-Forwarded-*` by default):

```
goose.example.org {
    reverse_proxy 192.168.1.10:8710
}
```

Then tell the gateway its public URL and trust only the proxy:

```yaml
# <profiles_root>/_system/config.yaml
server:
  host: "192.168.1.10"
  public_url: "https://goose.example.org"   # Secure __Host- cookie, HSTS, Origin checks, OIDC redirects
  trusted_proxies: ["127.0.0.1", "::1", "192.168.1.2"]
```

Limit the gateway port to the proxy in the firewall (`register-service.ps1 -FirewallRemoteAddress <proxy ip>`).
The gateway accepts only allow-listed Host headers (the `public_url` host, `localhost`, `127.0.0.1`, `::1`, the bind
address and `server.allowed_hosts`). With `public_url` set, browser origins come from it. If you also open the
gateway directly, for example at `http://192.168.1.10:8710`, add that origin to `server.allowed_origins`. Single
sign-on (OIDC) needs `public_url`.

## Configuration

Settings come from built-in defaults, then `config.yaml` (`--config`, `GOOSE_WEB_CONFIG` or
`<profiles_root>/_system/config.yaml`), then environment variables `GOOSE_WEB__SECTION__KEY`. Sign-in methods,
branding, peers and policies are managed in the admin UI; host tools are defined only in `config.yaml`, by whoever
administers the machine. `goose-web check` diagnoses a setup.

Every key, the CLI, policies, profile layout, scheduler rules and scripts are described in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Limitations

- **Without the sandbox, profile isolation is a privacy boundary, not a hard security boundary.** All workers run
  as one OS user. The sandbox (MXC, on by default) confines non-admin users' agents; without it, a tool that
  can read files or run commands can reach other profiles. That is why the shell/developer extensions are
  off for non-admins unless their policy sets `allow_shell`. Admins have the full power of that OS account.
  Team folders and team policies are enforced by the gateway, not by OS permissions, so keep Shell and raw config
  editing off for non-admin teams.
- **Goose's home-folder skill, recipe and agent folders belong to the gateway's OS account.** Goose finds
  `~/.agents/skills`, `~/.agents/recipes`, `~/.agents/agents` (and the `~/.claude`, `~/.goose` and `~/.config/agents`
  equivalents) through the operating system's home folder; `GOOSE_PATH_ROOT` does not move them. With the sandbox
  (on by default; measured with both backends) members' agents cannot read them: an administrator offers chosen
  skills and recipes to a team as library items, and nothing is shared by default. Without the sandbox every
  profile's Goose loads them.
- **A sandboxed agent can read the registry of the gateway's Windows account** where Windows lets application
  containers read it - with MXC and with the AppContainer backend. That includes the account's user environment
  variables (`HKEY_CURRENT_USER\Environment`) and the machine's environment variables. Keep secrets out of them
  (for the user variables: or run the gateway under an account used for nothing else); `goose-web check` names the
  variables whose names look like secrets.
- **One scheduler per profile.** Goose Desktop and the gateway must not both run the scheduler for the native
  profile, or jobs fire twice. `native_scheduler: auto` (the default) runs it in the gateway only while Desktop is
  closed.
- **A team folder cannot be a network (UNC) path.** A network share can be a team location on Windows (the
  AppContainer backend cannot grant it to agents; on Linux mount the share and add the mount point). Add only
  shares on servers your organization runs: the share's server answers every request and could lead Goose Web
  elsewhere ([ADMINISTRATION 9.9g](docs/ADMINISTRATION.md)).
- **On Linux, Denied and Read only folders hold only for the spelling entered.** On a mounted share whose server
  ignores case or knows short (8.3) names, and on any file system that ignores case, another spelling reaches them -
  in the file browser and in the sandbox. Mount only what the team may reach, take the rights away on the server,
  or use a case-sensitive export ([ADMINISTRATION 9.9g](docs/ADMINISTRATION.md)).
- **macOS and Docker are not supported**; Windows and Linux (x86_64, systemd) are.
- **No external penetration test was done.** The security assessment is a code review that checks every claim
  against the source, with automated scanning, plus independent reviews (see
  [SECURITY-ASSESSMENT.md](docs/SECURITY-ASSESSMENT.md)); it says what was and was not verified.

## Development

```bash
uv venv
uv pip install --require-hashes -r requirements.lock   # the locked runtime dependencies
uv pip install --no-deps -e .
uv pip install pytest pytest-asyncio
python -m pytest             # use the venv's python: .venv\Scripts\python -m pytest on Windows
```

The tests need no Goose: the hub tests use a fake ACP agent. Code lives in `goose_web/` (Starlette + uvicorn, SQLite)
and a build-free ES-module SPA in `goose_web/static/` (vendored libraries listed in
[goose_web/static/vendor/README.md](goose_web/static/vendor/README.md), checked against `SHA256SUMS` by the
tests). When you change dependencies in `pyproject.toml`, regenerate the lock file with
`pip-compile --generate-hashes --strip-extras -o requirements.lock pyproject.toml`.

## Contributing

Issues and pull requests are welcome. Please run `python -m pytest` before you open a pull request, and add tests
for behaviour you change. Report security problems privately as described in [SECURITY.md](SECURITY.md), not
in a public issue.

## License

[Apache License 2.0](LICENSE). Copyright 2026 Goose AI Web Interface contributors.

Third-party components and the Llama Prompt Guard 2 model licence: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
