# Changelog

## 1.32.2 - 2026-12-26

**1.32.1, with a release tag whose CI is green. Goose Web itself is unchanged.**

- The CI of the tag `v1.32.1` failed on two new checks of its tests, not on Goose Web: the `bash -n` checks of
  `install.sh` and `upgrade.sh` ran the `bash` on the PATH of GitHub's Windows runner, which is the WSL launcher and
  exits 1 without a Linux distribution. They now use a bash that runs (Git for Windows' bash there), and on GitHub's
  runners they must run - a missing bash fails them instead of a skip - so a green CI shows the Linux scripts were
  parsed. These are the two test-only commits after the tag `v1.32.1`.
- An installation of 1.32.1 has nothing to do: the Update button offers 1.32.2, the same Goose Web (the update
  restarts the gateway, as every update does).
- A Linux installation of 1.31.0 or 1.32.0 still needs the Prompt Guard 2 model's command once after the update
  (1.32.1): `sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`.

## 1.32.1 - 2026-12-25

**Prompt Guard 2 on Linux, and a coverage card that no longer calls a missing model working.** (FIX
prompt-guard-model-and-coverage; SECURITY-ASSESSMENT 31.)

- **Linux installations get the Prompt Guard 2 model.** `scripts/install.sh` installs it (`guard install-model
  --if-missing`, as the service user: about 117 MB, the pinned asset of the GitHub release
  `prompt-guard-2-22m-onnx-1`, SHA-256 checked) and `scripts/upgrade.sh` installs it when it is missing (its step 5b),
  as `install.ps1` and `upgrade.ps1` always did. Before, no Linux installer did: unless an administrator ran the command by hand, Prompt
  Guard ran on Goose's patterns only and the Goose Web guard's classifier failed open. A failed download is a warning; install.sh's *Next
  steps* name the command. **A Linux installation of 1.31.0 or 1.32.0 needs it once** - the Update button to 1.32.1
  still runs the installation's old `upgrade.sh`, which does not install it:
  `sudo -u goose /opt/goose-web/.venv/bin/python -m goose_web --config /var/lib/goose-web/profiles/_system/config.yaml guard install-model --if-missing`.
- **The coverage card asks whether the model can score** (Admin > Security): the
  *Prompt Guard 2 endpoint* row is a gap while the model is not installed (closed by `goose-web guard
  install-model`) or cannot be used (its reason; no button on the page closes it, `goose-web guard status` says
  why) - before, it was `ok` as soon as the port listened. The detection row then - and while the endpoint does not listen -
  says "with Goose's patterns only for now" instead of claiming Prompt Guard 2 scoring. A model state that cannot be read counts as not usable.
  A runtime that cannot load (onnxruntime, tokenizers) while the model's files are there is an error now - the guard
  service recorded it as *not installed*, its health then read *idle*, and the Goose Web guard card said *Installed, not
  loaded yet* - so the coverage card shows it as a model that cannot be used. A load that fails when the gateway warms the
  model up at its start (`guard.warm_up`, on by default) is recorded at once; it stayed *loading*, which the card
  counts as usable, until the first classification. The verdict names the command (*the
  command shown with it closes it*) where it said *the buttons below close it*.
  `goose-web security status` says under the classifier switch, while that switch is on, whether the model's files
  are installed (*Prompt Guard 2 model: installed*, or *NOT usable (...)* with the command) - it printed only the switch. It does not load
  the model: a runtime that cannot load still reads *installed* there; `goose-web guard status` and the card say why.
- **Linux: the pin row is a note, not a gap nothing closes.** Off Windows there is no user environment Goose Web can
  pin `SECURITY_PROMPT_ENABLED_OVERRIDE` in, so *Locked in the Windows environment* was a gap without a remedy and a
  Linux installation whose administrator uses the native profile read `NOT guarded` for good. The row - *Locked in
  the environment of Goose Web's workers* - now says what is pinned there (every Goose Web worker) and what is not (a
  goose started by hand reads config.yaml, which Goose Web re-checks every few minutes). An unmanaged native profile
  is still a gap; on Windows an administrator's Goose whose user environment is not managed (`guard.native_env` or
  `guard.native_profile` false) stays a gap, as before (review A10 of 2026-12-08; SECURITY-ASSESSMENT 27.3). `goose-web security status` says the same: on Linux
  its *pinned in the environment* line read `user environment SECURITY_PROMPT_ENABLED_OVERRIDE: not set`, always.
- **What Prompt Guard looks at, said exactly**: the Prompt Guard card of Admin > Security and ADMINISTRATION 9.11 -
  the chat's recent **user** messages; injections in what people type or paste, not in what tools return or in files
  the agent reads. `install.ps1` says *Admin > Security* (it said *Admin > Prompt guard*). The service worker is
  `gw-shell-v47`.
- Tests: `tests/test_prompt_guard_model_coverage.py`, 24 checks. On the 1.32.0 code as it is, 22 of them fail: 17 at
  the behaviour they pin, and 5 already at patching the `goosesec._is_windows` seam 1.32.0 lacks. With the seam added
  (to the test file's copy only), 3 of those 5 fail at the behaviour too and 2 pass - they keep rules 1.32.0 already
  had (a given user-environment store, the Windows pin rule). The 2 `bash -n` checks of the Linux scripts pass on
  1.32.0 too. At the release: Windows with the real Goose
  1997 passed, 23 skipped; Python 3.11 1991 passed, 29 skipped; Linux 1720 passed, 300 skipped (the skips: platform-specific
  tests, opt-ins, and tests whose prerequisite the test machine lacks - the MXC executor in the Windows clone, Node.js
  on Linux); live on a Linux test installation without the model, `install.sh` and `upgrade.sh` installed it.
- **After the tag (2026-12-26):** the CI of `v1.32.1` failed on the two new `bash -n` checks, not on Goose Web: on
  GitHub's Windows runner the `bash` on PATH is the WSL launcher, which exits 1 without a Linux distribution. The
  checks now use a bash that runs (Git for Windows' bash there), and on GitHub's runners they must run - a missing bash
  fails them there instead of a skip - so a green CI shows the Linux scripts were parsed. The code of 1.32.1 is
  unchanged: this note comes with test-only commits after the tag, released as 1.32.2.

## 1.32.0 - 2026-12-24

**Prompt Guard and adversary review as two switches (and one button for both), a cheaper reviewer model for adversary
review, a page for the adversary rules, team locations on network shares (every share operation through verified
handles on Windows), and a pass over every page for consistency, accessibility and feel.** (Spec 051.)

### Prompt Guard and adversary review

- **Admin > Security** (was "Prompt guard"): Prompt Guard (Goose's own prompt-injection detection, scored by Prompt
  Guard 2 on this computer) and adversary review (a model judges each reviewed tool call against the rules) are
  switched separately - turning Prompt Guard off no longer turns adversary review off - and **Turn on both** / **Turn
  off both** do both at once. Two cards say, in the same rows, what each one looks at, catches and does, what it checks
  and what it costs, with a side-by-side table. The coverage verdict is `off` only when both are off; adversary review
  alone is `NOT guarded` (Prompt Guard off is a gap that Turn on both closes). Code Mode's block holds while either
  protection is on.
- **Reviewer model**: choose a model gateway route and one of its models for adversary reviews (for example a small,
  fast model) instead of each chat's own model. Goose itself always reviews on the chat's own provider and model and
  has no setting for another, so Goose Web does it where it carries the model calls: the model gateway recognises
  exactly the shape of Goose's review request (pinned to Goose 1.61.1-1.64.0) and answers it on the reviewer route -
  only for a member whose team may use that route and model anyway. Every other member's reviews stay on their chat's
  own model, so a review is never a way to reach a model the team was not given. The review keeps Goose's own output
  limit - never more than a limit the reviewer route declares for that model - and loses what is not a review (tools,
  streaming to the provider; a streamed request still gets a streamed answer). The answer must carry ALLOW or BLOCK on
  its first line: a missing, malformed or cut-off ALLOW, or an ALLOW from an answer that did not end normally, is
  asked again of the chat's own model, a BLOCK counts even when cut off, and if the reviewer cannot answer the chat's
  own model does (the exact rules: *Reviewer model* below). Applies to sandboxed members; the administrator's Goose
  (Desktop, CLI, scheduled recipes, administrators' Goose Web chats) and members without the sandbox keep reviewing on
  each chat's own model - the page and `goose-web security status` say so. The page shows how many sandboxed members
  the chosen model answers (*Answers the reviews of N of M sandboxed members*) and counters: answered by the reviewer,
  answered by the chat's model because the reviewer could not, kept on the chat's model because the member's team may
  not use the reviewer route and model.
- **Admin > Adversary rules**: the one adversary.md every Goose profile gets (every member's and the administrator's,
  not per team) - reviewed tools, a rules editor with a character count, the exact file Goose reads, Goose's built-in
  rules, Save and apply.

### Team locations and network shares

- A team's extra folders are now **team locations** with a name members see (`policy.root_labels`), an access (read
  and write, read only, denied) and a **Check** button (`POST /api/admin/teams/{id}/locations/check`: the rules of a
  save for that one folder, reachable, exists, readable, writable - with a create-and-delete probe - and, on Linux, the mount's file system
  type; audited as `team.location_check`).
- **Network shares**: on Windows a location can be `\\server\share` or a folder in it (also written `//server/share` or
  `\\?\UNC\...`, stored canonically). The MXC sandbox grants it with the same read / write / deny semantics as a local
  folder (verified with MXC 1.0.1 against a NAS), and the file API serves it - inside it only. Refused: shares of this
  computer (any name that resolves to it, and a name that cannot be resolved), administrative shares (`...$`), device
  paths, `..`, WebDAV forms and IPv6 addresses written with colons (the `ipv6-literal.net` form counts as a host
  name); a share that leads to another server or share (a DFS link or a redirect: add that folder itself) or is part
  of a DFS namespace (add each target share itself); a share at, above or inside a protected folder (Goose Web's
  system or profiles folder, a native Goose profile, Goose Web's install, or the account Goose Web runs as - its
  profile folder itself or a folder above it, and its AppData), also through a DFS target; a read-only location inside
  a writable one, also when the two spell the same server differently; a location, denied or read-only folder written
  through a link or a short (8.3) name on the server (enter the folder as it really is). A share is never a chat's
  working folder on Windows (cmd cannot use one), chat attachments do not go to one (a chat never works in one on
  Windows, so the page never sends one there; `POST /api/fs/upload`, and `POST /api/fs/uploads` for a chat, also
  answer `400 bad_path` for a share: upload to it from the Files page), and the AppContainer backend never grants one.
  The team's own folder stays local. On Linux, mount the share (CIFS, NFS ...) and add the mount point - nothing new
  is needed there; but Denied and Read only folders there hold only for the spelling entered (Linux compares paths
  as written), so on a share whose server ignores case or knows short names another spelling reaches them - mount
  only what the team may reach (ADMINISTRATION 9.9g).
- **Only shares on servers your organization runs.** A share's server answers every request Goose Web makes in it.
  Every read, listing and change Goose Web makes there goes through a handle checked to be on the location's server
  and share - where it is and where it physically is - so a DFS referral or a redirect between the check and the use
  is refused (*Network shares hardening* below). What the server does behind the share cannot be seen from here: a
  junction on the server inside the same share is followed by the server itself, and the sandboxed agent reaches the
  share through MXC, whose handling of short names and links on the server rests on the spec 051 measurements. Never
  add a share on a member's own computer - the team page says so next to every network share (SECURITY-ASSESSMENT 30).
- **A-12 still holds**: the gateway resolves (and so connects to) a network path only inside a location an
  administrator configured; nothing outside the roots is ever resolved, so a made-up `\\server\share` makes no name
  lookup and no SMB connection. Share work never runs on the gateway's event loop, so a slow server cannot stall
  anyone else: a bounded pool (16 at a time, 4 per server, at most 5 s for one resolution), and share requests are
  limited per person (at most 2 at a time, 1 on a server with fewer than 4 cores) and for all people together (half
  of the default thread pool) - beyond either, `429 busy` ("Too many requests for a network share are running for
  you at once; try again in a moment."). Servers are compared by identity (a name, its short name and its
  addresses; unknown addresses count as the same server), so a deny or a protected folder is never missed by another
  spelling. A share whose server does not answer costs one bounded wait (about 3 s) and then `503 share_unreachable`
  for 30 s - only for a location the caller holds; anyone else gets the usual `403`.

### Network shares hardening (Windows; security finding R6-3, review loops 2 and 3)

- **Every share operation through a verified handle** (`goose_web/winshare.py`, `goose_web/shareio.py`; R6-3,
  CWE-367). On Windows every read, listing and change on a share goes through a handle verified to be on the checked
  server and share: reads, listings, file details, previews, SHA-256, the sizes in the preview and read audit rows,
  downloads, new folders, uploads, renames, moves, copies, deletes and restores. No content is read and nothing is
  changed through an unverified open; a request may open an item more than once, and each open is verified. The
  handle must be on the checked server and share both where it is (its final path) and where it physically is
  (`FileNetworkPhysicalNameInformation`: the target of a DFS referral); a network handle whose physical place cannot
  be told is refused. New items are made inside the verified folder's handle and removed again when the share put
  them anywhere else, or when they cannot be checked. A folder is listed through its handle, and its denied
  sub-folders are compared under the path of that same open. Some existence and identity look-ups are still made by
  name - whether a name is taken, whether a path is a folder, whether a file is still the one uploaded (its
  *Uploaded* details), a deleted item's size, kind and stored SHA-256 (when one is known; kept in the recycle bin and
  the `files.delete` audit) and the free space for an upload; they read no content and change nothing: they decide
  an answer (a `404`, a `409`, a `507 disk_full` or a refusal), a free name to try, whether the *Uploaded* details
  are given, or the size - and the stored SHA-256, when one is known - recorded for a deleted item. Local folders,
  and shares mounted on Linux, work as before.
- **A share that sends Goose Web elsewhere** gets nothing read or changed: a download answers `403 denied` with *The
  share sent this file to another place; it is not sent.*, a listing *The share sent this folder to another place;
  it is not listed.* and the file details *The share sent this item to another place; nothing is shown.*; a preview,
  a SHA-256 and `GET /api/fs/read` answer `404 not_found` (*File not found*; *Not found* for a SHA-256) when their
  first open - the stat that checks the file - is sent elsewhere. When that check passes and a later open of the
  file is sent elsewhere: a SHA-256 and the preview (its read of the first bytes and of the content) answer `403
  denied` with *The share sent this item to another place; nothing was read or changed.*, and `GET /api/fs/read`
  answers `403 denied` with *The share sent this file to another place; it is not read.*; a plain access denied at
  that read is *Access denied by the file system (or the file is in use)* (a local file's too) and a file gone by
  then `404`. The last open of a preview and of `GET /api/fs/read` - the stat for the audit row, after the
  content was read - answers `404 not_found` (*File not found*) when it is sent elsewhere: nothing is returned and no
  audit row is written. The file details open the file once more, to read its type: sent elsewhere, they answer
  `200` with the type `unreadable`. A change sent elsewhere changes nothing: a new folder, rename or restore answers
  `403 denied` (*The share sent this item to another place; nothing was read or changed.*), an upload `403
  read_only_folder`, an upload piece whose partial file is sent elsewhere
  `409 upload_lost`, and a move or delete answers `200` with the item under `failed` and that refusal. The
  location's **Check** says *the share sent the gateway to another place (a DFS referral or a redirect)* when its
  read of the folder is sent elsewhere, and *the gateway's account cannot write there (SentElsewhere)* when only its
  write test is.
- **Downloads from a share** are sent from the verified handle, through Starlette's `FileResponse._open_file`
  (Starlette 1.10.0 in `requirements.lock` has it). Where the installed Starlette has no such hook, a share download
  answers `503 unavailable` (*This server cannot send a file from a share safely (its Starlette has no file-open
  hook); ask an administrator to update Goose Web.*) rather than open the file again by name.
- **No DFS namespace as a location.** A share that is part of a DFS namespace (its server reports
  `SMB2_SHARE_CAP_DFS`: its links can lead to other servers) is refused as a Read & write or Read only location when
  saved (*the share is part of a DFS namespace (its links can lead to other servers): add each target share itself as
  the location*) and at every sandbox start (*the share is part of a DFS namespace (its links can lead to other
  servers): grant each target share*). The checks at save and at every MXC grant ask where a location physically
  leads; one that resolves to a place that is no network location (a local folder through a link, a device form) is
  refused as leading elsewhere. Protected folders are compared where they physically are too (a DFS target).
- **Share folders as they really are.** A network denied or read-only folder, and a network location, written through
  a link or a short (8.3) name on the server is refused when saved (*the folder is reached through a link or a short
  name on the server (it really is X): enter X itself, so it holds whatever name a member uses*), and the sandbox
  does not get such a location (*the location is written through a link or a short name on the server (it really is
  X)*). A denied or read-only folder whose share does not answer is not saved (*the share did not answer, so whether
  the folder is written as it really is (no link or short name on the server) cannot be checked now - save it again
  when the share answers*); a Read & write location is saved as written then, and every sandbox start resolves it
  again. A resolution is remembered for 60 seconds and a failed one for 10 seconds: a save or a sandbox start inside
  that time gets the remembered answer.
- **READ-ONLY WINS** is decided against every read-only folder, also one whose server name cannot be looked up at that
  moment. A share deny holds by server identity also for a local path that resolves into the share (a link).
- **Listings**: a name with a colon is left out (on Windows it is no file name), entry paths are joined as text, and a
  listing that never ends is given up (a delete of a folder tree stops when a server keeps listing new names).
- **Share slots**: a request gives its share slots back when its answer starts - a download once its file is open, an
  upload piece before its bytes are received (its first checks, like the start of an upload, run in the request's
  own slot and can answer `429 busy`). One person runs at most **2** share requests at a time (1 on a server with
  fewer than 4 cores; it was up to 4 on 12 or more cores) - at most half of the 4 path resolutions Goose Web runs on
  one server at once, so one person cannot make everyone else's paths on that server be refused. A download's reads
  and its close, and every blocking step of an upload on a share (cancel, piece writes, fsync, close, SHA-256,
  placing, hiding, discarding), take a share slot while they run. Cancelling an upload on a share deletes its partial
  file before the upload is marked aborted, so a cancel refused with `429 busy` changes nothing and can be sent again.
  A cancelled share call keeps its slot until its thread has ended.
- **Chat attachments**: `POST /api/fs/uploads` with `target` `chat` (or none) refuses a network folder like
  `POST /api/fs/upload` - `400 bad_path` (*Attachments are saved in the chat's folder, which cannot be a network
  location. Upload to a share from the Files page.*).
- No network location from a device form behind `\\?\UNC\` (`\\?\UNC\?\...`, `\\?\UNC\.\...`, `\\?\UNC\..\...`).
- Location names (`root_labels`): one name per folder, and a person's name for a folder replaces the team's however
  the folder is spelled.

### Reviewer model

- An ALLOW counts only from an answer that ended normally: `finish_reason` `stop` - an answer without a
  `finish_reason` (some OpenAI-compatible providers leave it out) is not trusted either. On an Anthropic-engine
  reviewer route only `stop_reason` `end_turn` and `stop_sequence` are a normal end; `refusal`, `pause_turn`,
  `model_context_window_exceeded` or no reason hold no ALLOW. Such an answer is asked again of the chat's own model.
- A first word that starts with BLOCK (BLOCKED, Blocking, BLOCKS) is a block - failing closed, never judged again by
  the chat's own model; a longer word that starts with ALLOW (ALLOWED) stays no verdict. Only ALLOW and BLOCK in ASCII
  letters, in any case, are a verdict: a Unicode look-alike (the KELVIN SIGN for the K of BLOCK) is none.
- A limit the reviewer route declares for the model (`max_tokens` or `max_completion_tokens` in the model's
  `request_params`) caps a review: the limit sent is the smaller of Goose's and the declared one, in every limit key
  that is sent. With nothing declared, Goose's own limit stands; a declared `null` is no cap - it does not remove
  Goose's limit from a review, which carries that limit (or a smaller declared one) in every limit key the route
  declares, also one declared `null`. A review the cap cuts short is no ALLOW: unless its first line already says
  BLOCK (which counts), the chat's own model reviews that tool call instead.
- A reviewer answer whose message is not an object is no verdict, and a malformed `created` never breaks the reply.
- Chats on an Anthropic-engine route: `stop_reason` `refusal` is now `finish_reason` `content_filter`, and
  `model_context_window_exceeded` and `pause_turn` are `length` (they were `stop`).

### Linux

- An upload's file identity includes the file handle (`name_to_handle_at`: the inode number and its generation).
  ext4 and xfs give a deleted file's inode number to the next new file at once, so a file deleted and made again
  under the same name is never taken for the upload - not when the upload finishes, not for the Files page's
  *Uploaded* details, not by a move, and not by retention (which deletes only the uploaded file). Identities stored
  before (two parts) still match on those two parts.
- Self-update never takes a `git` from a relative `PATH` entry (the working folder), nor the Git for Windows fallback
  off Windows, where `C:\Program Files\Git\cmd\git.exe` is a relative path (A-12).
- The test suite runs on Linux: tests that assumed Windows run their Linux branch or are skipped with a reason (58
  failed on Linux before).

### Files

- **Names with emoji on Windows**: a rename or a move to a path with two or more characters outside the Basic
  Multilingual Plane (two emoji) failed with "string too long" - the new name was sized in code points instead of
  UTF-16 units (with one such character it only worked because Windows read past the buffer). Rename and move now
  size it in UTF-16 units (`files._hrename` through `winshare.rename`).

### Security review (spec 051)

- **Loop 1**: six rounds of the fresh-reviewer security loop over the whole change found 35 issues (12 medium, 23
  low, none high), fixed with regression tests (`tests/test_network_offloop.py`, `tests/test_reviewer_model.py`); the
  DFS referral one (R6-3) was mitigated only in part until the handle-based share operations above closed it. The
  loop stopped at its six-round cap.
- **Loop 2** (Claude Mythos reviewers, six rounds over the whole change: 5, 7, 4, 3, 3 and 3 findings - 1 high,
  4 medium, 20 low): all fixed with regression tests (`tests/test_security_loop2.py`; for the declared output limit
  of round 3, `tests/test_reviewer_model.py` and `tests/test_hardening_051.py`); it stopped at its six-round cap.
  **Loop 3** (Claude Mythos reviewers): round 1 found one low (the whole-file read of a finished folder upload on a
  share ran in the Files pool without a share slot), fixed; round 2 was clean on 2026-12-24.
- **Loop 4, the release review** (Claude Mythos reviewers; besides the packet's diff every changed test file whole,
  the release and supply chain - the vendored font, `SHA256SUMS`, the removed assertions and added skips - and the
  documentation): round 1 found 6 (3 medium, 3 low), all fixed: members' agents may write network locations, so a
  folder on a share - written as one or reached through a mapped drive or a link - and a person's own extra folder
  now count as folders members can write: an administrator's recipe there does not follow into the teams by
  itself, and an administrator's chat there must confirm its Goose plugins (CWE-829); a network location stays a
  protected top folder while its server name does not resolve (CWE-636); the Linux spelling note above; 1.32.0 is
  published as one commit; SECURITY-ASSESSMENT 30 updated. Round 2 found 1 low, fixed: a skill whose Markdown
  heading carried a `data-*` attribute name that the browser's `setAttribute` refuses made the Skills page fail
  (CWE-755). Round 3 found 2 (1 medium, 1 low), fixed: TROUBLESHOOTING 21 told an administrator to switch a
  Denied or Read only share folder to Read & write for its Check - the team page saves every change, so that
  granted the folder; it now says how to test the server without changing the row (CWE-1068); and a heading
  with very many children made the Skills page fail (CWE-755). Round 4 found 1 low, fixed: a member's path written
  as a local one that leads through a link into a network location is refused - members reach a share only by its
  network path, so the share gate and the verified handles apply to it (CWE-41; administrators, who may open any
  local path, are not held by this check). Round 5 was **CLEAN** on 2026-12-24.
  Details: SECURITY-ASSESSMENT 30.
- **Release fixes**: `GET /api/fs/read` says *Access denied by the file system (or the file is in use)* for a plain
  access denied (it gave the share text for every one, a local file's too) and `404` for a file gone meanwhile;
  the preview answers a refused read of the content (`403`) instead of a `500`; a SHA-256, a preview, a new folder,
  a rename, a restore and the `failed` entry of a move or delete that a share sends elsewhere now say so (*The
  share sent this item to another place; nothing was read or changed.*) instead of *Access denied by the file
  system (or the file is in use)*; a relative
  location is refused as *Locations must be absolute paths: ...* (it said *Extra folders*).
- **Every end of a sign-in reloads the page** - expiry, sign-out, and a new sign-in on a page that held one - so
  nothing of the earlier session stays on screen: dialogs close, the leave-page questions stand down, and the sign-in
  screen says *Your sign-in expired. Please sign in again.* after an expiry.
- Audit details show one field per line with control and line-separator characters escaped; the reviewer route's
  address is shown without a user name or password; a Security switch whose save failed says *Not saved*, and a
  cancelled question shows no success message; a Herd machine without a name no longer shows `null`.

### Every page (UX pass)

- WCAG AA contrast in all eight themes (text, status badges, buttons, control borders, focus rings), one type scale
  (nothing under 12 px, sizes follow the font-size setting) and spacing scale, Inter self-hosted (OFL, SHA-256 pinned
  in `goose_web/static/vendor/SHA256SUMS`) and an honest monospace stack, no sideways scrolling at 1440 or 390 px, 44 px touch
  targets on touch screens, every control named for screen readers, a skip link, an accessible command palette,
  sticky error toasts, one empty-state pattern, one primary button per view, readiness in one card on the team page,
  and the words of `docs/UI-VOICE.md` (Prompt Guard, Goose Web guard, member, Goose Web, no "(s)" plurals).
- **The pre-delivery checklist, measured on every page** (33 pages, 1,679 controls, all eight themes, 1440 and 390 px,
  a touch screen): list sub-lines use the secondary text colour (they were under 4.5:1); GitHub's code colours that
  fall under 4.5:1 on Goose Web's code blocks get darker or lighter shades of the same hue (the pinned vendor CSS is
  unedited); a document shown inside a page (a skill's Markdown) no longer adds a second page heading; on touch
  screens small buttons, chips, pickers, segmented buttons, the sidebar's brand and Herd links and the Files list's
  checkboxes (now with a label as their target) and sort headers are 44 px.

### UX feel (ui-ux-pro-max)

- Shared motion tokens, all behind `prefers-reduced-motion`: buttons press in, dialogs, sheets, menus, toasts and the
  drawer ease in and out, and a menu grows out of its button.
- Press and hover feedback on rows and menus; a soft shadow under a sticky header once the page below it has
  scrolled; sticky column headings on the Files page; tables with tabular figures and whole words on phones; page
  headers that wrap their actions on phones (no title broken mid-word); toolbars that keep their buttons beside the
  search field.
- The same toast again while it is still shown is counted on it (*×3*) and its time starts again, instead of a stack
  of copies; a toast with buttons always stands alone.
- Avatar initials at 4.5:1 (white on the strong accent at both ends of the gradient; the cyan end was 1.8:1),
  invalid-field states (a red edge, a red ring in focus), empty states in a soft round well, and 44 px inline text
  buttons (a *Retry* inside a sentence) on touch screens. The service worker is `gw-shell-v46`.

### Tests

- New: `tests/test_reviewer_model.py` and `tests/test_network_offloop.py` (with the findings of loop 1),
  `tests/test_winshare.py` (the handle module), `tests/test_share_handles.py` (listings and downloads through
  handles), `tests/test_share_writes.py` (changes through handles), `tests/test_hardening_051.py`,
  `tests/test_security_loop2.py` (the findings of loops 2 and 3; the declared output limit of loop 2's round 3 in
  `tests/test_reviewer_model.py` and `tests/test_hardening_051.py`), `tests/test_rename_names.py`,
  `tests/test_file_ident.py`, `tests/test_release_051.py` (the release fixes and the findings of loop 4, and the
  bounded share resolution and the protected-folder resolution run unstubbed), and `tests/test_fuzz_051.py` - seeded
  fuzz and property tests: the reviewer verdict
  against an independent oracle (15,000 answers) and malformed answers, network location canonical forms and
  same-share symmetry, the one-name rules, final-path spellings, and the folder-listing parser on 2,000 hostile
  buffers.
- At the release: Windows 1969 passed, 27 skipped; Linux (Ubuntu 26.04 VM) 1696 passed, 300 skipped - the skips
  are tests for the other system (the Windows handle tests on Linux, POSIX-only tests on Windows) or tests that need
  what the run did not provide; on Windows these were a real Goose, MXC end to end, uvx and the right to create
  symbolic links, and after the release all 27 ran - on Windows on their own, the POSIX-only and symbolic-link ones
  on the Linux VM - and passed (corrected 2026-12-25: this said every skip was platform-specific). Live: on the VM the API checks 10/10 and MXC 6/6; on a real SMB 3.1.1 share
  (temporary folders, removed after) the handle module 14/14, listings and downloads 13/13, writes 17/17, move, copy
  and delete 6/6, and the physical-name and DFS lookups.

## 1.31.0 - 2026-12-17

**Linux: the gateway runs as a service with MXC (bubblewrap), and the admin gets finer sandbox controls - denied
sub-folders, per-team network - plus an audit record for every agent tool call.** (Spec 048.)

### Linux (server install) - new

- **Linux is a supported platform.** `goose-web serve` runs on Linux (macOS and other platforms are still refused:
  no per-user sandbox there). The MXC sandbox backend works on Linux through the same pinned npm package
  (`@microsoft/mxc-sdk` 1.0.1, the `lxc-exec` binary), whose bubblewrap backend gives every isolated member a
  user-namespace sandbox: the profile, team folder and extra folders read/write, program folders read-only,
  nothing else - and **deniedPaths** hides a sub-folder of a granted folder completely.
- **Installer and service**: `scripts/install.sh` (apt packages, `goose` system user, git clone + hash-locked
  venv, starter config, systemd unit `goose-web.service`, AppArmor profile `goose-web-lxc-exec` for hosts with
  `kernel.apparmor_restrict_unprivileged_userns=1`, a polkit rule for the update button) and
  `scripts/goose-web.service`. The gateway runs as an unprivileged account (root is refused, as on Windows).
- **The Update button works on Linux**: `selfupdate` runs `scripts/upgrade.sh` under bash (`-Ref <commit> -Detached
  -WaitHours N [-Force] -Log <path>` - the twin of `upgrade.ps1`: waits for idle, backs up config + database,
  `git checkout --detach`, `pip --require-hashes`, `sandbox install-mxc`, `check`, `systemctl restart`, healthz).
  `-Detached` writes a request file (`<system_dir>/update/request.json`: commit, wait, force, log path - never a
  command); the fixed, root-owned `.path` unit `goose-web-upgrade.path` starts the oneshot
  `goose-web-upgrade.service`, which runs `scripts/upgrade-worker.sh` (installed as
  `/usr/local/lib/goose-web/upgrade-worker.sh`) as the service user in its own cgroup, so the gateway's restart
  cannot kill it. `scripts/install.sh` installs the worker and units, plus a polkit rule that lets the service
  user restart/start/stop `goose-web.service` only. `bash` is required.
- **Linux sandbox details**: MXC's bubblewrap backend refuses credentials in `runtimeConfig.networkProxy` (bwrap
  arguments are readable in /proc): the policy names the proxy without them and the agent runs through a small
  per-start wrapper in `<profile>/.goose-web/proxy/exec.sh` that adds the rotated credential to the proxy
  variables MXC sets; `shlex`-quoted command line; a Linux allow-list for the sandboxed environment (HOME, XDG
  dirs, TMPDIR inside the profile; no Windows names); the egress proxy gains `url_plain()` / `credential()`.
- **The Goose half of the Updates page works on Linux too (spec 049).** **Check for updates** reads the newest
  `goose` release and picks this host's asset (`goose-x86_64-unknown-linux-gnu.tar.gz`, or `aarch64`); **Update to
  <version>** checks it against the release asset's own `digest` (SHA-256) and confirms the extracted `goose`
  reports the requested version. A `goose.binary` folder the gateway account can write (for example
  `~/.local/bin/goose`) is replaced by the gateway itself (download into `<system_dir>/goose_update/stage-<ts>/`,
  verify, atomic rename). A root-owned one (the usual `/usr/local/bin/goose`) goes through the fixed, root-owned
  oneshot `goose-web-goose-update.service` (`scripts/goose-update-worker.sh`, units `goose-web-goose-update.service`
  / `.path`, installed by `scripts/install.sh`) started by the request file
  `<system_dir>/update/goose-request.json`, which names only `VERSION` and `LOG`. The unit pins the only binary path
  (`GOOSE_UPDATE_BINARY` = `install.sh --goose-binary PATH`, default `/usr/local/bin/goose`) and repository
  (`GOOSE_UPDATE_REPO` = `install.sh --goose-update-repo OWNER/NAME`, default `block/goose`; never read from
  config.yaml - only the operator sets them) the worker ever uses: the worker itself
  asks GitHub for the newest release of that repository, requires the tag `v<version>`, the asset's size and
  `digest`, a download URL on `https://github.com/`, and an archive holding exactly one plain `goose` file; it
  installs it root:root 0755, confirms `--version`, renames it over the pinned binary atomically and writes
  `[HH:MM:SS] ... FINISHED <version>` (or `FAILED: <reason>`) to the log. A forged request can only ask root to
  install the newest official release of the pinned repository at the pinned path. The gateway keeps serving: the
  page polls and `gooseupdate.poll` (also the maintenance loop) finalizes and audits `update.goose.done` /
  `update.goose.failed` once; every live worker is then marked for restart (`restart_pending`) and loads the new
  binary when its run ends. `GOOSE_LINUX_REASON` is gone; the Goose block stays listed with a reason only when
  `goose.binary` is not an absolute path, the folder is not writable and the worker is not installed (or pinned to
  another path), or the release has no asset with a digest for this machine. Windows is unchanged.

### Denied folders (`deny_roots`) - new policy key

- A team (or a person's override) can mark folders a member may **not reach at all**; **DENY WINS** over any read
  or write grant - also for a *sub-folder* of a granted folder, so one folder can be taken away while the rest
  stays shared. Enforced everywhere: the file API (listing hides it; every route refuses), the chat-folder
  firewall (`policy.path_allowed` - `Roots` slices keep the deny list), and the MXC sandbox as `deniedPaths` on
  **Windows and Linux** (the child overrides the parent's readwrite/readonly mount; `mxc.filter_denies` refuses a
  deny that would hide the member's own profile, the profiles root, the system folder or a protected folder).
- Admin > Teams > Folders: each row has a three-way access - Write / Read / Denied. Validation (`check_team_folders`,
  `deny_grant_problem`), warnings (a deny outside every grant restricts nothing), and the same checks for a
  person's overrides. A folder that is both granted and denied is removed from the grant lists when saved.
- A denied folder cannot be escaped through the Files page: renaming, moving or deleting a folder that holds (or
  lies inside) a denied one is refused, because a deny names an absolute path and moving an ancestor would leave
  it pointing at nothing. Both listings hide a denied sub-folder (`/api/files/list` and the folder picker
  `/api/fs/list`). The AppContainer backend cannot enforce a denied folder (its grant is inherited), so a
  member with denied folders fails closed there instead of starting: use the MXC backend. The team page and
  `goose-web check` say so.

### Per-team network (`network`) - new team policy key

- Each team can set its sandbox network mode: `none` (only relayed services: allowed models, host tools, relays),
  `internet` (default) or `internet+lan`. Empty = the gateway's `sandbox.network`. Chosen per team in Admin >
  Teams > Folders; `context.sandbox_spec` uses it for that member's egress proxy. Every destination still goes
  through the member's egress proxy and is audited.

### Logging: every agent tool call, tied to the user

- Every tool call the agent makes is now audited: **`agent.tool`** when it starts (tool, extension, call id, kind,
  title, a sanitized arguments preview - secret-looking keys redacted - and the locations) and
  **`agent.tool.end`** when it completes or fails (status, duration, result **size** only - never the result text).
  Records are attributed to the profile's owner (not the gateway's service account) and name the sandbox and the
  MXC container (`sandbox`, `container`) the worker runs in.
- A sandboxed worker start is audited as **`sandbox.start`** with the user, the container name, pid, network, proxy
  port and the policy's read-write / read-only / denied folder counts - the record that ties an MXC container
  (which runs as the gateway's service account) to the person logged into Goose Web.

### Other

- `sandbox_config_problems` on Linux refuses `backend: appcontainer` / `fallback: appcontainer` with the Linux
  reason; `goose-web sandbox devices` explains it is Windows-only.
- `sandbox status` / `check` show the Linux MXC state (bubblewrap backend, capabilities, kernel, AppArmor).
  The AppArmor check is functional when the loaded-profile list is not readable (the gateway runs unprivileged and
  `/sys/kernel/security/apparmor/profiles` is root-only): `lxc-exec --dry-run` with a minimal proxy policy decides
  (`mxc.namespaces_problem`); a readable list (root) keeps the by-name check.
- First Linux bring-up fixes (2026-12-18): that AppArmor check (above) and the Linux probe answer kept in the
  availability record (`bubblewrap`, `capabilities`, `backends` - `sandbox status` showed "bubblewrap backend: NO").
  Verified on the Linux test host: service start, goose 1.64.0 worker, two teams, a real bubblewrap member worker with
  `deniedPaths` and the proxy wrapper, `sandbox.start` audit attributed to the member.

### Docs and landing page (spec 050)

- `README.md` is now a landing page: a hero with the project's own logo and badges (CI, version, licence, platforms,
  Python), a first heading and first paragraph that say plainly what Goose Web is (a multi-team, highly secure,
  all-in-one Enterprise wrapper for Goose with built-in protections), a "What sets it apart" list, a table of
  contents, a capability table, and two new reference sections - **How security is achieved** (the ten layers with
  the mechanism that enforces each, a risk -> control table and how the project is kept secure) and **Technical
  capability documentation** (platform matrix, sandbox and folder-grant semantics, network and model gateway,
  prompt-injection defence, identity, audit, updates, interface). No claim is new: each one points at
  ADMINISTRATION, SECURITY-ASSESSMENT or the code.
- `SECURITY.md`: a report asks for the OS version (Windows build, or Linux distribution and kernel); the hardening
  defaults paragraph now names the MXC sandbox on Windows and Linux and the `agent.tool` audit, and links the new
  README section.
- `docs/ADMINISTRATION.md` 3.3: the `install.sh` re-run note matches the reviewed script - the root-trusted copy of
  the workers and unit template is always the default-branch tip, never a revision chosen from the service-account
  clone.

## 1.30.0 - 2026-12-14

**Sandboxed members reach external models; the guard is a boundary; Goose Web and Goose update in one place.**

### The model gateway (spec 046 A) - new, off by default

A sandboxed member's container has no network of its own: its only path out is `sandbox.relays`. A provider that
pointed straight at a vendor therefore failed every turn in about a second with "Network error: Could not connect",
with no denial in any log on the AppContainer backend and nothing at the vendor. Widening `sandbox.network` to
`internet+lan` would have given every member egress to every private destination. The narrow path is a gateway:

- `modelgw.py` serves an OpenAI-compatible endpoint on loopback (`modelgw.enabled`, `modelgw.routes`). It is
  **derived** into `sandbox.relays`, so a member reaches it through the existing per-member forwarder and pipe.
- The vendor credential stays in the gateway's own store. The member's profile gets only its own token, and a
  provider is written that points at `http://127.0.0.1:<port>/v1` (rewritten to the member's forwarder).
- It is not a proxy: `model` selects a configured route, anything else is refused, only chat-completions and models
  are served, and the upstream URL is fixed by configuration. `engine: anthropic` translates Claude through an
  Anthropic-compatible proxy.
- Distinct failures instead of one network error: `route_not_allowed`, `gateway_unauthorized`, `upstream_auth`,
  `upstream_rate_limited`, `upstream_error`, `upstream_timeout`.
- `POST /gw/probe` makes a real minimal call per route and records usable/unusable; Admin > System shows state,
  per-route health and per-member counters. No prompt, header or body is ever logged or kept.
- **A provider added to a team is added to the gateway automatically** (2026-12-15): every Provider library item
  of a team - and every provider given to one person - becomes a route with the provider's own id, with no
  `modelgw.routes` entry and no `modelroute` grant to keep in step. The member gets a provider file with the same
  provider id pointing at the gateway's route-scoped URL (`/r/<route>/v1`) and their own token as the key; the vendor
  credential is read from the source profile's `secrets.yaml` at request time. `allowed_providers`,
  `default_provider`, `provider_groups` aliases, `request_params` (a provider's effort variants) and the pickers
  keep working; two providers that offer the same model names stay separate. A route granted to a team by a
  `modelroute` item (a hand-written `modelgw.routes` entry, served on `/v1`) still replaces the key-bearing provider
  copies for those members.

### The guard is a boundary (spec 046 B)

- On upgrade with the guard on and no explicit choice, **Code Mode is blocked** and **adversary review for the
  administrator's profile is on** - once, audited (`guard.boundary_closed`), reversible from Admin > Prompt guard.
- The coverage card states a **verdict**: `guarded` only when there is no gap at all, `NOT guarded` otherwise, with
  the button or command that closes each gap.

### One place to update both (spec 046 C)

Admin > Settings > Updates shows **Goose Web** and **Goose** side by side, each with its own check and button. Both
can be **forced**: the confirmation names the running chats, and a forced start is audited as forced. The Goose half
runs this box's own installer (`goose_update.script`) and refuses - with the reason - when `C:\Goose` is not
writable, instead of half-updating.

### Coherence (spec 046 D)

`docs/UI-VOICE.md` (one name per thing); `promptDialog` gained a slot for a choice that changes what the confirmation
does (the force switch); the Updates card is its own module built from the shared components; the guard card shows
the verdict.

### Security

An independent diff review found six issues (three medium: a route chosen by config order rather than by grant, no
per-member rate limit, the member token in a shareable provider file) - all fixed with tests. A second review of
team-derived routes found one medium (a derived route ignored the team's allowed_providers / allowed_models) - fixed
with tests. A release review loop over the whole 1.30.0 change (three rounds, a fresh reviewer each round, until a
round reported nothing) found three more: a medium (the gateway evaluated the team policy without the member's own
`policyOverrides`, letting a model removed for one person through) and two low (the gateway's 15-second identity
cache kept a disabled account or a demoted administrator alive for up to 15 s; a member-typed `model` string was kept
in the refusal counters) - all fixed, each with a test; the last round was clean. Records: `security-review.md` in
`specs\046-sandbox-model-gateway-guard-coverage-updates\` and `SECURITY-ASSESSMENT` 28.

No database change beyond an additive `modelgw_daily` table (schema v7).

### A team folder cannot be a network path (spec 047)

- A team's **Team folder** (`share_folder`) or an **extra folder** (`allowed_roots`, `read_roots`) given as a
  network (UNC) path - `\\server\share\team`, `//server/share/team`, `\\?\UNC\...` - is refused when saved
  (`400 bad_folder`): the file browser and the members' sandbox only use folders on a local drive, so as a team
  folder it was shown to members as writable and refused everywhere (`403`, and the sandbox grant dropped).
  Map the share to a drive letter or copy the folder here.
- A team whose policy already holds one still loads: the team page warns and `goose-web check` names it; the folder
  is left out of the members' folders (Locations, file API, chat folders, sandbox grants) and the gateway never
  calls `mkdir` or resolves it (no SMB connection from the gateway). Same for a person's `policyOverrides`.

## 1.29.0 - 2026-12-08

**Prompt Guard for ALL of Goose, with one clear switch and an honest coverage list (spec 043).** Admin > Prompt guard
now opens with a card *Prompt Guard for ALL of Goose* whose one primary button turns Goose's own prompt-injection
detection, scored by Prompt Guard 2 on this computer, on or off for every Goose profile Goose Web knows - members and
the administrator's Goose that Goose Desktop, the goose CLI and scheduled recipes use. Below it a list says what is
really covered right now. Reading Goose 1.61.1 and 1.62.0 found four ways a tool call escapes that detection, and
the list names them: Goose's **Code Mode** (`execute_javascript`) calls `shell` and every other tool from JavaScript
and NONE of Goose's checks sees those calls; an **unattended Auto-mode run** (every scheduled recipe) only logs a
finding; **an environment variable** beats `config.yaml` (Goose 1.61 reads `SECURITY_PROMPT_ENABLED_OVERRIDE` before
anything else); and Goose checks only its `shell` tool.

**Stricter checks in the gateway guard (spec 043).** A team guard (and the administrators' guard) can now
*Check tool results* (a result that looks like a prompt injection stops the turn and the agent's next tool calls are
refused until the person writes again) and *Block when Prompt Guard 2 cannot check* (fail closed). A message is also
scored together with the same user's previous messages in the chat (split injection). A third shipped rule set,
*Prompt injection phrases*, and a line in every composed hints file that tool output is data, never instructions.

**Update Goose Web from the browser (spec 044).** Admin > Settings > Updates checks the configured repository for a
newer release and, after the administrator enters the password again, runs `scripts\upgrade.ps1` for exactly that
release in the background - it waits until nothing runs, backs up, updates, checks and restarts, as before.

### Upgrade notes - read these before you upgrade
- **No database schema change.** Two new settings in the existing `goose_security` row (`pinEnvironment`, default on;
  `blockCodeMode`, default off), two new optional keys in team and administrator guard policies (`fail_closed`,
  `check_results`, both off), new config keys (`guard.native_env`, `guard.native_check_minutes`,
  `guard.result_max_pieces`, section `update`). A 1.28.2 database opens unchanged.
- **New at the first start, only where prompt injection detection is on (the default):** the gateway sets
  `SECURITY_PROMPT_ENABLED_OVERRIDE=true` in the Windows user environment of its account (`guard.native_env: false`
  prevents it) and puts it in every worker's environment. It only repeats the choice already made; `goose-web security
  off` removes it at once. Goose Desktop picks it up at its next start.
- **The administrator's Goose profile is re-checked every 5 minutes** (`guard.native_check_minutes`), not only at start;
  a change made elsewhere is put back, audited and shown, as since 1.20.0 at start.
- **Code Mode is left as it is.** If it is on in the administrator's Goose, Admin > Prompt guard shows it as a gap with
  a button that switches it off for all of Goose (and back, restoring what was there).
- **The rule set *Prompt injection phrases* is added once** to existing installations and applied to no team.
- **Composed hints change** (one two-line security note): members' hints files are rewritten at their next
  provisioning, a managed native `.goosehints` at the next hints change or start (backed up first).
- Reload open admin tabs (new page code; the service worker cache is `gw-shell-v35`).

### Added
- `goosesec`: `pinEnvironment` and `blockCodeMode` settings; the environment pin with the ownership rules of the
  configuration keys (set, keep someone else's value unless taken over, put back, remove only what Goose Web wrote);
  Code Mode switched off and restored through Goose's `config/extensions/set-enabled`; `coverage()`; conflicting
  `SECURITY_*` variables in the machine, user and gateway environment are named.
- Members: `code_execution` needs the new `code_mode` permission, which every member has unless Code Mode is switched
  off for every profile; then provisioning pins it off and the firewall refuses switching it on, with the reason.
- The native worker gets Goose's master switch (only that) in its environment.
- Gateway guard: `check_result`, the turn taint and its wait in the permission check; `fail_closed`; split injection;
  the `prompt-injection-phrases` rule set (seeded once per release that ships a set; an administrator's delete is
  kept).
- `selfupdate.py`, `GET /api/admin/update`, `POST /api/admin/update/check`, `POST /api/admin/update/start`,
  `goose-web update check|status`, Admin > Settings > Updates. Audits `update.check`, `update.start`, `update.done`,
  `update.failed`.

### Changed
- Admin > Prompt guard: the all-of-Goose card first; the per-team part is titled "Goose Web chats only".
- `goose-web security status` also prints the environment pin, Code Mode and the unattended-run limit; `goose-web
  security off` removes the environment pin at once.

### Security
- See SECURITY-ASSESSMENT 27. An independent review of the release candidate found three Medium findings, fixed here:
  members' Extension Manager could switch Code Mode on again for a session (it now goes with Code Mode, and a chat
  that uses Code Mode while it is switched off is stopped); results of failed tool calls were not screened, and fail
  closed did not cover a result read only in part; signed release tags were not bound to the installed commit. Also
  fixed: queued messages are held after a poisoned result, one update start at a time, the origin's host is checked
  (`update.host`), git is never run from the working directory, the pin is removed only while it is Goose Web's.
  A second review of the fixed candidate passed it; its Low and Info findings are fixed as well: the coverage list
  counts a missing Extension Manager entry as on (Goose's default), an administrator's isolated profile gets the Code
  Mode switch too, embedded resources in tool results are screened and a result cut at the collection limit counts as
  incomplete, messages queued after a poisoned result are held, a remote URL with `#`, `?`, whitespace or a backslash
  names no trusted host, only Goose's own Code Mode stops a chat, the signature check names the tag ref, and git is
  taken only from PATH entries with a drive or UNC prefix. A third review, of those fixes, passed too; also fixed: a
  cut result with no text left counts as not inspected, the Code Mode stop reads the extension from the tool's prefix
  as well, `host::path` URLs name no host, `ssh://` URLs go through `~/.ssh/config`, and every fix of the last two
  reviews has a test that fails when the fix is undone. A fourth and a fifth review passed as well; also fixed: a
  result that is only white space is not blocked under fail closed; only `https` and ssh URLs name the update's host
  (schemes compared exactly, no `%` in the URL); and `~/.ssh/config` is no longer modelled beyond a plain subset -
  a file with anything else (quotes, `Match`, `Include`, proxies, options outside a short list, non-ASCII bytes, a
  mixed-case alias) names no host and the update is refused. The host check is a configuration check: it is not a
  boundary against someone who can write the gateway account's files.
- `filelock` 4.2.10 -> 4.3.3 in `requirements.lock` (a dependency of `huggingface-hub`): `pip-audit` reported 30
  known vulnerabilities in 4.2.10, fixed in 4.3.0 / 4.2.12. No other package changed.

## 1.28.2 - 2026-12-08

**A managed native `.goosehints` starts with the hints, not with a notice (spec 042).** With managed native hints
on, Goose Web writes the administrator's composed hints into the native profile's global `.goosehints`. Goose hands
that file to the model in every session on the account: Goose Web chats, Goose Desktop, the goose CLI and scheduled
runs. Its first four lines were a notice for people ("Managed by Goose Web ... Changes made directly in this file
are overwritten ..."), so every session spent 377 characters of context on text the model has no use for. The
file now starts with the precedence note (`# How to use these hints: ...`). The notice lives in the screens where
people edit the hints.

### Upgrade notes - read these before you upgrade
- **The file is rewritten at the first start of 1.28.2** if managed native hints are on. From now on the gateway
  brings the file up to date at every start. It writes only when the text differs, and backs up the previous file
  to `<system_dir>/backups/native-hints/` first. One line in `gateway.log` says what happened: `native hints: ...
  rewritten ...` or `native hints: ... is current ...`. A failure is logged as a warning and never stops the
  gateway.
- **Direct edits to the managed file are now also overwritten at a restart**, not only at the next hints change.
  Edit the hints in Goose Web; `native-hints disable` hands the file back to you.
- No database, configuration or dependency change. Members' isolated profiles are unchanged: their
  `.goose-web-hints.md` keeps its short header. Reload open tabs to see the new Settings text.

### Changed
- `compose_hints`: a native profile's text starts with the precedence note, with no blank line before it.
- `goose-web native-hints enable --adopt` recognises Goose Web's own file by either start, the header of
  1.7.0 - 1.28.1 or the precedence note, and never adopts it. The "replaced, not adopted" warning is not printed for
  such a file either.
- Settings > Goose hints (managed mode) and Admin > Users > View effective hints now also say that changes made
  directly in the file are overwritten. Until now only the header said that.

## 1.28.1 - 2026-11-30

**The "Chat only" approval mode is gone.** Goose removed its `chat` mode in 1.60.0. It does not refuse the value:
on 1.61.1 `session/set_mode {"modeId": "chat"}` is **accepted** and the chat then runs as `approve`, and a
`GOOSE_MODE: chat` in a profile loads as `approve` (measured against the real binary). Goose Web still offered the
mode, accepted it, wrote it into profiles and labelled the chat "Chat only" - so a team restricted to the strictest
mode actually had an agent that could run tools, and nothing said so. All three are gone.

### Upgrade notes - read these before you upgrade
- **A team that allowed "Chat only" now allows "Approve".** The replacement happens once, at the first start
  (settings key `removed_modes_applied`), for every team's policy and every person's override, and each change is
  audited as `team.mode_migrated` with what it was and what it became. Nothing else in a list changes. This is the
  same behaviour the team already had on Goose 1.60+; the difference is that the UI now says it.
- **There is no mode that stops an agent using tools.** If a team must not run tools, the way to do that is the
  permissions (no Shell, no extension that starts a program) and the sandbox, not the approval mode. A chat set to
  "Chat only" before this release will report whatever mode Goose is really in the next time it is opened, and the
  prompt-time check holds it to the team's modes again.
- No database change and no configuration change. Nothing else to do; reload open tabs for the new picker.

### Fixed
- **"Chat only" was a lie on Goose 1.60 and later (FIX `chat-mode-removed-by-goose`).** The per-chat picker
  (`chatoptions.js`) and the Admin team page no longer offer it, the policy firewall no longer accepts
  `session/set_mode` with it unless a team still has it stored, a guarded team's modes are `approve` alone, and a
  profile is never written a mode Goose has removed (it used to write the first stored value, which could be `chat`).
- **A chat is no longer labelled with a mode Goose is not in.** Setting the mode used to record the requested id as
  the chat's current mode; the gateway now records the mode Goose reports, or marks it unknown until the next load,
  and the prompt-time check holds the chat to the team's modes again from then on.
- **A busy machine no longer blocks innocent tool calls through the prompt guard (FIX
  `guard-rules-timeout-cascade`).** The guard's rule deadline (`guard.rules_timeout_ms`, 1500) was charged to
  starting a rule-matching process (~0.35 s measured; 0.5 s+ on a loaded machine) and to queueing behind another
  check, not just to the match. A check whose rule overran killed its matcher, so the **next** ordinary check paid a
  cold start and was blocked too - a cascade of `guard-timeout` refusals for text nothing was wrong with (measured:
  the benign call after two timeouts failed at a 50 ms deadline, while its match takes 0.1 ms). The matcher
  processes are now created with the pool and kept warm, the deadline covers one match on a ready child only, and a
  matcher that cannot start or dies is reported as `guard-matcher-unavailable` (still blocked, fail closed) instead
  of blaming the text. `guard.rule_matchers` (default 2) sets how many run. Nothing is allowed that was not allowed
  before: a rule that really overruns is still blocked (verified: 645 ms against a 200 ms deadline).

## 1.28.0 - 2026-11-25

**Files: browse the folders you are granted, upload large files into them, download them and hand them to Goose
(spec 041).** A team that works on shared material in its team folder - an incident's captures, logs and exports -
can now do it in Goose Web. The **Files** page (sidebar, right under Herd) shows each person exactly the folders the
administrator already grants them (workspace, team folder, the team's other folders; read-only ones stay read-only).
It takes uploads of files up to the upload limit (at most 5 GB) in resumable pieces straight into the folder shown,
downloads any file the person may read, shows a file's details with its SHA-256 and the type recognised from its
content, previews text and common images safely, hands a file to Goose ("Ask Goose about this", "Add to a chat"),
renames, moves and deletes with a recycle bin, and shows a folder's activity. Every upload, download and change is
audited with size and SHA-256, for a chain of custody. An independent review of the release candidate found five
Medium and twelve lower findings; three more rounds of review of the fixes, and a browser test, found three more
Medium issues - one made by a fix, two older than this release - and lower ones. All Medium findings are fixed in
this release, and all Low ones except J-2 and part of H-2; the rest are residual risks (SECURITY-ASSESSMENT 24).

### Upgrade notes - read these before you upgrade
- **Two new team switches, on by default.** **Files: browse, download and upload** (`files`) and **Rename, move and
  delete files** (`files_manage`) are on for new teams and are switched on once, at the first start of 1.28.0, for
  every team that exists (each audited as `team.update` by the system; settings key `files_switches_applied`). So
  after the upgrade every member can browse, download, upload, rename, move and delete in the folders they already
  have (read-only folders stay read-only) - also in teams without Shell, because the gateway does the work. A switch
  an administrator turns off stays off; to keep a team out, switch both off in Admin > Teams (the team's Folders
  switches) after the upgrade. Administrators always have both.
- **`/api/fs/download` and `/api/fs/read` need the Files switch** (`403 files_off` without it) and are audited
  (`files.download`, `files.read`): scripts that use them need the switch. The folder picker (`/api/fs/roots`,
  `/api/fs/list`, `/api/fs/mkdir`) works without it.
- **Members can no longer create or upload into `.goose` or `.claude` folders, nor a file named `.gooseignore`** -
  in the folder picker, in chat attachments and on the Files page (`403 agents_folder_refused` /
  `403 hint_file_refused`), as for `.agents` folders and the hints file names before. Goose reads skills, recipes
  and agents from these folders, and its ignore rules from `.gooseignore`, in the folder a chat starts in; an
  administrator puts them in place. On the Files page members also cannot rename, move or delete a folder that
  holds one - also a `.goose\memory` folder that Goose's memory extension made; an administrator can.
- **A per-person override of a switch must be `true` or `false`.** Admin > Users refuses anything else
  (`400 bad_request`), and a stored override that is not `true` - such as `"true"`, `"false"` or `1` - now counts
  as off, for every switch (before, any such value counted as on). Check the overrides in Admin > Users.
- **A team switch saved by a script must be true or false.** `PATCH /api/admin/teams/<id>` takes `true` / `false`,
  `1` / `0`, `null` (off) and the words `"true"`, `"on"`, `"yes"`, `"1"` / `"false"`, `"off"`, `"no"`, `"0"`, `""` - for every
  switch and for `require_totp` - and refuses anything else (`400 bad_value`). Before, any non-empty text (`"false"`
  included), list or number other than 0 counted as on, and a `require_totp` given as text was dropped, so two-factor
  was not required. The Admin page sends true and false and is not affected; if a script of yours saved teams,
  check them in Admin > Teams.
- **Paths longer than 4,096 characters or with more than 128 levels are refused** (`400 bad_path`) by the folder
  routes and the Files page, and a chat cannot start in one; a chat takes at most 32 `additionalDirectories`, and
  **New folder** makes at most 32 folders at once. No real folder is that long or deep: the limits stop a single
  request from holding the gateway.
- **Files uploaded on the Files page are never deleted by chat retention** (spec 040): they belong to no chat. Chat
  attachments in `Web_Uploads` are handled as before.
- **New configuration `files.recycle_days`** (default 30, 1 to 365): what is deleted on the Files page waits that
  long in the hidden folder `.goose-web-recycle` at the top of its location, where it can be restored; then the
  maintenance loop removes it for good. Recycled items use disk space until then. `goose-web check` shows the value.
- At the first start the database gets two tables (`file_hashes`, `file_recycle`) and three columns of `uploads`
  (`target`, `sha256`, `mtime_ns`); the schema number stays 6; nothing to do. Service worker cache `gw-shell-v31`
  (new modules `uploader.js` and `views/files.js`): reload open tabs once.

### New
- **The Files page** (`#/files?path=<folder>&file=<file>`; in the sidebar right under Herd, `g f`, the command
  palette) for everyone with the Files switch: their locations (workspace, team folder, the team's other folders,
  read-only ones marked; administrators: their workspace and the drives, as in the folder picker), a breadcrumb up to
  the location's top, folders first, sort by name, size or date, filter as you type, hidden files on request, pages
  of 200 with **Load more**, multi-select, an automatic refresh every 15 s while the page is visible. **Copy link**
  gives a link that a teammate with the same rights can open.
- **Upload into the folder itself** (not `Web_Uploads`): **Upload** or drag-and-drop onto the list, files up to the
  upload limit (Admin > Settings > Files and chats) in resumable pieces (the spec 039 client, with
  `target: "folder"`), two at a time, with progress, cancel and a **Retry** that goes on from what the server has;
  uploads go on while you use other pages, and the tab asks before it closes while they run. A file is never
  replaced (`name (1).ext`). **New folder**.
- **Details**: size, dates, the type recognised from the first bytes (PNG image, ZIP archive, PDF document, Windows
  executable, pcap capture, Windows event log and more), who uploaded it and when (uploads through Goose Web), and
  the SHA-256 - computed while an upload arrives and checked against the finished file, or on request
  (**Compute**). A stored SHA-256 is shown only while the file's size and modification time are exactly unchanged,
  and says where it comes from ("recorded at upload" or "computed", with the time); **Compute again** reads the
  file anew. **Download**: a plain browser download of any size, resumable.
- **Previews** of text (shown as text, never interpreted) and of PNG, JPEG, GIF and WebP images recognised by their
  bytes (never SVG); everything else is only downloaded.
- **Hand a file to Goose**: **Ask Goose about this** opens New chat in the file's folder with the file as an
  attachment chip (its link; nothing is uploaded), **Add to a chat** puts the chip into one of your recent chats,
  **Copy path**. The agent reads the file where it lies, with your rights. `#/new?cwd=<folder>&attach=<path>` and
  `#/chat/<id>?attach=<path>` open the message box with that file attached; nothing is sent before you press Send.
- **Rename, move and delete** (switch **Rename, move and delete files**; in folders you may write): a rename never
  replaces a file; a move goes to another folder you may write (to another drive: copied, then the original
  deleted); a delete moves the items into the hidden recycle folder of their location (**Undo** in the toast), and
  the location's **Recycle bin** lets anyone who may write there restore them for `files.recycle_days` days. The bin
  shows its size; administrators can **Empty now**. No location's top folder - anybody's workspace, any team's
  folder or extra folder - can be renamed, moved or deleted.
- **Activity** of a folder: the last 50 file actions in it and below it (who, what, when; moves out of it too).
- **Audit for chain of custody**: `files.upload`, `files.download`, `files.read`, `files.preview`, `files.mkdir`,
  `files.rename`, `files.move`, `files.delete`, `files.restore`, `files.purge` and `files.recycle_conflict`, with
  the path, size, SHA-256 and from / to; a download records the SHA-256 of the bytes it actually sent when they were
  the whole file. Requests refused with 403 are recorded as `files.refused` (`ok=false`, at most once a minute per
  person, route and path). All of them reach `activity.jsonl` and so the SIEM.
- **API**: `/api/files/*` - locations, list, info, hash, download, preview, mkdir, rename, move, delete, recycle,
  recycle/empty (administrators), restore, activity - and `target: "folder"` for `POST /api/fs/uploads`; new error
  codes `403 files_off`, `409 has_link`, `409 upload_changed`, `415 no_preview`, `429 busy` (API.md).

### Changed
- The folder picker no longer lists `.goose-web-recycle`, and every file route answers `404 not_found` for anything
  in it; only restore reaches the recycle folder.
- Unicode format characters (right-to-left override, zero-width characters, byte order mark) are dropped from the
  names of uploaded files - chat attachments included - and of new folders (`invoice<U+202E>fdp.exe` showed as
  `invoiceexe.pdf`); the folder picker's **New folder** refuses them (`400 bad_name`), as it makes the path typed.
  The zero-width non-joiner and joiner stay where Persian and Indic words and emoji sequences need them (right
  after a non-ASCII character).
- File downloads (`/api/files/download`, `/api/fs/download`) go out as they are, never compressed on the fly: the
  browser shows their size and progress, and the audit counts the file's bytes.
- The Files list hides **Uploaded by** and **Modified** when it is narrow (the details pane open, a small window) -
  both are in the details - before names are squeezed.
- A team saved without the two Files keys (a script, an Admin page from before 1.28.0) keeps the stored values;
  `team.update` records the policy values a save changed.
- The chunked upload client moved from `api.js` to the new `uploader.js`, shared by the message box and the Files
  page; the message box behaves as before.
- `goose-web check` has a Files line (the recycle period in force).

### Fixed
Found before release by an independent review of the release candidate (SECURITY-ASSESSMENT 24.3); none of them
was in a released version.
- **Medium (F-1):** a move to another drive copied what a junction inside the moved folder points to - with the
  gateway's rights, into a folder the person reads. A folder that holds a link is now not copied (`409 has_link`),
  and every entry is held open and checked while it is copied.
- **Medium (F-2):** a rename, move or delete checked only its target folder again, so a source folder swapped for a
  link in between moved someone else's files. The item and both folders are now held open while it moves; if one
  was swapped, nothing moves (`403 denied`).
- **Medium (F-3):** a member could rename, move or delete another team's location lying inside a folder they may
  write. Everybody's locations are now protected for members too.
- **Medium (F-4):** a member with every Goose permission off could put skills, recipes or agents into `.goose` or
  `.claude` folders, or a `.gooseignore`, in a shared folder, where every chat started - an administrator's
  included - would load them. Refused for members (upgrade notes).
- **Medium (F-5):** the SHA-256 recorded for an upload was of the bytes received, not of the file, and stayed shown -
  and went into download audit rows - after the file had changed. Now the finished upload is read once and must
  match (`409 upload_changed` otherwise; the file is not kept), a stored SHA-256 is shown only for the unchanged
  file and labelled, and a download is audited with the SHA-256 of what it sent.
- **Low:** an override such as `"false"` switched Files on (F-6); hints files could be renamed, moved or deleted
  through their 8.3 short name or with their folder (F-7); a team saved without the two keys lost both switches
  (F-8); switching Files off did not stop an upload already running (F-9); a move to another drive that could not
  delete all of the original answered "denied" and left an unrecorded copy (F-10; now answered as moved with a
  warning, audited `sourceLeft`); anything named `.goose-web-recycle` blocked deletes (F-11; now moved aside,
  `files.recycle_conflict`); hashing and copies shared the thread pool of sign-in (F-12; now four threads of their
  own and per-person limits, `429 busy`); purge retried stuck items first, for ever (F-13; they now wait an hour,
  behind the others); the candidate's own front-end test failed (F-14).
- **Info:** format characters in names (F-15); refused attempts were not audited and a `HEAD` request wrote a
  download row (F-16); the version and the release documents were missing (F-17).

Found by a second review of the fixes (SECURITY-ASSESSMENT 24.4):
- **Low (G-1):** one person's two SHA-256 computations and two moves - or four upload finishes - took all four Files
  threads, so everybody else's renames, deletes, hashes and upload finishes waited for them. A person now holds at
  most two of those threads at a time; the rest of their work waits its turn.
- **Low (G-2):** a member could rename, move or delete a folder that holds an administrator's `.goose` or `.claude`
  folder (F-7 looked for hints files and `.agents` only). Refused now (`403 agents_folder_refused`).
- **Low (G-3):** a team switch saved by a script as `"false"`, `"off"` or `"0"` was stored as on (upgrade notes).
- **F-10 and F-15 completed:** a delete or restore across drives that could not delete all of the original dropped
  the list of what was left - now answered with a warning and audited `sourceLeft`, as a move is, and a restore
  that leaves something keeps the item in the recycle bin, so the rest is purged with it; the folder picker's
  New folder kept format characters (now `400 bad_name`).

Found by the builders' browser test (SECURITY-ASSESSMENT 24.4): downloads were compressed on the fly - no size or
progress in the browser, the gateway's processor busy for a large file, the audit's `sent` counting compressed bytes;
and with the details pane open on a laptop screen, names in the list broke after four letters.

Found by a third review and its verifications (SECURITY-ASSESSMENT 24.4):
- **Medium (H-1):** the folder picker's New folder - after the F-15 change above - walked up the missing folders on
  the event loop without a limit: one request of 60 KB held the gateway for 20 seconds. Bounded and done off the
  event loop.
- **Medium (I-1, J-1; older than 1.28.0):** a member could hold the gateway's event loop with one chat message: a
  32 KB folder path for a new chat took 24 seconds to resolve, 1,000 deep extra folders 8.5 seconds. Paths are
  now bounded before they are resolved, and a chat takes at most 32 extra folders (upgrade notes).
- **Low:** after a partial restore the bin showed the item's full size (H-2); team switches given as lists or numbers
  were stored as on, and a team's `require_totp` given as text was dropped (H-3, upgrade notes); two people filled
  the Files threads (H-4; now eight); a sub-folder that could not be read let a member change the folder holding
  it (H-5; now refused); 2,000 path levels within 4,096 characters still took 1.9 seconds (I-2); an
  administrator's plugin confirmation was skipped for an over-long path (J-3, made by I-1's fix).
- **Info:** the zero-width joiners Persian and emoji need were dropped from names (H-7); the Files routes answered a
  different error for a long path (J-4).

### Security
The independent review of the release candidate - a code review, the test suites and 21 probes against the real
routes with real NTFS junctions and 8.3 names - found no Critical issue, five Medium findings (F-1 High where a
writable folder holds a link made outside the sandbox), nine Low and three informational ones; all are fixed in
this release, the code findings each with a regression test (Fixed, above). A second, focused review of the fixes
(verdict: ship) confirmed them, found two incomplete and found three Low and four informational issues; the Low
ones and the two incomplete fixes are corrected too, each with a test that fails on the code before, and the
informational ones are documented as residual risks. A browser test with two members of one team, a third review
and three verifications followed (Fixed, above). The threat model, the mitigations, every finding and the residual
risks: SECURITY-ASSESSMENT 24.

### Docs
USER-GUIDE 9 Files (new; sections 9-16 are now 10-17), ADMINISTRATION (9.4, 9.7, 9.9f, 10, 16), API (Files, teams, paths),
ARCHITECTURE (file map, 4, 10.2, 10.3, 12.7), CONFIGURATION (2, 4), TROUBLESHOOTING 16, SECURITY-ASSESSMENT 24.

## 1.27.1 - 2026-11-25

**Each person's scheduled runs are chats in their own list that they can open and continue.** Goose gives a
scheduled run the worker's own folder as working folder. A member's worker without the sandbox started in the
profile root, so the member's runs worked next to the profile's configuration and secrets, and opening one was
refused ("forbidden: folder not allowed"). Members' workers now start in the member's workspace, as the sandboxed
ones already did. No configuration change. On upgrade: an extension configured with a relative command path now
resolves it from the member's workspace (use full paths); runs made before keep their old folder.

### Fixed
- A member's scheduled runs land in the member's own chat list, in the member's workspace, and the member can read
  their output and continue them like any chat (`workers.worker_start_dir`; FIX `scheduled-runs-in-members-history`).
  Checked end to end with Goose 1.57: a member created a schedule, ran it, found the run in their chat list and
  continued it; on 1.27.0 the same steps ended in "folder not allowed".
- A message or an edit of a chat that a scheduled job of the same worker is still writing is refused with `-32011`
  ("A scheduled job is writing this chat right now"), as for a chat running elsewhere: two writers would corrupt the
  chat. The gateway asks the worker's scheduler which chats its running jobs write (one question at a time, reused
  2 seconds, at most 3 seconds; only a running worker that runs a scheduler; nothing is refused when it cannot
  answer, and it is then not asked for 30 seconds).
- Goose loads plugins (`.agents\plugins`) from the folder a worker starts in. The rule for starting a chat in a
  folder with plugins now holds for it too: a member's workspace with plugins is the start folder only when the
  member has `allow_shell` (also for the sandboxed backends, which started there before).

### Security
An independent review of this change before release found one Medium (the plugin rule above) and seven Low or
informational findings; all are fixed or documented (SECURITY-ASSESSMENT 23.13).

### Docs
USER-GUIDE 11 (your runs, reading and continuing them), ADMINISTRATION 13, ARCHITECTURE 3.2 and 7.7, API (`-32011`),
TROUBLESHOOTING 12, SECURITY-ASSESSMENT 23.13.

## 1.27.0 - 2026-11-24

**Chats with a long run open again, idle chats stop holding their MCP servers, and four new things: "Keep me signed
in" for 24 hours at most, a provider for one person, uploads up to 5 GB with images the model can take, and a
retention period for chats.** About one chat open in ten failed after a long run ("Could not open this session"), and
a worker that had opened many chats kept one set of MCP servers running for each of them; both are fixed, and a chat
Goose cannot open can now be read as a read-only copy. An independent assessment of the release candidate found one
Medium and four lower findings, all fixed in this release (SECURITY-ASSESSMENT 23).

**Upgrade notes - read these before you upgrade.**
- **Chat retention is new, and it deletes nothing until an administrator confirms it.** Admin > Settings > Files and
  chats > "Delete chats and their attachments after (days without use)": default 180 days (`retention.chat_days`;
  0 = never, at most 3650), counted from a chat's last use in Goose Web, Goose Desktop or the goose CLI. It covers
  every profile - **in the native profile your own Goose Desktop and CLI chats unused that long go too**, with the
  files uploaded to them, for good. After the upgrade the page says "Not in force yet" and `goose-web check` prints a
  `!!` line: nothing is deleted automatically until an administrator confirms the period, with **Start automatic
  deletion** (it shows the Preview numbers and asks once) or by saving a period on that page. Look at the **Preview**
  first (chats, files and bytes per user that would go now), or set 0 to keep everything. The first automatic sweep
  runs a day after the confirmation, then hourly; changing the period starts that day again. Deleted chats come back
  only from a backup.
- **"Keep me signed in" is back, for 24 hours at most.** The sign-in page shows the box again, unchecked. Admin >
  Settings > "Keep me signed in lasts (hours)" (`auth.remember_hours`): default 24, 1 to 24, 0 = off (no box). Set 0
  where devices are shared. Nobody is signed out by the upgrade: sign-ins made before it count as normal ones (8 hours
  at most).
- **Scripts that use `/ws` with an API token:** when a chat is opened (`session/load`), the replayed frames now arrive
  as JSON arrays of notifications (at most 256 KB each), followed by the load result - split the arrays. A socket that
  reads too slowly gets `_gw/resync {sessionId}` (load the chat again) instead of being disconnected.
- **The largest upload is still 25 MB** (`server.max_upload_mb`) until an administrator raises it, up to 5120 MB
  (5 GB), in Admin > Settings > Files and chats. An upload needs its size plus 1 GB of free disk space.
- **A model sees images only when Goose knows it supports vision.** For an OpenAI-compatible custom provider, add
  `"supports_vision": true` to the model's entry in the provider file (`config/custom_providers/<id>.json`, under
  `"models"`) and let Goose restart (Goose Web's workers restart when idle). Otherwise Goose sends
  "[image omitted: model does not support vision]" instead of the image. ADMINISTRATION 9.9c.
- At the first start the database gets four tables (`uploads`, `upload_links`, `chat_access`, `user_items`) and a
  column (`auth_sessions.remember`); nothing to do. Teams created from now on let their members add personal hints;
  existing teams keep their setting.

**"Keep me signed in", for 24 hours at most (spec 037).** Ticked, the browser keeps the sign-in cookie, so closing the
browser does not sign you out; the sign-in lasts `auth.remember_hours`, counted from signing in and never extended.
Two-factor is still asked at sign-in and the idle limit (`auth.idle_minutes`) applies. Each stored sign-in knows its
kind, so the start-up cut holds each to its own limit, lowering either setting shortens the sign-ins of that kind at
once, and 0 ends the kept ones. Settings > Account > Active sign-ins marks kept sign-ins; single sign-on sign-ins are
never kept. `goose-web check` reports both lifetimes and a value above 24; `auth.remember_days` is still reported as
removed and now points to `auth.remember_hours`. The settings API refuses a `rememberHours` that is not a number
(400) instead of storing it as 24.

**A provider for one person (spec 038).** Admin > Users > Edit > "Providers for this user only": give one person a
provider of your own profile and the models they may use with it, without giving the rest of their team access. Only
that person's profile gets the provider file and its key; taking it away removes both; your later edits of the
provider reach them by themselves. The grant is added to what the team allows (a team's Any stays Any), and its
models count with that provider only. The person's agent can read the key, as with a team's provider: give only
providers whose key you would hand to that person, and rotate a key after taking it away from someone who should no
longer have it. New API: `GET/POST /api/admin/users/{id}/items`, `DELETE /api/admin/users/{id}/items/{itemId}`;
audit `user.item.add`, `user.item.remove`, `user.item.refresh`.

**Personal hints are on for new teams.** A team created from now on lets its members add personal Goose hints
("Members may add personal hints", `hints_edit`): Admin > Teams > New team, `init`'s Everyone, `native-hints enable
--team`. Team hints still come last and take precedence. Existing teams keep their setting; someone without a team
still gets none.

**Uploads up to 5 GB, in resumable pieces (spec 039).** The message box sends files in pieces of 16 MB and shows per
file the percent and the bytes; the X cancels (the server deletes what it had); a failed piece is tried again by
itself (3 times, after 1, 2 and 4 s) from where the server stopped; two files go up at a time. The gateway writes each
piece straight into a hidden partial file in `<chat folder>\Web_Uploads` and names it at the last byte without
replacing another file; its memory stays small (measured: a 600 MB file, server working set about 50 MB). Every check
of 1.25.0 holds for each piece (write access to the resolved folder, `Web_Uploads` links, names, hint files,
`.agents`); new: the declared size against the limit, at most 20 unfinished uploads and 4 pieces at once per person,
upload ids bound to whoever started them, free disk space (size + 1 GB), a piece that brings no byte for 120 s ends
(the page tries it again), partial files idle for 24 hours are removed. The limit in Admin > Settings > Files and
chats (1 to 5120 MB) overrides `server.max_upload_mb` (default 25, unchanged; above 5120 counts as 5120,
`goose-web check` says so). API: `/api/fs/uploads` (API.md). `POST /api/fs/upload` stays for older pages and scripts,
never above `server.max_upload_mb`.

**Images the model can take (spec 039).** The original is saved unchanged; the model gets a copy made in the browser
(at most 1600 px, about 1 MB, JPEG or PNG), at most 10 MB of images per message; more images, and formats the browser
cannot read (HEIC, TIFF), go as file links only, marked "link only". Reason: OpenAI-compatible endpoints that refuse
bodies above about 5 MB, Goose sending the whole conversation again at every turn, and `goose serve` dropping
WebSocket messages above 16 MiB. A message with that much image data can also be queued and steered (the gateway's
limit for one queued or steered message is now 15 MiB, was 9 MiB).

**A retention period for chats (spec 040).** Chats and their attachments are deleted after a period without use, once
an administrator has confirmed it (upgrade notes). Last use is the later of Goose Web's record (opened, prompted,
steered, stopped, forked, mode changed) and Goose's own time of the session, so Goose Desktop and CLI use counts.
Hourly, at most 200 chats per sweep, oldest first, through the profile's Goose worker (`session/delete`, with its
sub-agent sessions); then the chat's uploaded files - only inside `Web_Uploads`, in folders the profile may write, the
same file that was uploaded, not shared with a chat that is kept (a fork shares the files of the chat it came from;
files attached on the New chat page go with the new chat); uploads never sent in a chat count from their upload.
Never a chat that is running, being opened, open in a tab, with queued messages or a question waiting, or running in
Goose Desktop or a scheduled job. Admin > Settings > Files and chats has a Preview per user and Run now (after a
confirmation); every deletion is audited (`retention.chat_deleted`, `retention.files_deleted`, `retention.run`). Not
covered: disabled accounts, Goose's hidden sessions, files attached before this version (no record: they stay on
disk), forks made in Goose Desktop. Backups keep what retention deleted.

**Fixed.**
- **Chats with a long run open again (FIX chat-open-replay-overflow).** About one chat open in ten failed with "Could
  not open this session" / "Connection lost", over and over: when a run had streamed more than 20,000 chunks, opening
  the chat replayed them all at once into the tab's send queue, the full queue made the gateway end the tab's socket,
  and the tab reconnected, loaded the chat again and looped. Now the buffer merges the streamed text chunks of one
  message into one frame and keeps at most 5,000 frames per chat (beyond that an idle chat is loaded from Goose
  again); a tab's send queue is limited by bytes (64 MiB) instead of 20,000 frames, and a tab that cannot keep up
  loses that chat's frames and gets `_gw/resync` instead of being disconnected (only a tab that never reads its
  responses is, at 128 MiB: `ws.disconnect` reason `queue-full`); replays go out in batches of at most 256 KB at the
  pace the tab reads; there is one `session/load` per chat, and tabs that open a chat while it loads wait for that
  load (two tabs no longer empty or duplicate each other's transcript); a chat Goose does not open within
  `goose.session_load_timeout_seconds` (180) fails with "Goose did not answer within 180 s" instead of a spinner that
  never ends. A worker whose process has exited is noticed before the next call ("the Goose worker is restarting"
  instead of an internal error). `ws.disconnect` records why the socket ended (`client`, `queue-full`, `kick`,
  `error`, `shutdown`). In the browser the reconnect backoff resets only after a connection stayed up 10 s, and
  opening a chat retries a dropped connection, a restarting worker or a time-out (after 0.5, 1, 2 and 4 s) but not
  "chat gone", "folder gone" or a refusal; the error card says which and shows the code.
- **Idle chats no longer keep their MCP servers running (FIX idle-sessions-keep-mcp-servers).** Goose keeps one
  agent, with a full set of the profile's stdio MCP servers, for every chat opened on a connection until the chat is
  closed, and Goose Web never closed one: a worker that owns schedules or always has a tab open collected one set per
  chat ever opened (measured: 12 sets, 282 processes, about 11 GB). Every minute the gateway now closes
  (`session/close`) chats idle for `goose.session_unload_minutes` (30), and while a worker holds more than
  `goose.max_loaded_sessions` (12) the least recently used idle ones at once (never one used in the last 2 minutes).
  Never a chat that runs, waits for an answer, has a prompt, request, queued message or steer, is being loaded, or is
  shown in a tab; only with a Goose that offers `session/close` (1.57 does). The chat keeps its queue, title, herd
  status and marks; opening it, or a message, mode or folder change sent to it, loads it again silently through the
  chat's one upstream load (its extensions start again). Admin > System > Workers shows each worker's **Loaded
  chats**; `goose-web check` has an "idle chats" line; `0` minutes = never.
- **Orphaned MCP servers on Windows (same fix).** Goose ends only a released server's direct child, so a launcher's
  child (`uvx`, `npx` chains) kept running in the worker's job object. Every minute the gateway now ends a process of
  a configured stdio extension's tree once the tree's root has ended and the process has been cut off from the
  worker's goose.exe for `goose.orphan_grace_seconds` (120) - nothing outside the worker's job, nothing it did not
  recognise, never the worker or a reused process id. Audited as `worker.orphan_ended` (command line masked);
  `goose.orphan_reaper: false` turns it off; `check` has an "orphan reaper" line. Unloading and the reaper were tested
  against the real Goose 1.57.0 (opt-in tests, `GOOSE_WEB_TEST_GOOSE=1`).
- **A read-only copy of a chat Goose cannot open (FIX chat-open-readonly-fallback).** The "Could not open this
  session" card offers **Show a read-only copy**: the conversation read straight from the profile's Goose session
  database - without Goose, the worker or the WebSocket - under the banner "Read-only copy - Goose could not load
  this chat" and the reason: your messages and Goose's replies, each tool call and result shortened, images as a
  note; 200 messages per page with **Load more**; **Try again** opens the chat normally. The access rules are those
  of opening the chat; an administrator's look into another profile is audited as `transcript.view`. New route
  `GET /api/sessions/{id}/transcript`; the database is opened read-only and never written.
- Admin > System: a worker without a connection says so.

**Security.** An independent assessment of the release candidate (code review, the full test suite, live checks on a
throwaway gateway; SECURITY-ASSESSMENT 23) found no Critical or High issue. Its findings, all fixed in this release:
- **M-1 (Medium):** the prompt-time check of a chat's provider, model and approval mode - since spec 038 also where a
  model given to one person is held to its provider - was skipped once for every chat the idle unloader had closed.
  A member's prompt to a chat with no load result (unloaded, or never loaded on this connection) now loads the chat
  first and is checked against its provider, model and mode; a chat that cannot be loaded is refused ("open it
  again").
- **M-2 (Low):** the candidate still called itself 1.26.2, had no changelog entry, and SECURITY-ASSESSMENT 21.3 still
  said there is no persistent sign-in. Fixed by these release documents; 21.3 now points to 23.3.
- **M-3 (Low):** the upgrade would have started deleting chats unused for 180 days a week later - the Goose Desktop
  and CLI history of the native profile included - with a log line as the only notice. Automatic deletion is now in
  force only after an administrator confirms the period (upgrade notes).
- **M-4 (Info):** a `rememberHours` that is not a number is refused (400) instead of being stored as 24.
- **M-5 (Info):** `POST /api/fs/uploads/link` records a chat's use only when it linked something; any well-formed id
  used to leave a row.

Docs: USER-GUIDE, ADMINISTRATION (6.4, 7.7, 9.9c, 9.9d, 9.9e, 12, 16, 19), CONFIGURATION, API,
ARCHITECTURE, TROUBLESHOOTING (8, 11.3, 16), SECURITY-ASSESSMENT 23.

## 1.26.2 - 2026-11-22

**Python MCP servers now run in members' MXC sandboxes, and the start-up guard always ends what it stops.** Both
found by the live checks of 1.26.1.
- **Python's event loop in an MXC sandbox.** On Windows `socket.socketpair()` is a connection to a listener on
  127.0.0.1, and asyncio (every event loop), anyio and trio make their wake-up channel with it. An MXC sandbox may
  connect to no loopback address but the member's egress proxy, so every asyncio program - every Python MCP server -
  hung at its start (measured: `socket.socketpair()` and `asyncio.new_event_loop()` block in a member's sandbox; MXC
  refuses loopback allow rules next to a runtime proxy, and AF_UNIX sockets are denied). Now the egress proxy joins
  two `CONNECT <token>.pair.goose-web.invalid` requests of the same member into a socket pair, and Goose Web's
  `sitecustomize.py` (written into the member's profile, first on `PYTHONPATH`, with `GOOSE_WEB_SOCKETPAIR=proxy`)
  makes `socket.socketpair()` ask for pairs that way; if that is impossible it fails at once with an explanation
  instead of hanging. No new reach: a pair only joins two connections of the same member's proxy credential, nothing
  is looked up or forwarded, the host's loopback stays closed. Pair connections do not count toward
  `sandbox.proxy_max_connections` and have no idle time-out; their own limits are per member (64 unmatched, 256 open,
  64 KiB/s per direction). `sandbox.python_socketpair` (default true) turns it off; `goose-web check` has a "python
  socket pairs" line. Not for programs started with `python -I`, `-E` or `-S`. An independent review before release
  found no Critical or High issue; its Medium (pair traffic could load the gateway) and Low findings are fixed
  (SECURITY-ASSESSMENT 22.7).
- **Start-up guard (FIX stdio-guard-orphans).** A server started through a launcher such as `uvx` could survive the
  guard's time-out: the guard put it into its kill-on-close job only after it had started, and `uvx` starts its own
  child within milliseconds, outside the job. The survivors held the stderr the server had inherited from Goose, and
  Goose - which reads an extension's stderr to the end before it reports the failure - kept the member's chat on
  "Starting session...". Now the server starts suspended and joins the job before it runs; it has its own stderr pipe,
  which the guard forwards; and the guard ends the server's whole tree (process snapshot, then the job, then
  `taskkill /T`), also descendants whose parent has already ended.
- Docs: ADMINISTRATION 11.6, CONFIGURATION, TROUBLESHOOTING 11.2, SECURITY-ASSESSMENT 22.6 and 22.7.

## 1.26.1 - 2026-11-21

**A team's stdio extension that starts slowly no longer keeps members' chats from opening.** Goose 1.57 starts a
stdio extension by sending `server/discover` and waiting 10 seconds; a slower server (a uvx extension's first start,
a Python start in a sandbox) then also gets the legacy `initialize` on the same connection, and a server that speaks
the 2026-07-28 protocol answers the late `discover` and rejects `initialize` (-32022). The extension never started and
every new chat that waited for it stayed on "Loading conversation...".
- A team's stdio extensions now start through a **start-up guard** (`goose_web/stdio_guard.py`, written into each
  member's profile, run on the members' Python from `sandbox.read_dirs`). It answers `server/discover` itself with
  "method not found", so Goose takes the `initialize` path and the server never sees `discover`; everything else
  passes through unchanged.
- **Start-up limit:** `sandbox.extension_start_seconds` (default 120; 0 = no guard). A server that has not answered
  `initialize` by then is ended with its process tree, Goose reports the extension as failed and the chat opens.
- No members' Python, or the setting 0: entries start directly as before. `goose-web check` has a "stdio start-up
  guard" line; the guard's messages are in `worker-<user>.log`.
- Copying an extension from a member's profile into a team library removes the guard, so a member's path never
  reaches a team item.
- Docs: ADMINISTRATION 11.6 and 9.9, CONFIGURATION, TROUBLESHOOTING 11.2, SECURITY-ASSESSMENT 22.6.

## 1.26.0 - 2026-11-20

**Host tools: servers the gateway runs for sandboxed members, lent tool by tool.** A member's sandboxed agent could not
use an extension that needs something outside its sandbox - a credential in your password store, a service on your
network, an index or a program on this machine - except by copying the credential into the member's profile, where
the agent can read it. Now you define a host tool in `config.yaml` (`host_tools.servers`: "the same as my extension X",
or a command line, and the tools members may use) and give it to a team with a switch (Extensions & tools > Host
tools). The gateway runs the server itself, outside every sandbox, as its own account, and lends members only those
tools; the server keeps using your credential store, so a changed key reaches members by itself and nothing is
copied anywhere. ADMINISTRATION 11.9; SECURITY-ASSESSMENT 22.
- Members see an ordinary extension; their profile gets an HTTP entry (`http://<name>.goose-web.invalid/mcp`) - no
  command, no key, no program folder, and no Shell permission needed. Only members on the MXC sandbox get host tools.
- Reached only through each member's own egress proxy; no port is opened. Every request is checked against the
  member's team at that moment; one server process per member and host tool; only `initialize`, the filtered tool
  list, calls of lent tools, `ping` and cancellations reach it; limits per member; `sandbox.hosttool` activity lines
  without arguments.
- A host tool whose program, scripts or interpreter lie in a folder other accounts can change (or own, or could
  replace) does not start; `goose-web check` says why. For a Node program that includes `C:\node_modules`, which
  every account may create by default: create it empty for administrators only. Never lend a tool that takes a file
  path, a URL or a command: the team page flags them.

**Programs and Python for sandboxed members.** The goose CLI's folder (uv, uvx, npx) and `sandbox.read_dirs` now come
first on a sandboxed member's `PATH`, and uv there never downloads a Python - inside an MXC container it cannot install
one ("Failed to create Python minor version link directory: Access is denied"). Give members a Python in
`sandbox.read_dirs` and uvx-based extensions and Goose's built-in web-search skill work. `goose-web check` lists the
members' Python and Node and warns about a Node older than 22.21, whose `fetch` ignores the sandbox's proxy.

**"Schedules: off" also holds for the agents.** With Shell on, a team's members' agents still had Goose's `scheduler`
tool, and every member's worker ran Goose's scheduler - also for a job an agent wrote into its own profile. Now the
scheduler needs Schedules **and** Shell, and a member's worker runs Goose's scheduler only when the team allows
schedules. **A team with Shell and without Schedules loses the agents' scheduler with this upgrade, and the scheduled
jobs of its members stop running** - switch Schedules on for teams that should keep them.

## 1.25.0 - 2026-11-19

**Folders a team may only read.** A team's extra folders were all-or-nothing: whoever could open one could change
it. Admin > Teams & policy > Folders now has one row per folder with a switch "Members may write here". Off =
read only: the members can list, open and download what is in it, start a chat there and let the agent read it;
nothing is created, changed or deleted there - not by the member in the file browser, not by an upload, and not by
the member's agent, which the sandbox holds to it (MXC `readonlyPaths`, AppContainer Read & execute). Stored as
`read_roots` beside `allowed_roots`.
- Read-only wins: a folder that is in both lists, or a writable folder that contains a read-only one, is only
  read. The page refuses a read-only folder inside a folder the same team can write and says why.
- With the AppContainer backend a folder switched to read-only is narrowed at once, also for an agent that is
  running. An MXC container cannot be narrowed from outside: a running agent keeps what it started with until its
  run has finished (it restarts then), and the page names the members concerned.
- Without the sandbox the operating system does not stop an agent writing; the team page warns.

**Files attached in the browser go to `Web_Uploads`** inside the chat's folder (before: a hidden
`.goose-web-uploads`). The server names the folder; the page only names the chat folder. Without write access to
the chat folder the attachment is refused - "You do not have write access to this folder, so files cannot be
uploaded here." - and nothing is written. Images are saved there too and are still shown to the model directly.
Files of earlier versions stay where they are.

**A sign-in lasts eight hours at most, and there is no "Keep me signed in".** The checkbox (ticked by default: 30
days, stored by the browser) is gone, with `auth.remember_days`. `auth.session_hours` and Admin > Settings >
Sign-in lifetime take 1 to 8 (default 8; more counts as 8). The cookie is a session cookie. **Upgrading ends every
sign-in older than the limit**: everybody signs in again. An open tab ends with its sign-in; a running agent is not
stopped. Optional and off by default: `auth.idle_minutes` ends a sign-in no browser has used for that long (an
open tab counts as use). `goose-web check` prints the lifetime and names `auth.remember_days` as removed.

**A team's providers in one list, and provider aliases a team can be given.** Providers & models showed a team's
providers three times (switches for your own providers, tick boxes for what is allowed, a table of what was
copied). Now: one row per provider, one switch. For a provider of your own profile the switch hands it to the
members (address, models, key) and allows it; off takes both back. For a provider Goose knows it allows only.
- "Show several providers as one (aliases)": a name and, per provider, a prefix. The members see one provider and
  each model as `<prefix> - <model>` - for example one provider per effort level shown as one, with `Max - ...`,
  `High - ...`. Stored in the team policy (`provider_groups`); only the pickers change, the policy is still
  checked on the real provider and model.
- A person's own groups (Settings > Models & Providers > Provider groups, 1.18.0) stay; the team's aliases come
  first and are shown there as "From your team". Labels are now `<prefix> - <model>` (was `<prefix>-<model>`), in
  the order of the group's providers (was alphabetical by prefix).

**Fixed.**
- On a phone the home page's menu button did nothing when the page was taller than the screen: the strip that
  holds it was shrunk under the content, which then lay over the button.
- A steer was shown twice when Goose's echo of it reached the tab before the answer to the steer call. One message
  was sent; the second bubble was the tab's. Also: a steer Goose has already echoed is no longer queued again when
  its call fails, and one whose connection dropped while it was sent waits in the queue instead of being sent
  again by itself.
- A team's item for an extension that starts a program (stdio) is not delivered without the Shell permission - by
  design - and the team page did not say so. It does now. An item whose source is gone from the profile it was
  taken from is marked.
- Settings no longer shows "forbidden" where a member simply may not do the thing (keys, raw configuration); the
  Schedules page no longer shows "Method not found" while the scheduler is off.
- The team page: a pane that has been drawn again no longer saves over what was just stored; a folder path is
  taken when the field is left, not letter by letter.
- One person's policy overrides are held to the folder rules of a team's.

**Security: the start-up task for Windows Server (1.24.1, 1.24.2) could be prepared by an account that is not an
administrator.** `scripts\register-devices-task.ps1` put the script that SYSTEM runs at every start into
`<ProgramData>\GooseWeb` and used a folder of that name that was already there. Any account of the machine can
create a folder in ProgramData beforehand and then owns it; such an account could change what SYSTEM runs. Found
by an independent review of this release (SECURITY-ASSESSMENT 21.8, S-1, S-2); not known to have been used.
- The copy now lives in `<Program Files>\GooseWeb.Startup`, where only administrators can create anything. A new
  folder is made with its access list; one that is already there is used only when it is the administrators' alone.
- The script stops when the two script files, or their folders, can be changed by anybody but administrators
  and you (`-TrustSource` to go on), and prints the SHA-256 of what it installed. The guide says where the files
  must come from when the install folder is writable by the gateway's account.
- **If you registered the task with 1.24.1 or 1.24.2: run the new script again from an elevated Windows
  PowerShell prompt, then restart Windows.** It moves the copy and removes the old one. (Windows 11 installations
  never needed the task.)
- `upgrade.ps1` no longer takes `uv.exe` from the folder of the goose binary.

**Also from that review**, all Low: the sub-recipe check reads the file that was opened, not the name that was
looked at; a bundled shell-capable extension stored under another name is not delivered without the Shell
permission; a prompt for a made-up session id no longer holds memory; a sign-in that ends by itself clears the
browser's storage like signing out; markdown no longer lets media elements fetch an address.

**Reviewed** independently before publication, twice. The new code (SECURITY-ASSESSMENT 21.6): two Medium
findings - the idle limit would have ended the sign-in of somebody chatting, and a folder switched to read-only
was not narrowed for a running agent - and five lower ones; fixed in this release except one cosmetic one that is
stated there. What no reviewer had read before - the changes of 1.23.1 to 1.24.2 and the browser code as a whole
(21.8): the two findings above about the start-up task, and the Low ones.

## 1.24.2 - 2026-11-16

CI, one test and documents only; no change of the product.

- What the CI run of 1.24.1 measured (an administrator on Windows Server 2022 and 2025):
  `scripts\register-devices-task.ps1` copies the script, registers `\GooseWeb\GooseWeb_Devices` and the task runs
  as SYSTEM and ends well, on both; `scripts\grant-devices.ps1`, run by an administrator, lets application
  containers in on both devices, on both (a program in a container could then open NUL and get a real path).
- What it did not measure: the task doing the granting itself. On both runners the devices had been opened before
  the task ran - on Windows Server 2022 by a test of the suite that runs the script. That test now leaves the
  devices alone in that job, so that the task, as SYSTEM, is what opens them; the result is an annotation of
  this release's run.

## 1.24.1 - 2026-11-16

**Windows Server: what lets a member's agent start programs and load its hints now survives a restart.** The
grant of 1.24.0 lasts until Windows restarts - on an installation that used it, everything quietly stopped working
again at the first restart.

- New: `scripts\register-devices-task.ps1`, from an elevated prompt. It registers a task that repeats the grant at
  every start of Windows, as SYSTEM - with `scripts\grant-devices.ps1`, a script that needs nothing but Windows,
  copied to `<ProgramData>\GooseWeb`, which it gives to the Administrators and closes to everybody but SYSTEM and
  administrators. **Nothing of Goose Web's own folder runs as SYSTEM**: a task that ran Goose Web's Python would
  let whoever can change the install folder become SYSTEM. `-Remove`, `-DryRun`.
- `goose-web sandbox devices` says on a server whether that task is there; `upgrade.ps1` says when it is missing;
  the gateway looks a second time three minutes after its start when something was out of reach, because the
  task may run after it.
- Measured for 1.24.0 by its CI run, as an administrator on Windows Server 2022 and 2025: both devices keep
  application containers out; a program in a container can neither open NUL nor get a real path; after
  `goose-web sandbox devices grant` it can do both.
- **Not measured before publication:** the task itself (it needs an administrator on a Windows Server; the CI of
  this release registers it, runs it as SYSTEM and reports, on both server versions) and a real restart.

**`upgrade.ps1` under an account that has no Goose of its own** (a service account) could not find uv - it looked
on PATH and in that account's Goose folder only - and, the virtualenv having been made by uv, stopped with
"Dependency installation failed (pip)". It now also looks next to the goose binary the configuration names, in the
virtualenv, and for uv as a module of the virtualenv's Python; without any uv it adds pip to the virtualenv
(`ensurepip`) before it uses it.

## 1.24.0 - 2026-11-16

**Windows Server, AppContainer backend: a member's agent started, but its shell tool could not start any program
and its hints were skipped.** Reported from a Windows Server 2022 installation (gateway at boot under a service
account, Goose 1.59):

- every `shell` call ended with `failed to open NUL device for child stdin: Access is denied` - Goose starts a
  program "without input" by opening the NUL device;
- Goose's log said `Skipping unsafe hint file ... Import boundary directory not found` for the member's hints file,
  so members chatted without the hints their administrator gave them.

What is established: the report shows NUL closed to a container on Windows Server 2022. Where Goose Web is
developed (Windows 11, build 26100) the NUL device and the mount manager - which turns a folder into a path with a
drive letter, what Goose's hints loader asks for - both name the application-packages groups, and a container
does all of it. **Not established:** that the mount manager is what fails on Windows Server; the self-test of this
release asks exactly that, so an installation - and this release's CI run on Windows Server 2022 and 2025 - says.

- The gateway's self-test now asks a program in the container for exactly these two things and says what it
  cannot do, with the error texts above, in the log (`sandbox self-test: ... BUT ...`), in `goose-web check` and
  `goose-web sandbox status` (`[!!]`). The agent starts either way; this is about what it can do.
- New: `goose-web sandbox devices` shows whether the two devices let application packages in, and
  `goose-web sandbox devices grant` - **from an elevated prompt** - gives the two application-packages groups on
  them what Windows 11 gives (only ever added; it lasts until Windows restarts). ADMINISTRATION 11.6 has the
  start-up task that repeats it.
- **Not measured before publication:** the grant on a Windows Server, and that it cures the two failures there.
  Only an administrator on a Windows Server can run it; the CI job reports both, before and after, on Windows
  Server 2022 and 2025 as an annotation of this release's run. The real fix belongs in Goose (a program can be
  started without input through a pipe instead of NUL).

**A team's library item for a shell-capable extension is delivered when the team allows it.** Code Mode
(`code_execution`), `developer`, `computercontroller`, `orchestrator`, `summon`, `scheduler` and the extension
manager were skipped as team items whatever the team allowed - accepted in the admin page, never delivered,
nothing said (found in use: without Code Mode one provider refused every request of the members). Now such an item
reaches the members when the team gives the permission the extension needs (Shell; the extension manager also
"edit extensions"); without it the team page and `goose-web check` say that members do not get it. When the item
or the permission goes, the member's extension is switched off.

## 1.23.1 - 2026-11-14

**Fixes 1.23.0, which was published with a defect its own CI showed an hour later: on Windows Server, with
somebody signed in to the gateway's account, no member could start an agent in an MXC container.**

- The desktop that 1.23.0 makes for members sits on the window station of the logon that nobody sits at. Windows
  11 lets application packages in on that window station by itself; Windows Server 2022 and 2025 do not (seen on
  the CI runners; the development machine is Windows 11). The AppContainer backend names its container there -
  that worked. An MXC container has a new SID at every start and cannot be named, and 1.23.0 refused the start
  ("the window station ... does not let application packages in"). 1.23.1 names the two application-packages
  groups on that window station, as Windows 11 does, when an MXC container is started and they are not named.
  Only ever added, only on that window station; it ends with the logon.
- **Not measured:** a real MXC container on a window station where Goose Web had to add that entry (the CI
  runners cannot run MXC; the machines that can, name the groups themselves). The AppContainer backend on such a
  window station is measured (CI, both server versions).
- Two tests of 1.23.0 expected that nothing has to be named on the members' window station; they now expect what
  the product promises: nothing is changed on the window station and desktop of the signed-in account.
- For the record: the container tests reported for Windows Server 2022 were otherwise green (79 passed), with the
  1.22.2 step-order problem gone.

## 1.23.0 - 2026-11-14

**Security: a member's agent could read the screen of the account that runs the gateway, when somebody is signed
in to that account** - and, with the AppContainer backend, its clipboard. Found while measuring 1.22.2; it has been
so since the sandbox exists, with both backends. Windows gives every application container the right to read the
screen on the window station of a signed-in user, and a member's agent runs in such a container (measured on
Windows build 26100 with real containers: the same pixels, the same clipboard text; MXC closes the clipboard, not
the screen).

- Where somebody is signed in to the gateway's account, members' agents are now started on a desktop the gateway
  makes for them, on a window station that has no screen and a clipboard of its own. Measured with both backends:
  no screen, no clipboard, and a process there cannot open the interactive window station any more.
- **This is not complete.** A program in the container that deliberately starts another program on
  `WinSta0\Default` by name still gets there (measured). What an ordinary tool or screenshot library does is closed;
  a member who sets out to do it is not stopped. **Only a gateway that runs under an account nobody is signed in
  to (started at boot, `install.ps1 -RunAs`) has nothing to show** - that is the arrangement for an installation
  whose members are not trusted with the administrator's screen.
- New setting `sandbox.desktop`: `private` (default) or `shared` (the desktop of the account, as before). If the
  private desktop cannot be made, members' agents do not start - they are not put on the account's desktop instead.
- A gateway nobody is signed in to is not affected: it works as in 1.22.2.

**Fixed, from the whole-product review of 2026-11-12 (Medium):**

- **B-8** The check of a recipe's sub-recipes read any file a member with `allow_shell` named, with the gateway's
  rights and without a size limit, and the refusal quoted the file's title and extensions - another member's
  recipe, a file on a share. It now reads only regular files of at most 1 MB inside the member's own folders.
- **A-2** OIDC: an identity provider that is not reached over `https://` is refused, when it is saved and at every
  sign-in (issuer, authorization, token and user-info address). The identity token is not signature-checked - the
  TLS check stands in for it - so with `http://` somebody on the network path could sign in as an administrator.
  `http://` to the gateway's own machine stays allowed; "Allow an http:// provider" on the provider (Admin >
  Sign-in; `allowInsecure: true`) opts in for a trusted network. **A provider configured with an `http://` issuer
  stops working until it is changed or opted in**; `goose-web check` - which `upgrade.ps1` runs - names such a
  provider. Keep a local administrator account to sign in with.
- **D-6** A name in `config.yaml` or in a `GOOSE_WEB__` variable that no setting answers to - `netwrok: none` - is
  no longer swallowed: the gateway log names it at start and `goose-web check` marks it `[!!]`. Both also list what
  the environment sets over the file. The exit code of `check` does not change for it: a leftover line in a file
  must not stop an upgrade.
- **D-5** A gateway that cannot start (a broken `config.yaml`, a missing module, a refused port) leaves its reason
  in `<system_dir>\logs\startup-error.log`; `goose-web check` shows it, and the next start that works removes it.
  Started by a task with `pythonw.exe` it used to leave no trace anywhere.
- **B-7** The gateway kept a record for every session id a client named, for ever. Beyond 2000 per member, records
  of chats nobody runs or looks at are dropped; such a chat is loaded from Goose again when it is opened.
- **D-3** `upgrade.ps1` asks the installed package where the data is instead of matching a pattern in
  `config.yaml`, which missed a value with a comment behind it and anything set in the environment - the database
  backup was then skipped and still reported as done. No database where it should be now stops the upgrade.

**CI.** The job "AppContainer as a boot task" now fails the run when the self-test fails. On its first run (1.22.2)
it measured, for a scheduled task of an account that had never signed in, on Windows Server 2022 (build 20348) and
Windows Server 2025 (build 26100): the window station and desktop did not let application packages in,
`import ctypes` failed with "DLL initialization routine failed", and it ran once the container was named - the
failure reported from the field, and its cure, on the real thing. The container tests reported for Windows Server
2022 now run before the step that changes the Python folder's permissions (three of them failed for that reason).

**Reviewed** independently before publication (read-only; findings T-1 to T-14, SECURITY-ASSESSMENT 19.3). Two
regressions of the first version of this release were found and fixed: `upgrade.ps1` could not ask the package
under Windows PowerShell 5.1 (double quotes in the line), and the sub-recipe check refused the sub-recipes of a
recipe a team had given the member (the team's folder is outside the profile).

**Not fixed, still open from that review:** B-2, B-3, B-5, B-6 (a worker that hangs, the monitor, an open
permission request after Stop, a restart during a scheduled job), D-2 (no rollback in `upgrade.ps1`), D-8 (the
build backend is not hash-locked).

## 1.22.2 - 2026-11-14

**AppContainer backend: a gateway that nobody is signed in to (started at boot under a service account) can start
its members' agents.** No database schema change, no new setting. Installations that use MXC only are not affected.

Reported from a Windows Server 2022 installation whose gateway is started at boot under a service account: every
process in a member's container ended with `0xC0000142` - goose itself, and `import ctypes` in Python - while a
console program still ran. The cause, measured on Windows build 26100 by putting a container process on such a
desktop (`tests/test_appcontainer.py`):

- A program that loads `user32` - goose does, and so does everything that uses COM - connects to a desktop while it
  loads. Unless that desktop gives the program's container **read objects and write objects**, `user32` does not
  initialise and the program ends before its first instruction.
- The desktop of a signed-in user gives every application package that and more. A desktop made on a window
  station that nobody is signed in to gets, by default, read, list and switch for application packages - not
  write. That is where a gateway started at boot sits, so the backend only worked where the account that runs the
  gateway was signed in. (Measured on the non-interactive window station of a signed-in logon; the desktop a boot
  task really gets is what the new CI job measures.)

What 1.22.2 does:

- When it starts a member's agent, the gateway makes sure the member's container is let in on the window station
  and the desktop the gateway itself sits on. Where it is not, the container gets an entry of its own: on the
  desktop read and write objects, list, create windows and menus - not the rights to hook or journal input, to
  switch desktops, or to change or delete the desktop. Where somebody is signed in, nothing is changed. The entries
  end with the gateway's logon, and are taken off when the member's container is deleted.
- Such a gateway starts the member's processes on its own window station and desktop by name.
- At its start, with the AppContainer backend or fallback configured, the gateway runs a console program and a
  program that uses its desktop, COM and sockets in a throwaway container - from its own process - and logs the
  result (`sandbox self-test: ...`): where it runs, whether containers were let in as things were, and what the
  programs did without the entry and with it. `goose-web check` and `goose-web sandbox status` show what the
  running gateway measured; `goose-web sandbox selftest` runs the test in the session of whoever types it.
- A member's agent that ends with `0xC0000142` at its start says what that means and where to look, instead of
  "exited with code 3221225794".
- CI has a new job, "AppContainer as a boot task", on Windows Server 2022 and 2025: it runs the self-test from a
  scheduled task of a local account that never signs in and reports the result as an annotation of the run. It
  does not fail the run yet - it was written before it had been seen there - and the container tests are reported
  the same way for Windows Server 2022, where they had never run.

**Not measured:** a real boot task under a service account on an installation (the CI job is the first
measurement of one), and the MXC backend under such a gateway.

**Known limits** (SECURITY-ASSESSMENT 18, from a narrow independent review): the members' containers share the
gateway's desktop and window station, as they share those of a signed-in user - a desktop per member would be
tighter and is not done yet; a gateway on the window station of SYSTEM, NETWORK SERVICE or LOCAL SERVICE is not
supported with this backend (those are shared with Windows' own services and are never changed).

**For developers:** `sandbox.dismiss()` takes off only the entries that `sandbox.admit()` added in the same
process, and only for a container's own SID. While this was written, a test record with the stand-in SID
`S-1-15-2-1` made a first version take the entries of ALL APPLICATION PACKAGES off the window station and desktop
of the signed-in session the tests ran in; they were put back as recorded. The test run now fails when the access
list of the window station or desktop it runs on is not what it was at the start (`tests/conftest.py`).

**The team page says what a team needs, gives things with switches, and saves as you go** (Admin > Teams & policy):

- At the top of a team: "Not ready yet - the members of this team cannot chat", with each thing that is missing and
  a button that puts it right, or "Ready: the members of this team can chat".
- **Give a provider to this team**: a switch next to each provider of your own profile. On = the members get the
  provider and its key, are allowed to use it, and it becomes the team's default when it has none. Off = they lose
  it. Before, allowing a provider and handing it over were two separate steps in two places.
- **Everything is saved at once.** Switches, lists, folders, members and hints are stored as you change them; the
  page shows "Saved" with the time. Before, nothing was stored until "Save team" was pressed, and opening another
  team dropped what had been changed.
- "Add from library" shows a switch per item (on = this team has it) instead of an Add button, so the same list
  also takes an item away.

## 1.22.1 - 2026-11-13

**The installer lets sandboxes read the program folders; a check of 1.22.0 that failed under PowerShell 7.** No
database schema change, no new setting.

- **`install.ps1` gives application containers read access to the goose CLI's folder and to the Python the gateway
  runs on** (when the sandbox is on): once, for all containers, as `C:\Program Files` has it. Where members' agents
  run in an AppContainer and the gateway does not own those folders - a service account - no member's agent
  started (0xC0000142, "access is denied"), and the gateway could not put that right itself. A fresh installation
  no longer gets there. For an existing one `goose-web check` prints the command (1.22.0).
- `install.ps1`: the check that the gateway's account has full control of the profiles root read the folder with
  `Get-Acl`, which Windows PowerShell cannot load when it is started from PowerShell 7; it then answered "no" for
  every folder. It reads the access list through .NET now. (It is asked only after `icacls` failed, so no
  installation was stopped by it; the project's CI was.)
- AppContainer backend: when `icacls` reports files it could not change below a folder that was granted, the gateway
  log says how many (the folder itself is checked on its access list, as in 1.22.0). The message for a folder that
  cannot be given names the missing right (`WRITE_DAC`).

## 1.22.0 - 2026-11-13

**Two-factor sign-in can be required for everyone or per team; what an administrator changes in his library reaches
his teams; a team that cannot chat says so; AppContainer folder permissions are checked on the folder.** No database
schema change. New: the admin setting "Require two-factor for everyone" and the team switch "Require two-factor
sign-in".

- **Two-factor can be required (spec 029).** Admin > Settings > "Require two-factor for everyone" (administrators
  and members, whatever way they sign in: password, directory, single sign-on), and per team: Teams > Experience >
  Other > "Require two-factor sign-in". An account that must use it and has not set it up can do nothing but set it
  up: its own account page and password change stay open, everything else - other requests, API tokens, the chat
  socket - answers `403 totp_enrolment_required`, as for administrators since 1.12; and it cannot switch two-factor
  off again. Two-factor is set up in the browser, signed in as the account, not with an API token. An administrator
  is not bound by a team's switch (use "for administrators" or "for everyone"). Such an account can always enrol, also when "Users may
  enable two-factor themselves" is off. Switching the requirement on ends the open sockets of accounts without
  two-factor at once. "For everyone" can only be switched on by an administrator who uses two-factor himself.
- **Library items follow the administrator.** A provider, extension, skill or recipe that a team was given from an
  administrator's profile was a copy made once: changing it in that profile did not reach the team until the item
  was removed and added again. Now the gateway compares every such item with its source every five minutes (and on
  `POST /api/admin/library/refresh`), replaces the team's copy when it differs and provisions the members; an agent
  that runs restarts when it is idle. A copy taken from a member's profile does not follow that member. An item
  whose source is gone keeps the team's copy: taking it away is the administrator's step. Know what this means:
  whatever changes in the administrator's profile - also what an agent running as the administrator writes there -
  reaches those teams within minutes. A recipe whose file lies in a folder members can write is not followed. Removing an item from a
  team, or a member from the team, removes it from the member's profile - provider file, its key, extension entry,
  skill folder, recipe - at once; this was so before and now has a test for every kind.

Also in this release - **AppContainer backend: a folder permission that could not be set was recorded as set.**
Found in use, on folders the gateway's account does not own. Installations that use MXC only are not affected (MXC
changes no folder permissions).

The AppContainer backend gives each member's container an entry in the access list of every folder it may use, and
takes it off again. It did so with `icacls /C`, which reports success even when it could not change the folder at
all. Where the gateway's account may not change a folder's permissions - a Goose or Python folder installed by an
administrator, a team folder owned by someone else, the usual case when the gateway runs as a service account -
Goose Web recorded the grant, the member's agent got "access is denied" (or did not start), nothing said why, and
because the record said "granted" it was never tried again.

- **Every grant and every revoke is checked on the folder itself.** A grant that is not there is not recorded, and
  one that is wider than wanted (modify where read is wanted) is not recorded as the narrower one. A grant that an
  earlier version recorded without making is made at the member's next start.
- **A folder that every container may read already is left alone** (`C:\Program Files` and anything else that
  gives "ALL APPLICATION PACKAGES" read access): no entry is added, and nothing has to be taken off later.
- **An entry of the member's container that is already on a wanted folder counts as Goose Web's**, whoever made it
  (a start that could not save its record, an earlier version, an administrator by hand): it is on record and is
  taken off when the folder is no longer wanted.
- **A folder that cannot be given says what to do.** The member's own profile and the goose folder are needed to
  run at all: the start fails with the folder, the account and the `icacls` command. Any other folder (a team's
  extra folder, a `sandbox.read_dirs` entry) is left out and the agent starts; the reason is in the gateway log and
  in `goose-web sandbox status` (under the member's container), the audit log has `sandbox.grant.failed` with the
  folders; it is tried again at every start.
- **A folder that is taken away loses the container's entry at once**: when an administrator removes a folder from
  a team, moves a member or changes a team, the entries that are no longer permitted are taken off in the
  background, without waiting for that member's agent (audited as `sandbox.revoke`). Before, an entry stayed until
  the agent next started - for good, if it never did - and a running agent kept the folder until it restarted. An
  entry that cannot be taken off stays on record and is shown as still on the folder, instead of being reported as
  removed. New folders are given at the member's next start, as before. Not at once: a team that changes at sign-in
  from a directory, changes made with the command line, and `sandbox.read_dirs`.
- **`goose-web check` and `sandbox status` have a "sandbox folders" line** when the AppContainer backend or fallback
  is configured: whether the account running them may change permissions in the profiles root, and which program
  folders (goose, `sandbox.read_dirs`, the gateway's Python when something is relayed) neither let containers read
  them nor can be changed, each with the command that fixes it. Only the profiles root and the goose folder make
  `check` fail, and only when AppContainer is the configured backend. The gateway logs the same for its own account
  at every start. `sandbox status` lists per container what was given, what every container may use anyway, what
  could not be given and why, and what could not be taken off.
- **A team is told when its members do not have its provider.** Allowing a custom provider for a team, or making
  it the team's default, does not put the provider or its key into the members' profiles - that takes a library
  item (Admin > Teams > Library items > Provider). A team set up without it looked complete while its members could
  not reach a model, and nothing said why (found in use). The team's page now shows an error for a default provider
  the team does not have as a library item, and a warning for an allowed one. It also shows an error for a default
  provider without a default model: Goose cannot start a chat without a model, so a new member of such a team could
  not open one ("Configuration value not found: GOOSE_MODEL"). `goose-web check` has a line per team with members:
  whether they can chat as the team is set up.
- `install.ps1` stops when it cannot give the gateway's account full control of the profiles root (it went on with
  a warning), and accepts a local account written as `.\name` there (before, the permissions were not set at all
  for that form).
- Tests: real containers on folders whose permissions the test's own account may not change.

## 1.21.1 - 2026-11-13

**The AppContainer backend, measured again with real containers; what a sandboxed agent can read in the registry.**
No database schema change, no new setting.

The AppContainer backend (`sandbox.backend: appcontainer`, or `sandbox.fallback: appcontainer` where Windows cannot
run MXC) had been covered by unit tests only since MXC became the default. It was run again with real containers and
the real goose binary (SECURITY-ASSESSMENT 16): a member's agent starts, answers, reaches a loopback model and the
prompt injection classifier of 1.20.0 through its relays, and is confined to its folders - not even the names of
files outside them are listed, loopback is closed, and it cannot create a link to a file or folder it may not write.

- **Known limit, both backends (AC-1): a sandboxed agent can read the registry** wherever Windows lets application
  containers read it. That includes the user environment variables of the account the gateway runs as
  (`HKEY_CURRENT_USER\Environment`) and the machine's environment variables. The environment Goose Web gives a
  sandboxed agent is an allow-list, but the variables can be read from the registry all the same. Goose Web does not
  prevent this: it would mean changing the access rights of registry keys of the account. **Keep secrets out of
  environment variables on the gateway's machine - the user variables of the gateway's account and the machine's
  variables - or, for the user variables, run the gateway under an account used for nothing else.** `goose-web
  check` has a new line, "registry", that names the variables whose names look like secrets.
- **The folder rules of MXC now hold for the AppContainer backend too (AC-2).** A team folder or extra folder that is
  the gateway's system folder, the profiles root, another member's profile, the native Goose profile, a drive root,
  a network path or - for writing - Goose Web's code, its Python, the goose folder or the MXC folder is left out and
  logged (`sandbox appcontainer: <user>: grant <path> refused: <why>`). Before, such a folder was granted as
  configured. A grant made by an earlier version that is refused now is taken back at the member's next start.
- **A program folder reached through a directory link is granted where it really is (AC-11).** Changing the
  permissions of a junction changes the link, not the folder behind it, so a program started through the link could
  not load its DLLs. uv keeps its Pythons behind such a link: on a gateway running on one, the relay forwarders did
  not start with the AppContainer backend. The start now resolves links before it grants. Found by the test run on
  Python 3.11.
- **A relay serves a bounded number of connections (AC-3):** `sandbox.proxy_max_connections` per member and service
  (default 64). Before, one member's agent could open connections until the gateway ran out of threads.
- **A sandboxed process that cannot join its kill-on-close job is ended before it runs (AC-4)**, as with MXC.
- **Relay URL rewrite (AC-5):** a service on port 80 no longer rewrites a URL on port 8080; the record that undoes the
  rewrite is written first; files are replaced as a whole with their bytes kept (line endings were converted
  before) and never written through a link; the first 500 entries of the providers folder are looked at, files of
  at most 1 MB. A restore that cannot finish - a file in use, a file that has become a link - is tried again at
  every start of that member's agent.
- **`sandbox.relays` is checked (AC-6):** an entry that is not `host:port` (an IPv4 address or a name, port 1 to
  65535) is left out and named by `check`, `sandbox status` and the gateway log; the other relays work and members'
  agents start. Before, with the AppContainer backend it failed the member's connection with a traceback. IPv6
  addresses are left out too: they never worked with the URL rewrite. A value that is not a list relays nothing.
- **Two relayed services on the same port** (or one on the port of the classification endpoint) each get a forward
  address of their own (`127.64.x.y`, `127.65.x.y`, ...). Before, the second forwarder could not start and that
  stopped all relays of every member.
- **A member's container can no longer create instances of its own relay pipe.** With one it could keep the
  gateway's serving thread alive after the worker stopped.
- A relay forwarder that does not answer within 30 seconds no longer holds the worker's start, and the forwarder file
  in a member's profile is never read beyond its expected size; the normal end of an answer is no longer written to
  the worker log as an error (AC-8); state files are replaced as a whole (AC-7); a folder permission that could not
  be taken back stays on record and is tried again.
- Documents corrected: an AppContainer cannot create links to files it may not write (the administration guide said
  it could); Windows gives an AppContainer its own TEMP and LOCALAPPDATA folder whatever the gateway sets.
- Tests: `tests/test_appcontainer.py` (real containers on Windows: files, names, links, loopback, relay, pipe
  access, connection limit, job). The change was reviewed independently before release (SECURITY-ASSESSMENT 16.6).

## 1.21.0 - 2026-11-13

**Offer your own Goose skills and recipes to a team; nothing is shared by default.** Spec 028. No database schema
change.

- **The picker sees where Goose keeps skills.** "Add from library" for your own (native) profile now lists the
  skills in Goose's home-folder locations as well: `~/.agents/skills`, then `config/skills`, `~/.claude/skills` and
  `~/.config/agents/skills`, in Goose's order (the first folder that has a name wins; the Source column shows the
  folder). Until now it read only `config/skills`, so skills kept where Goose recommends could not be offered.
  Recipes: `~/.goose/recipes` is read too. Home-folder agents are not offered.
- **What the documents said about those folders was too broad.** The README and guides said Goose's home-folder
  skill and recipe folders "are visible to all profiles". Checked in Goose's source (1.57.0, 1.59.0), with the
  Goose binary and in a real container: Goose does find them through the operating system's home folder, which
  `GOOSE_PATH_ROOT` does not move, and that home is the gateway account's. With the sandbox (the default; measured
  with its MXC backend) a member's agent cannot read them, so its Goose loads none; without it every profile's
  Goose loads them all. Members get what you offer their team and nothing else. `goose-web check` has a new line
  that says how many such skills, recipes and agents there are (also behind links, which Goose follows) and warns
  when members are not sandboxed.
- **Hardening: the library export no longer reads through links.** Offering a skill from a profile read every
  file in the skill's folder with the gateway's rights, also through a junction, a symbolic link or a hard link; if
  a skill folder in a member's profile held such a link to a file outside it, an administrator who offered that
  skill to a team copied the file's content to the team's members. A member confined by the MXC sandbox cannot
  create such a link (measured: refused), so this mattered where members are not sandboxed or a link got there
  another way. Now nothing is read through a link in a member's profile: not for skills and recipes, and not for
  provider files, `config.yaml` or `secrets.yaml` when an extension or provider is offered from it (the secret a
  linked `secrets.yaml` would have supplied is not copied). In your own home folders skills and recipes are not
  read through a link either. A skill needs a regular `SKILL.md`; at most 500 files, 2 MB, 12 folder levels
  (SECURITY-ASSESSMENT 15.3).
- **From the independent review of this change** (SECURITY-ASSESSMENT 15.5), all in code the picker and the
  delivery already had: what the picker shows is now bounded and is text (a recipe whose description was a YAML
  date made the picker fail for that profile; nested YAML aliases could have stalled the gateway); a team skill
  file that cannot be written into one member's profile no longer stops that member's agent from starting; the
  "managed" mark of a team skill is never written through a link; a skill whose file is named `skill.md` in
  another case is shared as `SKILL.md`; of two skills whose names differ only in case, one is offered. A second
  review, of those fixes (15.6), found that one of them could delete a team skill that was still assigned when its
  mark could not be rewritten; fixed, with the other things it found: an extension entry is shared only as plain
  data of bounded size (nested YAML aliases again), a source profile that cannot be read for a moment no longer
  takes a provider's key away from the team, and a name that cannot be encoded no longer fails the picker. A third,
  narrow review of the delivery code (15.7) found no way to lose a skill; from it: an item's text is bounded as a
  whole, key names in an item must be names, a failed write leaves no temporary file, and a withdrawal that cannot
  be completed because a file is in use is finished at a later start instead of failing or being reported as done.
- **Correction:** inside the sandbox the names of files and folders on the drive can be listed, not only folder
  names as the documents said (contents cannot be read; accepted since 1.19.0).
- **Tests:** the test session replaces the home folder the library reads and removes `GOOSE_RECIPE_PATH`, so
  results do not depend on who runs them. New: `tests/test_library.py`.

## 1.20.0 - 2026-11-12

**Goose-native security: Goose's own prompt injection detection and adversary mode, for every profile.** Spec 026.
The prompt guard of 1.14.0 runs in the gateway and sees only chats that pass through it. Goose has two security
features of its own that run inside the agent in every front end (Goose Web, Goose Desktop, the goose CLI, scheduled
recipes); Goose Web now configures them where Goose reads them. No database schema change.

- **Prompt injection detection, on by default.** Every member's profile and the administrator's Goose profile get
  `SECURITY_PROMPT_ENABLED`, `SECURITY_PROMPT_THRESHOLD` (0.8) and the classifier settings. Goose then checks every
  `shell` command against its threat patterns and asks before running a match, also in Auto mode. An installation
  that never chose gets this at the first start after the upgrade; `goose-web security off`, Admin > Prompt guard or
  `install.ps1 -GooseSecurity off` turn it off, and the choice survives upgrades.
- **Prompt Guard 2 as Goose's classifier.** New classification endpoint (`classifyapi.py`) that follows Goose's
  Classification API specification, served by the classifier the gateway already runs. Loopback only
  (`127.0.0.1:8711`, `guard.classifier_port`, `0` = off), its own listener, one single-purpose token per profile,
  no request text logged. A port that cannot be bound is reported and Goose then uses its patterns only: profiles are
  never pointed at a port the gateway does not hold. A sandboxed member's agent reaches this port and nothing else of
  the gateway.
- **Members cannot weaken it.** The settings are written before every start of a member's agent and are also in the
  worker's environment, which Goose ranks above its files; a member's `config/upsert` or `config/remove` of a
  `SECURITY_*` key is refused; `adversary.md` joins the file names members cannot create.
- **The native profile through Goose itself.** The administrator's Goose profile (shared with Goose Desktop, the CLI
  and scheduled recipes) is changed through Goose's own configuration API, so Goose decides the file format and where
  the secret is stored; only when something differs, at gateway start and at every change. A failure is recorded,
  audited (`goosesec.native`) and shown, and never stops the gateway or a chat.
- **Adversary mode, off until an administrator turns it on.** Admin > Prompt guard: rules in plain language, reviewed
  tools, separately for members and for the native profile. Goose Web writes `adversary.md`; an `adversary.md` it did
  not write in the native profile is kept (and can be taken over, with a backup). It is off by default because a
  BLOCK cannot be overridden, also stops unattended runs, and every reviewed call costs one more model call.
- **What Goose really does** (read in the source of Goose 1.57.0 and 1.59.0, measured with 1.57.0), where it differs
  from Goose's guides - documented in ADMINISTRATION 9.11: the classifier token is read from the secret store, not
  from `config.yaml`; the classifier is sent the chat's recent user messages, never the command, and can only raise a
  pattern finding; only the tool named `shell` is inspected; a headless run in Auto mode allows a flagged command and
  only logs it.
- **Reviewed before release.** An independent review of this feature found one High and several Medium problems in
  its first version; all are fixed or documented as residual risks (SECURITY-ASSESSMENT 14.3, 14.4). In short: the
  endpoint's work is bounded and has its own thread, so it cannot make the prompt guard fail open; in the native
  profile only Goose Web's own values are ever replaced or removed (yours are kept, "off" leaves them alone); text
  that cannot be scored completely is refused, never reported safe; a tampered `adversary.md` path fails the
  member's start and is audited.
- **`guard.native_profile` (default `true`).** `false` = Goose Web never changes the administrator's own Goose
  profile. Found while verifying the release: a real gateway applies the settings to its administrator's Goose
  profile when it starts, and the test suite starts a real gateway whose administrator is the developer's real Goose
  folder, so running the tests wrote the settings into that profile. The test session now sets
  `GOOSE_WEB__GUARD__NATIVE_PROFILE=false` (`tests/conftest.py`), with a test that proves nothing is asked or changed.
- **Other fixes from the same day's review of the whole product:**
  - Open WebSockets are closed when the caller's role, policy or folders change (a demoted administrator, or a
    member whose team lost a permission, kept the old rights until the tab was closed). The browser reconnects.
  - The change-password check runs off the event loop and is limited to 8 attempts per user in 5 minutes.
  - The audit log is no longer purged with a fixed 365 days at every database open (every start and CLI command):
    a longer `logs.audit_days` now really keeps its rows. The maintenance loop applies the configured retention.
  - `goose-web check` no longer migrates the database (it runs with the new code next to the old gateway during an
    upgrade); it reads the HTTPS setting through a read-only connection.
  - A member's `config.yaml` or `secrets.yaml` that is not readable YAML is moved to
    `<system_dir>\backups\profiles\<user>\` and rebuilt, audited as `profile.file.set_aside`, instead of blocking
    every start of that member's agent until someone repaired it by hand.
  - Session buffer accounting after a worker stop; a tie in the eviction order no longer raises.
  - A worker start that times out no longer freezes every chat while the process is killed.
  - `icacls` and `powershell.exe` are started by their full System32 path.
  - `install.ps1` shows the generated initial password before any later step can fail.
  - `.gitignore`: models, archives, key stores, environment files, journals and backups.
  - Tests and one comment use a neutral example relay port.
- **The gateway runs at normal priority.** Task Scheduler starts a task below normal (CPU, I/O and memory priority)
  unless the task has a priority, and the gateway's task had none. Whenever the computer was busy the whole gateway
  was starved: on 4 busy cores `/healthz` took 3.5 to 4.9 s instead of 2 ms, and the new classification endpoint did
  not answer within Goose's 5 s, so Goose fell back to its patterns. The gateway now raises what is below normal to
  normal at every start (`server.priority`, default `normal`; `inherit` leaves it) and logs it, which also covers
  tasks registered by earlier versions; `register-service.ps1` registers new tasks with priority 4. Measured after
  the fix, same load: `/healthz` in 2 to 33 ms, a classification in 0.4 to 0.7 s.
- **A second independent review, of the fixes themselves** (SECURITY-ASSESSMENT 14.5). The changes made after the
  first review had been read by nobody but their author, so they were reviewed again before release. Two of the
  fixes had introduced regressions, both corrected: an agent started in an MXC container after an AppContainer
  fallback was pointed at a classifier address it could not reach; and in the administrator's Goose profile a
  setting Goose Web had written and something later weakened was silently accepted as the administrator's own. A
  third review of that fix showed ways round a rule that only put "weaker" values back, so the rule is now simple:
  **a setting Goose Web wrote in the administrator's Goose profile stays Goose Web's.** Changed or removed in the
  file, it is put back at the next start, with the changed value saved, an audit entry, a notice and a line on the
  page. What was there before Goose Web first wrote a setting is still kept. A fourth review of that rule found
  that a value which could not be compared (a huge number) stopped the check for good, in silence; comparisons no
  longer convert, and a check that fails is recorded and shown. Also: a setting that merely equals
  Goose Web's is no longer treated as Goose Web's; the backup on take-over is written first; an interrupted apply
  no longer leaves values that belong to nobody; a WebSocket whose sign-in or rights cannot be re-checked is closed;
  refused change-password requests write one audit row per window; set-aside profile files get unique names, the
  newest five are kept and the pruning cannot be steered by the file's date or attributes; every YAML parser error
  leads to the set-aside; `taskkill` by full path. **Known and open:** one profile can keep the classification endpoint busy so that other
  profiles' requests end in `503` and Goose uses its patterns only for those calls (14.3, with measurements).
- **Command line:** `goose-web security status | on | off | rotate-tokens`; `goose-web check` shows the state.
  **API:** `GET/PUT /api/admin/goose-security`, `POST .../check`, `POST .../rotate`.
- **Fix:** `goose-web check` reported the gateway's port as free when `server.host` is a LAN address (it probed
  `127.0.0.1` only).
- **Tests:** `tests/test_goosesec.py`, `tests/test_classifyapi.py`, and `tests/test_goosesec_e2e.py`, which drives the
  real goose binary (set `GOOSE_WEB_TEST_GOOSE`; run it after every Goose upgrade).

## 1.19.2 - 2026-11-12

- **Fix: Python 3.11 support for the MXC backend.** The hard-link check before an MXC start (MX-3) used `DirEntry.is_junction()`, which exists only from Python 3.12, so on 3.11 every sandboxed member's start failed (CI, Python 3.11). It now skips junctions, symlinks and mount points by their reparse-point attribute on every Python version.

## 1.19.1 - 2026-11-12

**Security review of the MXC backend: a sturdier egress proxy, grant filter and executor launch.** FIX of the security
review 2026-11-12 (MX-1 to MX-14, SECURITY-ASSESSMENT 13.4). No database schema change, no new setting.

- **Egress proxy.** Own addresses, loopback, link-local and metadata are compared as parsed, normalised addresses
  (upper-case, uncompressed, scope-id, IPv4-mapped/compatible, NAT64, 6to4 and Teredo forms no longer slip past the
  "this machine" check) and the checked address is the one connected (MX-1). Name lookups run in the proxies' own
  4-thread pool, at most 2 per member at once (503), 5 s each, with a 30 s negative cache; names without a dot and
  `.local` names are not looked up unless they are a relay target, so a member can no longer stall sign-in, MFA and
  provisioning with slow lookups (MX-2). Site-local `fec0::/10`, 6to4, Teredo, local-use NAT64, IPv4-compatible and
  `0.0.0.0/8` addresses are refused; Azure WireServer `168.63.129.16`, `169.254.170.2` and `192.0.0.192` join the
  metadata addresses (MX-11). Malformed or over-long host names, methods and versions get 400 (MX-5, MX-12).
- **Logs.** Per member, the first 30 `sandbox.egress` decisions of a minute are logged one by one, the rest as one
  summary line with counts per destination (MX-4). Everything a member or a container controls is cleaned
  (control characters escaped, length capped) before it reaches `gateway.log`, the activity log, the audit or an
  admin's last-error text (MX-5).
- **Grants.** Paths are compared in canonical form (`\\?\`, `/`, case, trailing dots/spaces, 8.3, junctions); UNC and
  device paths are never granted; the base Python, the venv and the goose CLI folder are never writable;
  `sandbox.read_dirs` entries naming a refused folder are left out for both backends and listed by `sandbox status`
  and `check` (MX-6). Before an MXC start a bounded scan refuses to start a worker whose read/write folders hold a
  hard link to a file outside them (MX-3).
- **`sandbox.enabled`.** Only `auto` (also when not set), `true/false`, `yes/no`, `on/off`, `1/0`; any other value
  counts as on and is a configuration error, so members' agents do not start instead of running unsandboxed (MX-7).
- **Executor launch.** Every pinned file (`MXC_PIN`, today `wxc-exec.exe`) is hashed through a write-denied handle held
  until the executor runs, the version folder must hold nothing else (checked before the start and while suspended),
  and `wxc-exec` is created with the PreferSystem32Images, MicrosoftSignedOnly and NoRemoteImages mitigations;
  `--probe` goes through the same path (MX-8). A kill-on-close job that cannot be joined ends the executor and fails
  the start (MX-9). The member's proxy credential is revoked when the worker stops or crashes and the proxy closed when
  the user is deleted or no longer sandboxed (MX-10).
- **Docs.** A relay forwards everything on its port (every path, every virtual host) (MX-13); docstring/comment drift
  fixed and the unused `mxc.redacted()` removed (MX-14).

## 1.19.0 - 2026-11-12

**Members' agents run in Microsoft Execution Containers (MXC) by default.** Spec 025. No database schema change.
Needs Windows build 26100.9278 or later and the pinned executor: `upgrade.ps1` / `install.ps1` install it
(`goose-web sandbox install-mxc --if-missing`); on older Windows set `sandbox.backend: appcontainer` or
`sandbox.fallback: appcontainer` before upgrading, or members' agents will not start (fail closed).

- **MXC sandbox backend (`sandbox.backend: mxc`, the default).** Every isolated non-admin member's worker runs in an
  MXC process container built from their sandbox settings: read/write on their profile, team folder and team extra
  folders, read and run on the Goose folder and `sandbox.read_dirs`; the system folder, profiles root, other profiles,
  the native profile, Goose Web's code and drive roots are refused even when configured (junction- and 8.3-aware);
  clipboard, input injection, desktop/system-settings control and IME locked. The AppContainer backend stays
  available (`sandbox.backend: appcontainer`) and tested; its containers and grants are kept while MXC is used.
- **Per-member egress proxy.** MXC members reach the network only through their own loopback proxy in the gateway
  (per-member credential, constant-time check): public internet and, with `internet+lan`, the LAN; `sandbox.relays`
  services such as a local model proxy at their real address (provider URLs are no longer rewritten for MXC members);
  everything else on this machine refused. HTTP/HTTPS only. Every destination is audited in the activity log
  (`sandbox.egress`, host:port and decision). Limits: `sandbox.proxy_max_connections`, `sandbox.proxy_idle_seconds`.
- **Pinned, verified executor.** `goose-web sandbox install-mxc [--if-missing] [--file TGZ] [--force]` installs
  `wxc-exec.exe` 1.0.1 from `@microsoft/mxc-sdk` 1.0.1 (npm sha512 integrity, SHA-256, Microsoft Authenticode
  signature) into `<install>\vendor\mxc\` (not in git). Its SHA-256 is checked again before every launch, with the
  file locked against writes until it runs.
- **Fail closed, with diagnostics.** `wxc-exec --probe` and the Windows build are checked at gateway start, by
  `goose-web sandbox status` and `goose-web check`. When MXC cannot run, members' agents do not start ("The sandbox is
  unavailable ... Contact your administrator."); the reason is in Admin > System (new Sandbox card), gateway.log and
  the audit (`sandbox.unavailable`). Opt-in `sandbox.fallback: appcontainer` starts them in the AppContainer backend
  instead (audited `sandbox.fallback`) and moves them back to MXC when it is available again, never during a run.
  Invalid `sandbox.*` values also fail closed.
- Admin > System: Sandbox card (backend, MXC state, probe, signature, egress proxies); the Workers table shows MXC or
  AppContainer. `goose-web sandbox remove --all` also removes MXC policy files.
- Docs: ADMINISTRATION 11.6, CONFIGURATION, ARCHITECTURE, SECURITY-ASSESSMENT 13 (MXC threat model; accepted:
  HTTP/HTTPS-only egress, folder-name listing, opt-in telemetry contract), TROUBLESHOOTING 20, USER-GUIDE, README.

## 1.18.3 - 2026-11-12

**Skills load with `load` as well as `load_skill` in members' chats.** No database schema change.

- **Fix: a chat's first attempt to load a skill failed.** Agents usually call the Summon tool `load(source="<skill>")`, but Goose 1.57's Summon only knows recipes and agents, and in Code Mode `load_skill` is reachable only inside `execute_javascript`. So the first `load("<skill name>")` failed and the chat seemed to start without its skills. Goose Web now writes a bridge `config/agents/<name>.md` (same text as the skill, marked as managed) for every skill in an isolated profile, both team-provisioned skills and the member's own. Bridges are refreshed whenever the profile is provisioned, which happens before every worker start, and removed when their skill goes. Agent files the member made are never touched. Nothing is read or written through junctions or links, and hard-linked or oversized SKILL.md files are skipped. A bridge error never stops a chat from starting, and a new bridge needs no restart. Native profiles are untouched; on a native box, bridge `~/.agents/skills` yourself, for example with a nightly script.

## 1.18.2 - 2026-11-12

**Preferences are merged, never overwritten by an old tab.** No database schema change (the revision lives in the prefs JSON).

- **Fix: a browser tab opened before a preference changed elsewhere could delete or revert it.** Every preference change (theme, sidebar, a new chat's folder, a New chat pick, Settings pages) sent the tab's WHOLE copy and the server replaced the stored prefs with it, so keys added later (for example provider groups) disappeared and newer values went back. Now a tab sends only the keys it changed with the revision its copy is based on (`PATCH /api/me/prefs`); a key that changed on the server since is refused (409) instead of overwritten; only an explicit removal deletes a key. A front end before 1.18.2 that is still open (`PUT`, whole object) is merged: nothing is deleted and values the server has since replaced are ignored.
- **Live between tabs:** every save is pushed to the user's other tabs and browsers, and a reconnect re-reads the prefs, so no tab keeps an old copy.
- **Audit:** `prefs.update` records the changed preference names (never values), the tab and the revision.
- Notification settings and preferences saved at the same moment no longer lose each other.
- Docs: the prompt guard section of ADMINISTRATION is 9.10 (it was a second 9.8; references updated); the platform message and docs say "Goose Web runs on Windows only" without a version.

## 1.18.1 - 2026-11-11

**Close-out fixes.** No database schema change.

- **Fix: a team or user save no longer cuts a sandboxed member off their provider.** With `sandbox.relays`, the
  worker points the member's provider URL at its relay forwarder. Re-provisioning (any team or user save) wrote the
  real loopback URL back, so the member's next chats timed out until the worker restarted, and every save reported
  the provider as changed. Provider and extension URLs are now written with the worker's relay mapping applied: a
  save that changes nothing changes nothing.
- **Prompt guard: per-team classifier threshold.** Admin > Teams > Prompt guard > **Classifier threshold** (0.5 to
  0.99; empty = the global `guard.threshold`). Admin > Prompt guard > Test shows what a score means for each team
  with its own threshold. ADMINISTRATION 9.8 explains that ordinary security-operations wording can score high and
  how to test real prompts before switching on the input check.
- **Prompt guard: `guard remove-model` on a running gateway** takes effect at the next check (the model is unloaded
  and the guard fails open with the admin banner) instead of after a restart.
- **`goose-web gateway drain|undrain` exit codes:** 0 = done (also while a turn runs), 5 = not done. Only `status`
  exits 3 for busy. `upgrade.ps1` drains, then asks `status`.
- **Sidebar:** the sessions of one job that runs elsewhere (Goose Desktop, the goose CLI, a scheduled task) are one row
  per folder, like the Herd; its count lists the sessions.
- **Chat header:** the effort picker of a model that gets no effort from Goose is one greyed-out "Set by provider"
  entry for every such model; the provider list has New chat's order and leaves out Goose's own "Goose (Default)"
  entry unless the chat uses it.
- Neutral example names and ports in the docs and tests.

## 1.18.0 - 2026-11-11

**Provider groups and model labels.** No database schema change.

- **Settings > Models & Providers > Provider groups.** Create, rename and delete groups; tick the providers that
  belong to a group (a provider is in one group only) and give each an optional prefix. **Model display names**
  give model ids friendly names. Saved per user on the server (new `providerGroups` preference, cleaned by the
  server); members get it for their own profile without `providers_edit`.
- **Pickers.** On the New chat screen and in the chat header a group is ONE provider entry; its model list is the
  union of its providers' models labelled `<prefix>-<model name>`, sorted by prefix then model. Picking a label
  sets the real provider and model (in a chat: provider switch, then model; the history is kept). A chat on a
  member shows the group name and the label. Display names apply to ungrouped providers too.
- **Rules.** Team policy applies to the real ids first; spec 023's Chat pickers hiding works per member (a group row
  there hides all its providers; a hidden member leaves the group's list; the default provider and the chat's own
  provider are always kept, and a group holding the default provider shows it as the default). The thinking-effort
  picker is unchanged (providers whose effort is fixed by their configuration keep the note).
- Display only: Goose's configuration, recipes, schedules and Goose Desktop are not affected. The members' model
  lists come from the provider list New chat and Settings already load (remembered per user), so opening a picker
  sends no request.
- Docs: USER-GUIDE (Settings > Models & Providers, New chat, chat header), ARCHITECTURE, API.

## 1.17.0 - 2026-11-11

**Choose which providers the chat pickers offer.** No database schema change.

- **Settings > Models & Providers > Chat pickers.** One **Show in chat pickers** checkbox per configured provider
  (name and id), plus **Show all** and **Hide all except default**. Unticked providers, and their models, are left
  out of the provider picker on the New chat screen and in the chat header. Saved per user on the server (a new
  `providerVisibility` preference: the hidden ids only, so a provider set up later is shown); it follows the user
  to every browser. Members get it for their own profile; it needs no `providers_edit` permission.
- **Never hidden:** the default provider (unticking it is refused with an explanation), and the provider a chat
  already uses (its header shows it marked "(hidden in settings)").
- **Policy first:** the team's allowed providers still decide what can be listed at all; hiding is a display
  preference and blocks nothing. Admin pages (team provider pickers), the default-model picker and the Settings
  provider list are not filtered.
- **Chat header:** its provider picker now offers the same providers as New chat. Goose lists every provider it
  knows there (about 95), including ones that are not set up; those are left out (the chat's own provider always
  stays). The list is remembered from the last New chat or Settings visit, so opening a picker sends no request.
- Built so that effort-variant providers (spec 022, not part of this release) can be left out of the pickers while
  staying valid targets (`variantOf` role, `allProviders` list).
- Docs: USER-GUIDE (Settings > Models & Providers, New chat, chat header), ARCHITECTURE.

## 1.16.1 - 2026-11-11

**New chats use the highest thinking effort by default.** No database schema change.

- **Max effort by default.** Without a pick on the New chat screen, a new chat gets the highest effort the chosen
  provider and model offer: `max`, else the top of Goose's list (for example `high`). The picker says
  **Default effort (max)** (or the real top level; "highest offered" until the model has been used once). A level the
  user picks - remembered on the New chat screen, or set in the chat header - still wins.
- **Isolated profiles** are provisioned with `GOOSE_THINKING_EFFORT: max` when they have no value; a member's saved
  preference is kept.
- **Honest picker for models Goose sends no effort to.** On the OpenAI engine Goose sends `reasoning_effort` only for
  OpenAI reasoning models and xAI Grok, so GLM, DeepSeek and similar models behind an OpenAI-compatible gateway never
  received the picker's value. The New chat picker now shows "Effort set by the provider configuration, not per chat"
  for them (the chat header's effort picker says it in its tooltip). The gateway adds each custom provider's engine
  (`gwEngine`) to `providers/list` replies for this. CONFIGURATION ("Thinking effort") shows how to give such a model
  a fixed effort with per-model `request_params` in the custom provider file.
- Docs: USER-GUIDE (New chat options), CONFIGURATION (Thinking effort), ADMINISTRATION 11.8.

## 1.16.0 - 2026-11-11

**An upgrade no longer interrupts running chats, and administrators see what Goose Desktop, the CLI and scheduled
jobs are running.** No database schema change.

- **Upgrades and deploys wait until nothing runs (fix).** The busy check of `scripts\upgrade.ps1` sampled the workers'
  CPU for 5 s; a turn waiting for a long tool call or a sub-agent uses no CPU, so it counted as idle and the restart
  ended it (seen on 2026-11-11: two chats killed, one inside a 30-minute tool call). The gateway now answers the
  question itself: `goose-web gateway status` lists every running turn in every worker (prompts in flight, long tool
  calls and sub-agents included, pending permission requests and questions, direct tool calls, prompts being checked,
  jobs of Goose's scheduler running inside a gateway worker); exit 3 = busy. `goose-web gateway drain` makes the
  gateway refuse new prompts for a moment (`-32010`; the text goes back into the message box) and tells every tab
  *Goose Web restarts for an update in a moment*, so no turn starts between the last check and the restart.
  `upgrade.ps1` checks before it changes anything, drains and checks again right before the restart, and waits instead
  of refusing with `-WaitHours`. Local control channel in `<system_dir>\run\`, no port, no credential; a gateway older
  than 1.16 is judged by its herd marks.
- **"Interrupted" is visible.** A chat a restart ended was marked *error* since 1.15, but the reason was not shown;
  the Herd card, the sidebar tooltip and the transcript now say *Interrupted: Goose Web restarted while this chat was
  running*.
- **Working elsewhere (spec 020, administrators).** Sessions of the native profile that Goose Desktop, the goose CLI or
  a scheduled job (Goose's scheduler, or a Windows task running `goose run`) is running appear in a *Working
  elsewhere* group in the sidebar and the Herd, with a counter. Many short sessions of one job are one entry (count +
  newest). Opening one is read-only: no message box, no Stop or steering; prompts and edits into it are refused
  (`-32011`) until it has finished. The native `sessions.db` is read with a read-only connection, only when it
  changed, only while an administrator has Goose Web open; tabs get names, ids and times only. Members never see it.
  New `elsewhere.*` settings (CONFIGURATION).
- **Done includes chats that finished elsewhere.** A session that finished in Goose Desktop, the goose CLI or a
  scheduled job joins the Herd's Done column and the done counter (one entry per job, with a count) and stays there
  until it is opened in Goose Web, cleared, or *Mark all read* is used; kept in the database across refreshes,
  devices and restarts; runs that finished while Goose Web was closed are caught up at the next visit.

## 1.15.1 - 2026-11-11

**Security release.** A review of everything changed since the 2026-11-09 assessment (1.12.0 - 1.15.0) found 33
issues; all code findings are fixed (SECURITY-ASSESSMENT 12). Upgrade if you use the prompt guard, have members, or
let administrators view members' chats. No database schema change.

- **Prompt guard could be switched off by the agent (SA-1, High).** The agent runs as its profile and could write an
  *always allow* entry into its own `permission.yaml`; after the next worker start Goose stopped asking and the guard
  never saw that tool. Now every worker start provisions an isolated profile again (team policy, extensions, mode,
  provider, *always allow*), a built-in rule refuses tool arguments that name the profile's config files, and a tool
  call that runs without a permission request in a guarded profile cancels the run (`guard.bypass`; the member's
  worker restarts with clean settings).
- **One tool call or prompt could freeze the whole gateway (SA-2, High).** Rule matching ran on the event loop and the
  shipped *Destructive shell* patterns backtracked quadratically (60 KB froze every user for 6 s; 200 KB for minutes).
  Rules now run in two child processes with a deadline (`guard.rules_timeout_ms`, slower = blocked), the shipped
  patterns are bounded, admin regexes with nested repeats are refused, and the Test box uses the same path.
- **Classifier gaps (SA-3, SA-4).** A guarded prompt longer than `guard.max_input_chars` (16,000) is refused before any
  work (a 16 MB prompt used to stall the gateway 18 s and was never classified); every window of a text is scored
  (the middle used to be skipped); text too long to score is never auto-approved.
- **Rule sets hardened (SA-5)** against 17 evasions (flag order, quotes, PowerShell prefixes, `rd /s`, .NET deletes,
  `+branch`/`:branch` pushes, encoded PowerShell, `summaryindex`, `dump`, `dbxquery` writes, `fit into`, Splunk REST from
  a shell, more tool names); unedited shipped sets are upgraded automatically. They remain best-effort deny lists.
- **Guard odds and ends (SA-6..SA-10):** system prompts, saved prompts, recipes, imported chats and MCP Apps tool calls
  of guarded users are checked; trusted extensions are trusted by their configuration, not their name; the guard fails
  closed when its settings cannot be read; members no longer see rule ids; 10 blocks in 10 minutes pause a user's
  guarded requests (`guard.burst`); `guard.unavailable` names the user and chat.
- **An administrator viewing a member's chat sent the member's queued messages as the administrator (SC-1, SC-6).**
  Only the owner's tab sends its own queued messages automatically (enforced by the gateway); any text typed into a
  member's chat also passes the member's prompt guard; takes and removals by others are audited; queue rows show who
  queued them.
- **Queue limits (SC-2, SC-4, SC-9).** One member could stall every user for ~9 s per queue change and store 36 GB.
  Now 32 MB of queued messages per profile, 20 chats with a queue, 10 pending steers; queue state is written in the
  background; tabs and reconnects get queue rows, not message content.
- **Deleted, disabled or signed-out users (SC-3).** Their open sockets are closed at once (others re-checked every 30 s),
  a deleted user's state never writes again, and a new account with the same name starts clean.
- **Plugins in shared folders (SD-2, SD-3, SD-5, SD-6).** No member can start a chat in the team folder (or the team's
  extra folders) while it holds Goose plugins, with or without `allow_shell`; administrators must confirm the plugin
  list; project skills/agents only in the member's own workspace; chat folders are canonicalised; `AGENTS.md::$...`
  names are refused.
- **Model install (SB-1..SB-5, SB-9).** The model folder inherits its parent's permissions again (a `-RunAs` service
  account could not read it on Python 3.12.4+; `--if-missing` repairs it, `check` reports it); a wrong `guard.model_dir`
  can no longer replace or delete other folders; every redirect must be https on GitHub's download hosts; files are
  hashed at load and by `--if-missing`; ONNX Runtime telemetry is off; a failed swap restores the old model.
- **Drafts and residue (SC-5, SC-7).** Drafts are kept per user and profile, for 7 days, and cleared when the sign-in
  expires; SQLite `secure_delete` is on; queued messages expire after 7 days; state of chats deleted elsewhere is
  pruned.
- Config: `guard.max_windows` 8 -> 48, `guard.timeout_ms` 3000 -> 10000, new `guard.max_input_chars` (16000) and
  `guard.rules_timeout_ms` (1500). Service worker cache `gw-shell-v22`. Tests: `tests/test_security_review.py`.

## 1.15.0 - 2026-11-10

A steer is never lost silently (bug steer-lost-on-slow-turn), and your live state survives a refresh, another
device and a restart (spec 019).

- **Why steers were lost.** Goose accepts a steer at once but the agent reads it only at its next step (after the
  model's current reply or tool call). In a long chat the first reply can take minutes; pressing Stop before then made
  Goose drop the steer without a word, while the page showed it as sent. Reproduced with a provider whose first reply
  takes 75 s (Goose 1.57.0; the same code in 1.50.0).
- **Steer tracking in the gateway.** The hub follows each steer until its user message appears in the run
  (*delivered*); if the run ends first (Stop, error, end, worker restart) the steer goes back to the top of the chat's
  queue, **held**, with a notice in the transcript and a toast. The steer bubble shows *waiting for the agent's next
  step*, *delivered* or *not delivered - back in your queue*. Fixed: a delivered steer showed its text twice; a
  steer's chunk could take over the bubble of the prompt before it.
- **Steers are audited** as `chat.steer` (length and attachments, never the text) and go through the **prompt guard**
  like prompts (they were not checked before).
- **Stop while disconnected** now says it was not sent (it used to do nothing).
- **The queue lives in the gateway** (`_gw/queue`, `_gw/queue_update`): it survives a refresh, shows on all your
  devices, is sent once even with several tabs open (a tab claims an item before sending), and is kept across a
  restart (`chat_state` table, schema version 6). Queued items gain **Edit** (back into the message box). Held items
  (returned steers, items kept across a restart) are only sent by your click.
- **Per-user snapshot on connect.** `_gw/hello` also returns the queues and pending steers. The *done* / *error*
  markers ("done" counter, green dots) are kept in the database until you open the chat, so a Goose Web restart no
  longer resets them; a chat that was running when Goose Web restarted shows *Error: Interrupted*.
- **Drafts** (unsent text in a chat's message box) are kept in the browser per chat and cleared at sign-out.
- Docs: USER-GUIDE (While Goose is running, Herd statuses, FAQ), TROUBLESHOOTING 19, ARCHITECTURE (hub steers and
  queue, `_gw` methods, `chat_state`), ADMINISTRATION (audit list). Service worker cache `gw-shell-v21`.

## 1.14.2 - 2026-11-10

The Prompt Guard model is installed automatically (spec 018).

- **Model package published and pinned.** The Llama Prompt Guard 2 22M package (ONNX, int8 word embeddings, Meta's
  revision `11614a15`, every source file checked against Meta's release) is the asset of the dedicated GitHub release
  `prompt-guard-2-22m-onnx-1` (independent of app versions, so the address stays the same). `MODEL_PIN` in
  `goose_web/guardmodel.py` pins its URL, SHA-256 (`76d04f90...eab3`) and size (116,747,849 bytes). Fresh installs
  (`install.ps1`), upgrades (`upgrade.ps1`) and `goose-web guard install-model [--if-missing]` now download and verify
  it with no manual step; a valid installed model is left alone; a failure stays a warning (the guard fails open).
- **Download:** HTTPS only (a redirect to http is refused), the standard proxy variables (`HTTPS_PROXY`, `NO_PROXY`),
  60 s read timeout, three attempts on network/server errors, progress messages, stopped at the pinned size, then the
  SHA-256 and every file in `export.json` are checked. Offline: `goose-web guard install-model --file <zip>` (the
  pinned SHA-256 applies; `--sha256` only for a package of your own).
- `goose-web guard status` and `goose-web check` show the package source; Admin > Prompt guard shows it and the
  offline command. Removed the "official weights are gated, nothing pinned" messages.
- Tests: the pinned download path with mocked HTTP (redirect, progress, no second download, tampered or oversized
  download refused, retries, proxy environment, offline file); no test reaches the network (`tests/conftest.py`).
- Docs: ADMINISTRATION 9.8 (where the model comes from, offline install, licence), README, CONFIGURATION,
  TROUBLESHOOTING 18, THIRD-PARTY-NOTICES.md. Service worker cache `gw-shell-v20`.

## 1.14.1 - 2026-11-10

Prompt guard, verified with the real Llama Prompt Guard 2 22M model (spec 018).

- **`scripts/export-prompt-guard.py`:** `--source meta | mirror | dir` - besides Meta's gated repository (HF_TOKEN),
  the ungated byte-identical copy at a pinned revision or a local folder. Every file's size and SHA-256 is checked
  against Meta's release (pinned in the script, with their provenance) before it is used.
- **Export fix - tokenisation in the validation.** Prompt Guard 2's tokenizer removes whitespace on purpose (resistance
  to "i g n o r e" style attacks); transformers 5 rebuilds a standard DeBERTa tokenizer without that step, so the
  script's PyTorch reference saw other tokens than the gateway. The validation now feeds both models exactly what
  the gateway feeds (the package's tokenizer.json). The gateway itself was always right.
- **Export default `--quantize embeddings`:** only the word embeddings are int8, the encoder stays fp32 (package
  about 117 MB). Full int8 changed the real model's verdicts (score differences up to 0.55-0.96 on 191 test texts);
  this keeps them (max 0.09, mean 0.004).
- **Classifier:** windows of different lengths are scored without padding (the full ones together, the shorter last
  one alone): a text just over one window is about 1.5x faster.
- Docs: ADMINISTRATION 9.8 - building the package from the mirror, real N100 timings and what the classifier
  catches and misses. No package is pinned yet (distribution is being decided).

## 1.14.0 - 2026-11-10

- **Prompt guard (spec 018), off for every team until an administrator turns it on.** Admin > Teams & policy >
  Experience > *Prompt guard* and the new **Admin > Prompt guard** page:
  - **Rule sets** stored in the database and edited in the UI (tool glob, arguments, pipeline / regex / words match,
    applies to tool arguments and/or prompts, message); shipped defaults *Splunk read-only* and *Destructive shell*,
    resettable; a Test box (dry run).
  - **Classifier:** Meta's Llama Prompt Guard 2 22M on ONNX Runtime, CPU only, loaded on first use, windows of 128
    tokens, cached, nothing at run time over the network. Built with Llama.
  - **Enforcement:** what guarded users type (block, as an error or silently) and the arguments of tool calls Goose
    asks permission for (the gateway answers *deny once*; tool results are never inspected). Guarded teams use
    Approve (no Auto / Smart approve, no *always allow*); **guarded auto** lets the gateway approve calls that pass.
    Administrators: their own guard; Auto bypasses, Approve is guarded, Smart approve is refused while it is on.
  - **Fail open** with `guard.unavailable` audit and an admin banner; `guard.blocked` audit (and activity.jsonl)
    without content.
  - `goose-web guard status | install-model | remove-model`, a `check` line, `install.ps1` / `upgrade.ps1` install the
    model when a package is pinned (SHA-256 verified). The official weights are gated on Hugging Face, so 1.14.0 pins
    no package yet: `scripts/export-prompt-guard.py` builds it once from an account that accepted the Llama 4
    Community License (ADMINISTRATION 9.8).
- New dependencies (hash-locked): onnxruntime, tokenizers, numpy (< 2.5, for Python 3.11). Database schema 5
  (`guard_rulesets`). Service worker cache `gw-shell-v19`. THIRD-PARTY-NOTICES.md.
- Tests: a TestClient test now uses the httpx flavour Starlette picks (httpx2 when installed).

## 1.13.1 - 2026-11-10

**Security fix - upgrade if you have non-admin users.**

- **Goose plugins in a chat folder (NEW-36, High).** Goose 1.50-1.57 loads every folder under
  `<chat folder>\.agents\plugins` as an enabled plugin when a chat starts and runs its MCP servers (commands), with
  no setting to turn that off. A member with `allow_shell` off could upload such a folder with the file browser
  (workspace or team folder) and run commands in their sandbox, or in the worker of anyone who opened a chat there.
  Now non-admins cannot create or upload into a `.agents` folder (`403 agents_folder_refused`; case, trailing
  dots, NTFS stream and 8.3 short names included), and a member without `allow_shell` cannot start a chat in a
  folder whose `.agents\plugins` holds a plugin. Admins and the native profile are unchanged (SECURITY-ASSESSMENT
  10, ADMINISTRATION 9.7, TROUBLESHOOTING).

- **Docs: forwarding logs to Splunk or another SIEM** (ADMINISTRATION 18.1): which files in
  `<system_dir>\logs` to monitor (`activity.jsonl*` = security feed with every audit event, `gateway.log*`,
  `worker-*.log`), which not to (Goose's own per-profile logs hold conversation content), inputs.conf and
  props.conf examples, time zones, rotation and the disk budget, and the read grant a Splunk UF 9.1+ running as
  `NT SERVICE\SplunkForwarder` needs. TROUBLESHOOTING has a row for a forwarder that reads nothing.

## 1.13.0 - 2026-11-09

- **Windows only for now.** Linux, macOS and Docker are no longer shipped or supported: Goose Web has no per-user
  sandbox there yet, so team members' agents would share the gateway's OS account with access to every profile.
  `scripts/install.sh` and `docker/` are removed, CI runs on Windows only, and `goose-web serve` refuses to start on
  other systems (`goose-web check` reports it). Support may return once Linux and macOS have a sandbox like the
  Windows AppContainer one (ADMINISTRATION 2). Releases up to 1.12.0 in the git history still contain those files
  but are unsupported.

## 1.12.0 - 2026-11-09

**Security release - upgrade if you have non-admin users.** An independent adversarial assessment of 1.11.0 found one
Critical and eight High issues; all are fixed (SECURITY-ASSESSMENT 9). Most important: a member with every permission
off could run commands through a recipe deeplink at chat creation (B-1), and the model could switch the disabled
shell extension back on through `extensionmanager` (B-2).

- **Agent firewall:** recipes (deeplink, id, schedules, imports, sub-recipes) are resolved and checked by the gateway;
  members' `_meta` is allow-listed; `developer`, `computercontroller`, `code_execution`, `orchestrator`, `summon` and
  `scheduler` are pinned off without `allow_shell` (members without it lose sub-agents and schedules) and
  `extensionmanager` needs `extensions_edit` + `allow_shell`; runtime extension starts and delegations are audited.
- **Sandbox and relays:** allow-listed worker environment (no more inherited API keys), unguessable relay pipes that
  cannot be squatted, per-user container names that cannot collide, one kill-on-close job per worker, provisioning
  records moved out of the user's profile, dangerous team folders refused.
- **Sign-in:** request bodies capped while streaming; lockouts no longer a denial-of-service or user-name oracle;
  OIDC tied to the browser, no account binding by user name, `stripDomain` default off, two-factor asked after
  OIDC; "Require two-factor for administrators" is enforced (enrolment screen); logout needs the CSRF token.
- **TLS:** the local CA is name-constrained to this machine (**clients must import the new CA once**: a 1.11 CA is
  replaced at the first start), keys are owner-only, and the file browser can no longer open `<system_dir>`.
- **Install:** `install.ps1` / `upgrade.ps1` lock the install folder down (it was writable by every local user);
  `goose-web check` reports it; `goose-web sandbox remove --all`; uninstall removes the containers. A missing
  `--config` / `GOOSE_WEB_CONFIG` file is now an error.
- **Front end:** model output can no longer style itself as app dialogs; "Copy code" copies what you see; app tool
  calls and resource reads always ask first; the login page shows only known error texts; sign-out clears local data.
- **Admin > Teams:** allowed providers and models are picked from lists of what your Goose knows (with model context
  sizes, All/None per provider), and the default provider and model are drop-downs.

## 1.11.0 - 2026-11-09

- **Built-in HTTPS:** Goose Web creates its own local certificate authority and a server certificate for every name
  and address of the machine (localhost, 127.0.0.1, ::1, host name, FQDN, IP addresses, bind address, public URL,
  allowed hosts, `server.tls_names`), renews it automatically (30 days before expiry, or when a new name/address
  appears) and loads it without a restart. **Admin > System > HTTPS** switches between the built-in certificate, your
  own certificate files, and off (TLS at a reverse proxy); `goose-web tls status|renew|export-ca|trust`;
  `install.ps1 -Tls`, `-TrustCert`. **Upgrade note:** the default `server.tls: auto` turns HTTPS on for installs
  without `server.public_url`: `http://` URLs, bookmarks and proxies pointing at `http://` must change, or set
  `server.tls: off` before upgrading (ADMINISTRATION 6.3).
- **User activity log:** who did what, when and from where - every audit event plus opening, starting, prompting
  (length only, never the text), stopping and forking chats, mode changes and browser connections - in the audit
  log and in `<system_dir>/logs/activity.jsonl` (JSON lines for log shippers).
- **Log budget:** all logs (gateway, activity, workers, the isolated profiles' Goose logs) stay under 0.5 % of the
  disk volume (`logs.max_disk_percent`); the oldest unused files are deleted, a long-running worker's log is rotated
  in place, and the audit table is capped (`logs.audit_days`, `logs.audit_max_rows`). Admin > System shows usage.
- New dependency: `cryptography` (hash-locked).

## 1.10.1 - 2026-11-08

- **Every Goose release from 1.50.0 to 1.57.0 tested end to end** (administrator on `goose serve`, sandboxed member on
  `goose acp` with a relay). Goose Web now adapts per feature at the version that introduced it instead of treating
  everything before 1.57 like 1.50: scoped tool calls and the tool-shim option 1.51, live voice 1.52, import without
  `source` 1.54, saved per-chat system prompt and `GOOSE_AUTO_COMPACT_TOKEN_LIMIT` 1.55 (ADMINISTRATION 11.7).
  `goose-web check` lists what a version lacks.
- **Fix:** the chat's System prompt dialog failed with "Invalid params" in *Append* mode on every Goose version (Goose
  needs a key for appended prompts). Appended prompts now use the key `goose-web`; the gateway re-applies both the
  appended and the replaced prompt after a worker restart on Goose before 1.55.

## 1.10.0 - 2026-11-08

- **Goose 1.50 support:** Goose Web now works with Goose 1.50 and later (tested with 1.50.1 and 1.57.0). It reads the
  worker's Goose version and adapts: direct tool calls are checked against the named extension (Goose 1.50 ignores
  it - checked on every version now), live voice and the tool-shim option are hidden or refused, chat import sends
  the `source` 1.50 needs, and a per-chat system prompt is re-applied when the chat is reopened (1.50 does not save
  it). `goose-web check` and `install.ps1` report the Goose version (ADMINISTRATION 11.7).
- **Refresh extensions:** chats keep the extension definitions they were created with. Goose Web marks extensions
  whose definition changed since as **outdated** and offers **Refresh extensions** (chat menu, Session extensions,
  and a notice when such a chat opens): it removes and re-adds them through Goose with the current definition.
- **Longer visible history:** a chat now shows the last 300 messages and tool steps (was 80; Settings > Preferences >
  Chat > Messages shown in a chat: 100, 300, 1000 or All) and loads earlier ones automatically when you scroll to the
  top. The old limit looked like early compaction in tool-heavy chats.
- **Relays for sandboxed users:** `sandbox.relays: ["127.0.0.1:4000"]` lets sandboxed agents use a local service such
  as a model proxy, through a forwarder in the user's own container and a named pipe only that container can open;
  the user's provider URLs are pointed at the forwarder and restored when no longer needed. The rest of loopback stays
  closed (ADMINISTRATION 11.6, SECURITY-ASSESSMENT 8.3).

## 1.9.0 - 2026-11-08

- **Guided setup** (`scripts\install.ps1`): asks for the Goose program folder, the first administrator's Goose
  appdata (existing - with a chat count - or fresh), a separate chat-sessions folder (linked in), the administrator's
  user name, Goose Web's data folder, the Windows account that runs the gateway, and the sandbox; summary before any
  change; every answer also a parameter for `-NonInteractive`. The Desktop app's `Goose.exe` is never mistaken for
  the CLI.
- **Service account:** `-RunAs DOMAIN\svc` or a gMSA (`DOMAIN\name$`) registers a start-at-boot task (password in a
  secure prompt, none for a gMSA) and grants the account the folders it needs. `register-service.ps1 -Mode Service`,
  `-DryRun`. `upgrade.ps1` asks for elevation once if restarting such a task needs it.
- **Sandbox on by default on Windows:** `sandbox.enabled` defaults to `auto` (on for Windows, off elsewhere). Upgrading
  turns it on for existing Windows installs: non-admin users' agents are then confined to their profile, team folder
  and the team's extra folders, and cannot reach services on 127.0.0.1 (for example a local model proxy). Set
  `sandbox.enabled: false` to keep the old behaviour.

## 1.8.0 - 2026-11-08

- **Sandbox (Windows):** `sandbox.enabled` runs every isolated non-admin user's agent in its own Windows AppContainer.
  The operating system then limits it to the user's profile, the team folder and the team's extra (approved) folders;
  loopback stays closed. The worker is `goose acp`, connected over its stdin/stdout - no port, no loopback exemption,
  no administrator rights. Grants follow team and folder changes and are revoked when the user is removed.
  `goose-web sandbox status|remove`, Admin > System shows sandboxed workers (ADMINISTRATION 11.6,
  SECURITY-ASSESSMENT 8.2).

## 1.7.0 - 2026-11-08

**Security fix - upgrade if you have non-admin users.** Per-session MCP servers (`mcpServers`) on `session/load`,
`session/fork` and `session/resume` were not checked against the `allow_shell` permission (only `session/new` was).
Goose activates them for the session, and a command (stdio) server runs as the gateway's OS account
(SECURITY-ASSESSMENT 8.1, NEW-30, High). Also: `conversation/truncate` refuses non-integer times (NEW-31) and is
audited; `upgrade.ps1 -Ref` is validated (NEW-32) and only the newest 10 upgrade backups are kept.

- **Managed native hints:** `goose-web native-hints enable <admin> --team Admins --adopt` lets Goose Web write the
  native admin's composed hints (personal + assigned + team documents) into the native `.goosehints`, which Goose
  Desktop, the CLI and schedules load too (ADMINISTRATION 10.1, 11.4).
- Docs: your own admin account (native vs isolated, moving from Desktop to the browser), Goose 1.57 settings for long
  chats and slow extensions (ADMINISTRATION 11.5), CLI reference.

## 1.6.0 - 2026-11-08

- **Edit a sent message** (pencil on your message): Rerun here (removes it and everything after it, then sends the
  edited text in the same chat) or Branch (a new chat from that point); like Goose Desktop.
- **`scripts\upgrade.ps1`**: one-command upgrade that keeps every setting (backup first, refuses while an agent runs,
  `goose-web check` before the restart, healthz after; `-Ref`, `-NoGit`, `-Detached`).
- **Custom Goose folders:** `install.ps1 -GooseBinary`, `-GooseAppData`/`GOOSE_PATH_ROOT`; `goose-web native-root`
  moves the native profile later; `check` shows the autostart task. Auto-detection no longer includes a
  developer-specific path: set `goose.binary` if goose is not in a standard location.

## 1.5.1 - 2026-11-08

- Retry/add/remove of an extension in a chat now updates the start-up status that reconnecting tabs are shown
  (before, an extension started later still showed "failed" after a reload).

Older versions: see the commit history.
