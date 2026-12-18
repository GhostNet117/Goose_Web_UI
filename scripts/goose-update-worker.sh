#!/bin/bash
# Goose binary update worker (Linux, spec 049) - the fixed, root-owned command behind the Goose half of
# Admin > Settings > Updates.
#
# WHY THIS EXISTS: the goose binary usually lives in a root-owned folder (/usr/local/bin/goose), which the
# gateway's unprivileged service account cannot write. The gateway writes the request file
# <system_dir>/update/goose-request.json (VERSION and LOG - key=value lines, never a command, never a path, a URL
# or a hash) and the fixed .path unit goose-web-goose-update.path starts the oneshot goose-web-goose-update.service,
# which runs this script as root.
#
# EVERYTHING THAT MATTERS IS PINNED HERE, in the root-owned unit (scripts/install.sh writes it):
#   GOOSE_UPDATE_BINARY   the one file this worker may replace (absolute path ending in /goose)
#   GOOSE_UPDATE_REPO     owner/name of the GitHub repository releases come from (default block/goose)
# A request the goose account could forge can therefore only ask root to install the newest official release of
# the pinned repository at the pinned path - the worker itself asks GitHub for that release, downloads this
# machine's asset (goose-<arch>-unknown-linux-gnu.tar.gz), checks its size and SHA-256 against the release's own
# `digest`, extracts its single plain `goose` file, runs it to see the requested version, and renames it over the
# pinned binary as root:root 0755.
#
# Installed by scripts/install.sh as /usr/local/lib/goose-web/goose-update-worker.sh (root:root, 0755).
# Environment (set in goose-web-goose-update.service by install.sh; overridable for tests):
#   GOOSE_WEB_CONFIG        the config.yaml (default /var/lib/goose-web/profiles/_system/config.yaml)
#   GOOSE_WEB_REQUEST_FILE  the request file (default: <system dir>/update/goose-request.json)
#   GOOSE_UPDATE_BINARY     the binary this worker replaces (default /usr/local/bin/goose)
#   GOOSE_UPDATE_REPO       owner/name the release comes from (default block/goose)
set -u
umask 022

CONFIG="${GOOSE_WEB_CONFIG:-/var/lib/goose-web/profiles/_system/config.yaml}"
SYSTEM_DIR="$(dirname -- "$CONFIG")"
REQ="${GOOSE_WEB_REQUEST_FILE:-$SYSTEM_DIR/update/goose-request.json}"
BINARY="${GOOSE_UPDATE_BINARY:-/usr/local/bin/goose}"
REPO="${GOOSE_UPDATE_REPO:-block/goose}"
LOG_DIR=""      # <system>/logs (checked once to be a real folder, not a link; publish_log binds to it by fd)
LOG_FILE=""     # the log's base name inside LOG_DIR (validated: goose-update-<safe>.log, no '/', no '..')
LOG_BASE=""     # private root-only copy of the lines (under $TMP); published to LOG_DIR/LOG_FILE
TMP=""

log() { printf 'goose-update-worker: %s\n' "$*" >&2; }
publish_log() {   # write our lines into LOG_DIR/LOG_FILE without ever following or overwriting anything there
    # Review round 2 (low): the folder belongs to the goose account, so checking it once by name and then using
    # "$LOG_DIR/$BASE" is a symlink race (the folder can be swapped for a link while curl runs). Bind the publish to
    # ONE directory handle opened with O_DIRECTORY|O_NOFOLLOW and do the unlink + O_CREAT|O_EXCL|O_NOFOLLOW create
    # with dir_fd against that handle: a swapped folder entry makes the open fail, never redirect root elsewhere.
    # Review round 3 (low): O_NOFOLLOW guards the last component only - an ancestor the service account owns
    # (profiles, _system) could be renamed and symlinked. Walk from / with O_NOFOLLOW|O_DIRECTORY on EVERY
    # component, so any symlinked (or swapped) ancestor makes the open fail and nothing is written.
    [ -n "$LOG_DIR" ] && [ -n "$LOG_FILE" ] && [ -n "$LOG_BASE" ] && [ -f "$LOG_BASE" ] || return 0
    python3 - "$LOG_DIR" "$LOG_FILE" "$LOG_BASE" 2>/dev/null <<'PY' || true
import errno, os, sys
d, name, src = sys.argv[1], sys.argv[2], sys.argv[3]
parts = [p for p in d.split("/") if p]
if d.startswith("/") and ".." not in parts and parts:
    try:
        dfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        for part in parts:
            nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
    except OSError:
        sys.exit(0)                  # a component is a link, missing or swapped: write nothing
else:
    sys.exit(0)
try:
    try:
        os.unlink(name, dir_fd=dfd)  # removes a file OR a symlink entry itself, never its target
    except OSError as e:
        if e.errno not in (errno.ENOENT, errno.EISDIR):
            sys.exit(0)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(name, flags, 0o644, dir_fd=dfd)
    except OSError:
        sys.exit(0)                  # an entry was re-created in between: do not touch it
    try:
        with open(src, "rb") as f:
            data = f.read()
        os.write(fd, data)
    finally:
        os.close(fd)
finally:
    os.close(dfd)
PY
}
say() {   # one log line "[HH:MM:SS] ..." into the log file (when known) and stderr
    local line
    line="[$(date +%H:%M:%S)] $*"
    if [ -n "$LOG_BASE" ]; then printf '%s\n' "$line" >> "$LOG_BASE" 2>/dev/null || true; fi
    publish_log
    printf '%s\n' "$line" >&2
}
fail() {
    say "FAILED: $*"
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

# The request is taken away FIRST so the .path unit re-arms for the next update, whatever this one does.
if [ ! -f "$REQ" ]; then
    log "no request file at $REQ; nothing to do"
    exit 0
fi
BODY="$(cat -- "$REQ" 2>/dev/null)" || { log "cannot read $REQ"; rm -f -- "$REQ" 2>/dev/null; exit 0; }
rm -f -- "$REQ" 2>/dev/null || log "could not remove $REQ (the next request needs it gone)"

VERSION="" LOGF=""
while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
        VERSION=*) VERSION="${line#VERSION=}" ;;
        LOG=*)     LOGF="${line#LOG=}" ;;
        ''|'#'*)   ;;
        *)         log "ignoring an unknown line in the request file" ;;
    esac
done <<< "$BODY"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/goose-update.XXXXXX" 2>/dev/null)" || { log "mktemp failed"; exit 1; }
chmod 0700 -- "$TMP" 2>/dev/null || true
LOG_BASE="$TMP/worker.log"
: > "$LOG_BASE" 2>/dev/null || LOG_BASE=""
cleanup() { if [ -n "${TMP:-}" ] && [ -d "${TMP:-}" ]; then rm -rf -- "$TMP" 2>/dev/null || true; fi; }
trap cleanup EXIT

# --- the log file: a plain base name (never a path) directly inside <system>/logs ----------------------------
# The request may name this machine's log only by BASE NAME (goose-update-<something>.log): no '/', no '..'. The
# folder is fixed here (<system>/logs) and publish_log binds to it by a no-follow directory handle (review round 2).
if [ -d "$SYSTEM_DIR/logs" ] && [ ! -L "$SYSTEM_DIR/logs" ]; then
    BASE="$(basename -- "$LOGF" 2>/dev/null || true)"
    if [[ "$BASE" =~ ^goose-update-[A-Za-z0-9][A-Za-z0-9._-]*\.log$ ]] && [[ "$BASE" != *".."* ]]; then :; else
        BASE="goose-update-worker-$(date +%Y%m%d-%H%M%S).log"
    fi
    LOG_DIR="$SYSTEM_DIR/logs"
    LOG_FILE="$BASE"
fi

# --- validation ----------------------------------------------------------------------------------------------
if [[ "$VERSION" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then :; else fail "invalid VERSION in the request"; fi
if ! [[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then fail "GOOSE_UPDATE_REPO is not owner/name"; fi
if [[ "$BINARY" =~ ^/[A-Za-z0-9._/@+-]+$ ]] && [[ "$BINARY" != *".."* ]] && [ "$(basename -- "$BINARY")" = "goose" ]; then :; else
    fail "GOOSE_UPDATE_BINARY must be an absolute path ending in /goose"
fi
BIN_DIR="$(dirname -- "$BINARY")"
if [ ! -d "$BIN_DIR" ]; then fail "the binary's folder $BIN_DIR does not exist"; fi
for tool in curl tar sha256sum python3; do
    have "$tool" || fail "$tool is not installed (needed to download and verify the release)"
done
case "$(uname -m)" in
    x86_64|amd64)  ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)             fail "no Linux build is published for this processor ($(uname -m))" ;;
esac
ASSET="goose-${ARCH}-unknown-linux-gnu.tar.gz"

say "Checking GitHub for goose $VERSION ($ASSET in $REPO)"
# -L follows the 301 a renamed repository gives (block/goose -> aaif-goose/goose); --proto-redir keeps it on https.
if ! curl -fsSL --max-time 60 --proto '=https' --proto-redir '=https' -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$REPO/releases/latest" -o "$TMP/release.json" 2>/dev/null; then
    fail "GitHub could not be asked for the newest release of $REPO"
fi
# One line per field from the release JSON, found by exact asset name: version<TAB>url<TAB>digest<TAB>size
FIELDS="$(python3 - "$TMP/release.json" "$ASSET" <<'PY' 2>/dev/null
import json, sys
try:
    j = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(2)
want = sys.argv[2]
tag = str(j.get("tag_name") or "")
a = next((x for x in (j.get("assets") or []) if isinstance(x, dict) and x.get("name") == want), None)
if not a:
    sys.exit(3)
dg = str(a.get("digest") or "")
if not dg.lower().startswith("sha256:"):
    sys.exit(4)
url = str(a.get("browser_download_url") or "")
if not url.startswith("https://github.com/") or not url.endswith("/" + want):
    sys.exit(5)
print("\t".join([tag, url, dg[7:].lower(), str(int(a.get("size") or 0))]))
PY
)" || FIELDS=""
if [ -z "$FIELDS" ]; then fail "the newest release of $REPO has no $ASSET with a SHA-256 digest"; fi
TAG="$(printf '%s' "$FIELDS" | cut -f1)"
URL="$(printf '%s' "$FIELDS" | cut -f2)"
DIGEST="$(printf '%s' "$FIELDS" | cut -f3)"
SIZE="$(printf '%s' "$FIELDS" | cut -f4)"
if [ "$TAG" != "v$VERSION" ]; then fail "the newest release of $REPO is $TAG, not v$VERSION (check for updates again)"; fi
if ! [[ "$DIGEST" =~ ^[0-9a-f]{64}$ ]]; then fail "the release asset has no valid SHA-256 digest"; fi
if ! [[ "$SIZE" =~ ^[0-9]+$ ]] || [ "$SIZE" -le 1000 ] || [ "$SIZE" -gt 1500000000 ]; then fail "the release asset has an odd size ($SIZE)"; fi

say "Downloading $ASSET ($SIZE bytes)"
if ! curl -fsSL --max-time 900 --proto '=https' --proto-redir '=https' -o "$TMP/$ASSET" "$URL" 2>/dev/null; then
    fail "the download of $ASSET failed"
fi
GOT_SIZE="$(stat -c '%s' -- "$TMP/$ASSET" 2>/dev/null)" || GOT_SIZE=""
if [ "$GOT_SIZE" != "$SIZE" ]; then fail "downloaded $ASSET is $GOT_SIZE bytes, the release says $SIZE"; fi
GOT="$(sha256sum -- "$TMP/$ASSET" 2>/dev/null | awk '{print $1}')" || GOT=""
GOT="$(printf '%s' "$GOT" | tr 'A-F' 'a-f')"
if [ "$GOT" != "$DIGEST" ]; then fail "SHA-256 mismatch: the release says ${DIGEST:0:16}..., the download is ${GOT:0:16}..."; fi
say "Verified $ASSET: size and SHA-256 match the release asset digest"

# The archive must hold exactly one regular file named ./goose (or goose) and nothing else but the ./ directory
# entry the real release carries (`tar -tvzf`: `drwxr-xr-x ... ./` then `-rwxr-xr-x ... ./goose`): a link, a
# device, a second file or any other path is refused. tar's own listing is checked entry by entry (type + name).
LISTING="$(tar -tvzf "$TMP/$ASSET" 2>/dev/null)" || fail "the archive could not be read"
COUNT=0
while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    kind="${entry%% *}"                       # the mode string tar prints first: -rwxr-xr-x, drwxr-xr-x, lrwxrwxrwx...
    case "$kind" in
        d*)                                       # a directory entry: only "./" (or "goose/") is tolerated
            name="${entry##* }"
            case "$name" in ./|goose/) ;; *) fail "the archive holds an unexpected directory: $name" ;; esac
            continue ;;
        -*) ;;
        *) fail "the archive holds a special entry (not a regular file or directory)" ;;
    esac
    name="${entry##* }"
    case "$name" in
        ./goose|goose) COUNT=$((COUNT + 1)) ;;
        *) fail "the archive holds an unexpected entry: $name" ;;
    esac
done <<< "$LISTING"
if [ "$COUNT" -ne 1 ]; then fail "the archive holds no single goose file"; fi
if ! tar -xzf "$TMP/$ASSET" -C "$TMP" --no-same-owner --no-same-permissions -O ./goose > "$TMP/goose" 2>/dev/null; then
    if ! tar -xzf "$TMP/$ASSET" -C "$TMP" --no-same-owner --no-same-permissions -O goose > "$TMP/goose" 2>/dev/null; then
        fail "the goose file could not be extracted"
    fi
fi
if [ -L "$TMP/goose" ] || [ ! -f "$TMP/goose" ]; then fail "the extracted goose is not a regular file"; fi
install -o root -g root -m 0755 -- "$TMP/goose" "$TMP/goose.bin" 2>/dev/null || fail "could not prepare the binary"
NEWVER="$(timeout 30 "$TMP/goose.bin" --version 2>&1 | head -n 1)" || NEWVER=""
if ! printf '%s' "$NEWVER" | grep -qE "(^|[^0-9.])${VERSION//./\\.}([^0-9.]|$)"; then
    fail "the new binary reports '${NEWVER:-nothing}', not $VERSION"
fi
say "The new binary reports goose $VERSION"

# Atomic replace inside the pinned binary's folder: root-owned temp name, then rename.
NEW="$BIN_DIR/.goose-new.$$"
if ! install -o root -g root -m 0755 -- "$TMP/goose.bin" "$NEW" 2>/dev/null; then
    rm -f -- "$NEW" 2>/dev/null || true
    fail "could not write $NEW"
fi
if ! mv -f -- "$NEW" "$BINARY"; then
    rm -f -- "$NEW" 2>/dev/null || true
    fail "could not move the new binary over $BINARY"
fi
say "Installed goose $VERSION at $BINARY (SHA-256 $DIGEST)"
say "FINISHED $VERSION"
exit 0
