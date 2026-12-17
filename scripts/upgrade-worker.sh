#!/bin/bash
# Goose Web update worker (Linux, spec 048) - the fixed, root-owned command behind the Update button.
#
# WHY THIS EXISTS (security review round 1, finding 1): the first design let the service account start a
# transient systemd unit (goose-web-upgrade.service via `systemd-run`) through a polkit rule. That rule gave the
# service account `org.freedesktop.systemd1.manage-units` on a unit name any goose-uid process could instantiate
# with an arbitrary command. This worker replaces it: the unit is a fixed, root-owned oneshot
# (goose-web-upgrade.service, started by the .path unit goose-web-upgrade.path when the gateway writes a request
# file), its ExecStart never changes, and the only input is a request file in the Goose Web system folder - a
# folder no sandboxed member can write (the MXC sandbox grants a member's profile, team folder and extra
# folders only; the system folder is refused for every grant). The request can name only a 40-hex commit, a wait
# in hours, a force flag and a log file inside <system>/logs - never a command.
#
# Installed by scripts/install.sh as /usr/local/lib/goose-web/upgrade-worker.sh (root:root, 0755). Started by
# systemd as the service user (User= in goose-web-upgrade.service). Writes nothing itself: it validates the
# request and runs scripts/upgrade.sh without -Detached (which then waits for idle, backs up, checks out, installs,
# restarts goose-web.service and checks healthz). The polkit rule installed by install.sh now allows the service
# user one action only: restart / start / stop goose-web.service.
#
# Environment (set in goose-web-upgrade.service by install.sh; overridable for tests):
#   GOOSE_WEB_INSTALL_DIR   the git clone with .venv (default /opt/goose-web)
#   GOOSE_WEB_CONFIG        the config.yaml (default /var/lib/goose-web/profiles/_system/config.yaml)
#   GOOSE_WEB_REQUEST_FILE  the request file (default: <system dir>/update/request.json)
set -u

INSTALL_DIR="${GOOSE_WEB_INSTALL_DIR:-/opt/goose-web}"
CONFIG="${GOOSE_WEB_CONFIG:-/var/lib/goose-web/profiles/_system/config.yaml}"
SYSTEM_DIR="$(dirname -- "$CONFIG")"
REQ="${GOOSE_WEB_REQUEST_FILE:-$SYSTEM_DIR/update/request.json}"

log() { printf 'goose-web-upgrade-worker: %s\n' "$*" >&2; }

# The request is taken away FIRST so the .path unit re-arms for the next update, whatever this one does.
if [ ! -f "$REQ" ]; then
    log "no request file at $REQ; nothing to do"
    exit 0
fi
BODY="$(cat -- "$REQ" 2>/dev/null)" || { log "cannot read $REQ"; rm -f -- "$REQ" 2>/dev/null; exit 0; }
rm -f -- "$REQ" 2>/dev/null || log "could not remove $REQ (the next request needs it gone)"

REF="" WAIT_HOURS="" FORCE="0" LOGF=""
while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
        REF=*)        REF="${line#REF=}" ;;
        WAIT_HOURS=*) WAIT_HOURS="${line#WAIT_HOURS=}" ;;
        FORCE=*)      FORCE="${line#FORCE=}" ;;
        LOG=*)        LOGF="${line#LOG=}" ;;
        ''|'#'*)      ;;
        *)            log "ignoring an unknown line in the request file" ;;
    esac
done <<< "$BODY"

REF="$(printf '%s' "$REF" | tr 'A-F' 'a-f')"
if ! [[ "$REF" =~ ^[0-9a-f]{40}$ ]]; then
    log "invalid REF in $REQ (expected a 40-character hex commit); nothing was run"
    exit 1
fi
if ! [[ "$WAIT_HOURS" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    WAIT_HOURS="12"
fi
if [ "$FORCE" != "1" ]; then FORCE="0"; fi
# The log file must be a plain absolute path inside <system>/logs and end in .log - anything else: our own file.
case "$LOGF" in
    "$SYSTEM_DIR"/logs/*.log) ;;
    *) LOGF="$SYSTEM_DIR/logs/update-worker-$(date +%Y%m%d-%H%M%S).log" ;;
esac
if ! [[ "$LOGF" =~ ^/[A-Za-z0-9._/@+-]+$ ]]; then
    LOGF="$SYSTEM_DIR/logs/update-worker-$(date +%Y%m%d-%H%M%S).log"
fi
mkdir -p -- "$(dirname -- "$LOGF")" 2>/dev/null || true

UPGRADE_SH="$INSTALL_DIR/scripts/upgrade.sh"
if [ ! -f "$UPGRADE_SH" ]; then
    log "upgrade script not found: $UPGRADE_SH"
    exit 1
fi

ARGS=( -Ref "$REF" -WaitHours "$WAIT_HOURS" -Log "$LOGF" )
if [ "$FORCE" = "1" ]; then ARGS+=( -Force ); fi

log "starting upgrade to $REF (wait ${WAIT_HOURS} h, force $FORCE), log $LOGF"
export INSTALL_DIR CONFIG
exec bash "$UPGRADE_SH" "${ARGS[@]}"
