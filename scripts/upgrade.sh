#!/usr/bin/env bash
# goose-web in-place upgrade for Linux - the twin of scripts/upgrade.ps1.
#
#   bash scripts/upgrade.sh -Ref <40-hex commit> [-Detached] [-WaitHours N] [-Force] [-Log PATH]
#
# Upgrades the git clone in INSTALL_DIR (default: the parent of this script's directory; /opt/goose-web)
# with its virtualenv in $INSTALL_DIR/.venv and the systemd service SERVICE_NAME (default goose-web).
#
# The gateway's own update page (goose_web/selfupdate.py) starts this script as
#   bash scripts/upgrade.sh -Ref <commit> -Detached -WaitHours <n> [-Force] -Log <absolute log path>
# and reads the log: every progress line starts with "[HH:MM:SS] ", the result line contains
# "] Upgraded <old> -> <new> (commit <short>)" or "] FAILED: <reason>". Keep those strings.
#
# What it does, in this order (it stops at the first failure before the gateway is touched):
#   1. reads the installed version from goose_web/__init__.py
#   2. waits until nothing runs in Goose Web ("goose_web gateway status": 0 = idle, 3 = busy or unknown),
#      checking every 15 s up to -WaitHours (default 12, 0..72); -Force skips the wait
#   3. backs up goose-web.db and config.yaml to <system_dir>/backups/pre-upgrade-<YYYYmmdd-HHMMSS>/
#   4. git fetch --tags origin, git checkout --detach -f <Ref>, verifies HEAD is <Ref>
#   5. pip install --require-hashes -r requirements.lock and pip install --no-deps -e <install dir>
#   5b. guard install-model --if-missing: the Prompt Guard 2 model (a warning, not a failure, when it cannot be
#      installed - as upgrade.ps1 step 5b; FIX 2026-12-25)
#   6. sandbox install-mxc --if-missing (a warning, not a failure, when it cannot be installed)
#   7. goose_web check (a warning, not a failure, when it exits non-zero)
#   8. systemctl restart <SERVICE_NAME>
#   9. waits up to 120 s for http(s)://127.0.0.1:<server.port>/healthz to answer 200
#  10. prints "[HH:MM:SS] Upgraded <old> -> <new> (commit <short>)"
#
# -Detached hands the rest of the upgrade to a fixed, root-owned systemd oneshot unit of its own
# (goose-web-upgrade.service, triggered by the .path unit goose-web-upgrade.path when the request file
# <system dir>/update/request.json appears). That unit runs in its own cgroup and survives the gateway's restart
# (goose-web.service has KillMode=control-group: a child left in its cgroup would be killed by the very restart
# the upgrade does). The installer writes the unit, its .path unit and the root-owned worker
# (scripts/upgrade-worker.sh -> /usr/local/lib/goose-web/upgrade-worker.sh), plus a polkit rule that lets the
# service user restart/start/stop goose-web.service only. The request file carries a commit, a wait, a force
# flag and a log path - never a command (security review round 1, finding 1: the earlier `systemd-run` design
# let the service account start an arbitrary transient unit). Where the worker is not installed (no systemd, no
# .path unit), it falls back to re-executing this script in a new session (setsid), stdin/stdout to /dev/null,
# stderr appended to -Log, inherited descriptors closed - which only survives the restart when it was not
# started from inside the service.
#
# Never changed: config.yaml, the database content (migrations run when the new version opens it), profiles.
#
# NOTE: when this script is started from inside goose-web.service without the installed worker, the detached
# child stays in the service's cgroup and is killed by "systemctl restart goose-web".
# Run the upgrade outside the service, or install the worker (scripts/install.sh does).
set -euo pipefail
set -E

SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" >/dev/null 2>&1 && pwd)"

usage_text() {
    cat <<'EOF'
Usage: bash scripts/upgrade.sh -Ref <40-hex commit> [-Detached] [-WaitHours N] [-Force] [-Log PATH]

Upgrades an existing goose-web installation in place (Linux twin of scripts/upgrade.ps1).

  -Ref, --ref <commit>        40-character hex commit id to install (required)
  -Detached, --detached       start the upgrade in its own session and return at once
  -WaitHours, --wait-hours N  wait up to N hours for Goose Web to be idle (default 12; 0 = do not wait; max 72)
  -Force, --force             restart without waiting for idle (running chats are interrupted)
  -Log, --log <path>          log file (default: $TMPDIR/goose-web-upgrade-<time>.log)
  -h, --help                  show this help

Environment overrides: INSTALL_DIR, CONFIG, VENV, SERVICE_NAME, PORT_OVERRIDE.
EOF
}

die_usage() {
    printf 'upgrade.sh: %s\n\n' "$*" >&2
    usage_text >&2
    exit 2
}

# ---------------------------------------------------------------------------------------------------- arguments
REF=""
DETACHED=0
FORCE=0
WAIT_HOURS="12"
LOG=""
while [ $# -gt 0 ]; do
    case "$1" in
        -Ref|--ref)
            [ $# -ge 2 ] || die_usage "$1 needs a value"
            REF="$2"; shift 2 ;;
        -Ref=*|--ref=*)
            REF="${1#*=}"; shift ;;
        -Detached|--detached)
            DETACHED=1; shift ;;
        -Force|--force)
            FORCE=1; shift ;;
        -WaitHours|--wait-hours)
            [ $# -ge 2 ] || die_usage "$1 needs a value"
            WAIT_HOURS="$2"; shift 2 ;;
        -WaitHours=*|--wait-hours=*)
            WAIT_HOURS="${1#*=}"; shift ;;
        -Log|--log)
            [ $# -ge 2 ] || die_usage "$1 needs a value"
            LOG="$2"; shift 2 ;;
        -Log=*|--log=*)
            LOG="${1#*=}"; shift ;;
        -h|-Help|-help|--help)
            usage_text; exit 0 ;;
        *)
            die_usage "unknown option: $1" ;;
    esac
done

if [ -z "$REF" ]; then
    die_usage "-Ref <40-hex commit> is required"
fi
REF="$(printf '%s' "$REF" | tr 'A-F' 'a-f')"
if ! [[ "$REF" =~ ^[0-9a-f]{40}$ ]]; then
    die_usage "invalid -Ref: expected a 40-character hex commit id"
fi
if ! [[ "$WAIT_HOURS" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    die_usage "invalid -WaitHours: expected a number from 0 to 72"
fi
WAIT_HOURS="$(awk -v h="$WAIT_HOURS" 'BEGIN { h += 0; if (h < 0) h = 0; if (h > 72) h = 72; printf "%.6g\n", h }')"
WAIT_SECONDS="$(awk -v h="$WAIT_HOURS" 'BEGIN { printf "%d\n", h * 3600 + 0.5 }')"

# ---------------------------------------------------------------------------------------------------- variables
# Every one of these can be overridden from the environment (tests).
INSTALL_DIR="${INSTALL_DIR:-$(cd -- "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)}"
CONFIG="${CONFIG:-/var/lib/goose-web/profiles/_system/config.yaml}"
VENV="${VENV:-$INSTALL_DIR/.venv}"
SERVICE_NAME="${SERVICE_NAME:-goose-web}"
PORT_OVERRIDE="${PORT_OVERRIDE:-}"
IDLE_POLL_SECONDS="${IDLE_POLL_SECONDS:-15}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-120}"
HEALTH_POLL_SECONDS="${HEALTH_POLL_SECONDS:-2}"
PY="$VENV/bin/python"
SYSTEM_DIR="$(dirname -- "$CONFIG")"
SELF="$SCRIPT_DIR/$(basename -- "$SCRIPT_PATH")"

if [ -z "$LOG" ]; then
    LOG="${TMPDIR:-/tmp}/goose-web-upgrade-$(date +%Y%m%d-%H%M%S).log"
fi
case "$LOG" in
    /*) ;;
    *) LOG="$PWD/$LOG" ;;
esac
mkdir -p -- "$(dirname -- "$LOG")" 2>/dev/null || true
if ! ( : >> "$LOG" ) 2>/dev/null; then
    printf 'upgrade.sh: cannot write the log file %s\n' "$LOG" >&2
    exit 1
fi

# ---------------------------------------------------------------------------------------------------- logging
# Every line this script writes starts with "[HH:MM:SS] " and goes to stdout and to the -Log file.
say() {
    local line
    line="[$(date +%H:%M:%S)] $*"
    printf '%s\n' "$line" 2>/dev/null || true
    printf '%s\n' "$line" >> "$LOG" 2>/dev/null || true
}

log_output() {   # $1 = text (one entry per line), $2 = optional prefix (default four spaces)
    local text="$1" prefix="${2:-    }" line
    while IFS= read -r line; do
        line="${line%$'\r'}"
        if [ -n "$line" ]; then say "${prefix}${line}"; fi
    done <<< "$text"
}

FAILED=0
on_err() {   # ERR trap (set -E: also inside functions and command substitutions)
    local rc=$? line="${1:-?}"
    trap - ERR 2>/dev/null || true
    if [ "$FAILED" = 0 ]; then
        FAILED=1
        say "FAILED: unexpected error at line ${line} (exit ${rc})"
    fi
    exit 1
}

fail() {
    FAILED=1
    trap - ERR 2>/dev/null || true
    trap - EXIT 2>/dev/null || true
    say "FAILED: $*"
    exit 1
}

# Run a command, capture its combined output in CAP_OUT and return its exit code (the ERR trap is cleared
# inside the command-substitution subshell so an expected failure does not log "FAILED").
capture() {
    local rc=0
    CAP_OUT="$( trap - ERR; "$@" 2>&1 )" || rc=$?
    return "$rc"
}

# Run a command and log its output indented; return its exit code.
run_logged() {
    local rc=0
    capture "$@" || rc=$?
    log_output "$CAP_OUT"
    return "$rc"
}

read_version() {   # the installed __version__ from "$1/goose_web/__init__.py"
    local f="$1/goose_web/__init__.py" v=""
    if [ ! -f "$f" ]; then return 1; fi
    v="$( trap - ERR; awk -F'"' '/^__version__[[:space:]]*=[[:space:]]*"/ { print $2; exit }' "$f" )" || v=""
    if [ -z "$v" ]; then return 1; fi
    printf '%s\n' "$v"
}

# ---------------------------------------------------------------------------------------------------- detached
detach_exec() {   # runs in the forked child: close inherited descriptors, then become a detached session
    local self_real n link self_pid="$BASHPID"
    self_real="$( trap - ERR; readlink -f -- "$SELF" 2>/dev/null )" || self_real="$SELF"
    if [ -d "/proc/$self_pid/fd" ]; then
        for n in "/proc/$self_pid"/fd/*; do
            n="${n##*/}"
            case "$n" in ''|*[!0-9]*) continue ;; esac
            if [ "$n" -le 2 ]; then continue; fi
            link="$( trap - ERR; readlink "/proc/$self_pid/fd/$n" 2>/dev/null )" || link=""
            # never close the script file bash is reading, or the log
            if [ "$link" = "$SELF" ] || [ "$link" = "$self_real" ] || [ "$link" = "$SCRIPT_PATH" ] || [ "$link" = "$LOG" ]; then
                continue
            fi
            eval "exec ${n}>&-" 2>/dev/null || true
        done
    fi
    if command -v setsid >/dev/null 2>&1; then
        exec setsid "$@"
    elif command -v nohup >/dev/null 2>&1; then
        exec nohup "$@"
    fi
    exec "$@"
}

trap 'on_err $LINENO' ERR

if [ "$DETACHED" = 1 ]; then
    cd -- "$INSTALL_DIR" 2>/dev/null || cd -- "$SCRIPT_DIR" 2>/dev/null || true
    CHILD=( "${BASH:-bash}" "$SELF" -Ref "$REF" -WaitHours "$WAIT_HOURS" -Log "$LOG" )
    if [ "$FORCE" = 1 ]; then CHILD+=( -Force ); fi
    # First choice on a systemd host: hand the upgrade to the installed, root-owned worker unit
    # (goose-web-upgrade.path -> goose-web-upgrade.service -> upgrade-worker.sh). It runs in its own cgroup, NOT
    # in the gateway's (KillMode=control-group would kill a child left there at the restart this upgrade does).
    # The request file carries a commit, a wait, a force flag and a log path - never a command. A rename into
    # place after a completed write, so the .path unit never sees a half-written request.
    UPDATE_DIR="$SYSTEM_DIR/update"
    REQ="$UPDATE_DIR/request.json"
    if [ -z "${GOOSE_WEB_UPGRADE_NO_SYSTEMD:-}" ] && [ -f /etc/systemd/system/goose-web-upgrade.path ] && \
            [ -d /run/systemd/system ]; then
        if mkdir -p -- "$UPDATE_DIR" 2>/dev/null; then
            TMPREQ="$UPDATE_DIR/.request.$$.tmp"
            rc=0
            ( trap - ERR
              printf 'REF=%s\nWAIT_HOURS=%s\nFORCE=%s\nLOG=%s\n' "$REF" "$WAIT_HOURS" "$FORCE" "$LOG" > "$TMPREQ" \
                  && chmod 0600 "$TMPREQ" \
                  && mv -f -- "$TMPREQ" "$REQ" ) 2>>"$LOG" || rc=$?
            if [ "$rc" -eq 0 ]; then
                say "Detached upgrade requested (unit goose-web-upgrade.service will run it). Log: $LOG"
                exit 0
            fi
            rm -f -- "$TMPREQ" 2>/dev/null || true
            say "could not write the update request $REQ (exit $rc); falling back to a detached session"
        else
            say "could not create $UPDATE_DIR; falling back to a detached session"
        fi
    fi
    # Fallback: re-execute in a new session detached from the caller: stdin from /dev/null, stdout to /dev/null
    # (say() appends to the log itself), stderr appended to the log. The caller's stdout/stderr pipes are
    # replaced before exec, so a caller capturing output gets EOF as soon as this process exits. (Note: a
    # process started this way from inside goose-web.service stays in its cgroup and is ended by the restart.)
    ( detach_exec "${CHILD[@]}" ) </dev/null >/dev/null 2>>"$LOG" &
    CHILD_PID=$!
    disown "$CHILD_PID" 2>/dev/null || true
    say "Detached upgrade started (pid $CHILD_PID). Log: $LOG"
    exit 0
fi

# ---------------------------------------------------------------------------------------------------- 0. checks
say "goose-web upgrade in $INSTALL_DIR (log $LOG)"
say "Target commit $REF; wait up to ${WAIT_HOURS} h for idle; force: $FORCE"

if [ -z "$INSTALL_DIR" ] || [ ! -d "$INSTALL_DIR" ]; then
    fail "install directory not found: '$INSTALL_DIR' (set INSTALL_DIR)"
fi
if [ ! -x "$PY" ]; then
    fail "no virtualenv python at $PY. This script upgrades an existing install; run scripts/install.sh first."
fi
if [ ! -d "$INSTALL_DIR/.git" ]; then
    fail "$INSTALL_DIR is not a git clone (no .git folder)"
fi
if [ ! -f "$CONFIG" ]; then
    fail "config not found: $CONFIG (set CONFIG)"
fi

old_ver="$( read_version "$INSTALL_DIR" )" || fail "cannot read the installed version from $INSTALL_DIR/goose_web/__init__.py"
say "Installed version: $old_ver"

# ---------------------------------------------------------------------------------------------------- lock
# One upgrade at a time. flock on a file in the install folder; opened read-only when possible so that a
# file created by one account (root) works for another (goose) too.
LOCK="$INSTALL_DIR/.upgrade.lock"
( : >> "$LOCK" ) 2>/dev/null || true
LOCKED=0
if [ -f "$LOCK" ] && [ -r "$LOCK" ] && exec 9<"$LOCK"; then
    if command -v flock >/dev/null 2>&1; then
        if ! flock -n 9; then
            fail "another upgrade is running"
        fi
        LOCKED=1
        say "Acquired the upgrade lock $LOCK"
    else
        say "WARNING: flock not found; continuing without a lock on $LOCK"
    fi
else
    say "WARNING: cannot use the lock file $LOCK; continuing without a lock"
fi

# ---------------------------------------------------------------------------------------------------- 2. idle
if [ "$FORCE" = 1 ]; then
    say "Force: skipping the wait for idle (running chats are interrupted by the restart)"
else
    say "Asking the gateway what runs (gateway status); waiting up to ${WAIT_HOURS} h for idle"
    deadline=$(( $(date +%s) + WAIT_SECONDS ))
    while :; do
        rc=0
        capture "$PY" -m goose_web --config "$CONFIG" gateway status || rc=$?
        log_output "$CAP_OUT" "gateway: "
        if [ "$rc" -eq 0 ]; then
            say "Gateway is idle"
            break
        fi
        if [ "$rc" -ne 3 ]; then
            fail "gateway status failed (exit $rc) - nothing was changed"
        fi
        now="$(date +%s)"
        if [ "$now" -ge "$deadline" ]; then
            fail "timed out waiting for idle"
        fi
        left=$(( deadline - now ))
        step="$IDLE_POLL_SECONDS"
        if [ "$left" -lt "$step" ]; then step="$left"; fi
        say "Busy or state unknown (gateway status exit 3); checking again in ${step} s"
        sleep "$step"
    done
fi

# ---------------------------------------------------------------------------------------------------- 3. backup
stamp="$(date +%Y%m%d-%H%M%S)"
bk="$SYSTEM_DIR/backups/pre-upgrade-$stamp"
mkdir -p -- "$bk" || fail "could not create the backup folder $bk"
chmod 0700 "$bk" 2>/dev/null || true
if [ -f "$CONFIG" ]; then
    cp -a -- "$CONFIG" "$bk/config.yaml" || fail "backup of $CONFIG failed; nothing was changed"
fi
if [ -f "$SYSTEM_DIR/goose-web.db" ]; then
    cp -a -- "$SYSTEM_DIR/goose-web.db" "$bk/goose-web.db" || fail "backup of the database failed; nothing was changed"
    for extra in -wal -shm; do
        if [ -f "$SYSTEM_DIR/goose-web.db$extra" ]; then
            cp -a -- "$SYSTEM_DIR/goose-web.db$extra" "$bk/goose-web.db$extra" || say "WARNING: could not copy goose-web.db$extra"
        fi
    done
    say "Backup: $bk (config.yaml, goose-web.db)"
else
    say "WARNING: no database at $SYSTEM_DIR/goose-web.db - is $CONFIG the right config? Backed up config.yaml only ($bk)"
fi
# The backups hold full database copies (password hashes, 2FA and directory secrets): keep the newest 10.
count=0
while IFS= read -r old; do
    count=$((count + 1))
    if [ "$count" -gt 10 ]; then
        case "$old" in
            */backups/pre-upgrade-*)
                if [ -d "$old" ]; then
                    rm -rf -- "$old" && say "Removed old backup $(basename -- "$old")"
                fi ;;
        esac
    fi
done < <( ls -1dt -- "$SYSTEM_DIR"/backups/pre-upgrade-* 2>/dev/null || true )

# ---------------------------------------------------------------------------------------------------- 4. code
export GIT_TERMINAL_PROMPT=0
say "Fetching tags from origin"
if ! run_logged git -c "safe.directory=$INSTALL_DIR" -C "$INSTALL_DIR" fetch --tags origin; then
    fail "git fetch failed (see the log); nothing else was changed, the gateway still runs the old version"
fi
dirty="$( trap - ERR; git -c "safe.directory=$INSTALL_DIR" -C "$INSTALL_DIR" status --porcelain --untracked-files=no 2>/dev/null )" || dirty=""
if [ -n "$dirty" ]; then
    say "WARNING: local changes to tracked files are discarded by the forced checkout:"
    log_output "$dirty"
fi
say "Checking out $REF (detached)"
if ! run_logged git -c "safe.directory=$INSTALL_DIR" -C "$INSTALL_DIR" checkout --detach --force "$REF"; then
    fail "git checkout $REF failed (see the log); nothing else was changed, the gateway still runs the old version"
fi
head_sha="$( trap - ERR; git -c "safe.directory=$INSTALL_DIR" -C "$INSTALL_DIR" rev-parse HEAD 2>/dev/null )" || head_sha=""
if [ "$head_sha" != "$REF" ]; then
    fail "checkout did not land on $REF (HEAD is ${head_sha:-unknown}); the gateway still runs the old version"
fi
head_subj="$( trap - ERR; git -c "safe.directory=$INSTALL_DIR" -C "$INSTALL_DIR" log -1 --format='%h %s' 2>/dev/null )" || head_subj="$REF"
say "Code now at $head_subj"

# ---------------------------------------------------------------------------------------------------- 5. deps
say "Installing the locked dependencies (pip --require-hashes -r requirements.lock)"
if ! run_logged "$PY" -m pip --version; then
    say "The virtualenv has no pip; adding it (ensurepip)"
    if ! run_logged "$PY" -m ensurepip --upgrade; then
        fail "pip is missing from $VENV and ensurepip failed"
    fi
fi
if [ ! -f "$INSTALL_DIR/requirements.lock" ]; then
    fail "requirements.lock not found in $INSTALL_DIR"
fi
if ! run_logged "$PY" -m pip install --quiet --require-hashes -r "$INSTALL_DIR/requirements.lock"; then
    fail "dependency installation failed (pip install --require-hashes -r requirements.lock)"
fi
if ! run_logged "$PY" -m pip install --quiet --no-deps -e "$INSTALL_DIR"; then
    fail "package installation failed (pip install --no-deps -e $INSTALL_DIR)"
fi
say "dependencies installed"

# ---------------------------------------------------------------------------------------------------- 5b. prompt guard model
say "Prompt Guard 2 model: guard install-model --if-missing"
rc=0
capture "$PY" -m goose_web --config "$CONFIG" guard install-model --if-missing || rc=$?
log_output "$CAP_OUT" "guard: "
if [ "$rc" -ne 0 ]; then
    say "WARNING: the Prompt Guard 2 model is not installed (goose-web guard install-model, or --file <zip> without internet access); continuing - Prompt Guard runs on Goose's patterns only and the Goose Web guard's classifier fails open until it is"
fi

# ---------------------------------------------------------------------------------------------------- 6. mxc
say "MXC sandbox executor: sandbox install-mxc --if-missing"
rc=0
capture "$PY" -m goose_web --config "$CONFIG" sandbox install-mxc --if-missing || rc=$?
log_output "$CAP_OUT" "mxc: "
if [ "$rc" -ne 0 ]; then
    say "WARNING: the MXC sandbox executor is not installed (goose-web sandbox install-mxc, or --file <tgz> without internet access); continuing - isolated members cannot start while sandbox.backend is mxc"
fi

# ---------------------------------------------------------------------------------------------------- 7. check
say "Running the pre-restart check (goose_web check)"
rc=0
capture "$PY" -m goose_web --config "$CONFIG" check || rc=$?
log_output "$CAP_OUT" "check: "
if [ "$rc" -ne 0 ]; then
    say "WARNING: goose_web check reported problems (exit $rc); continuing with the restart"
fi

# ---------------------------------------------------------------------------------------------------- 8. restart
if ! command -v systemctl >/dev/null 2>&1; then
    say "WARNING: systemctl not found; restart $SERVICE_NAME yourself"
elif [ ! -d /run/systemd/system ]; then
    say "WARNING: systemd is not running on this host; restart $SERVICE_NAME yourself"
elif ! systemctl cat "$SERVICE_NAME.service" >/dev/null 2>&1; then
    say "WARNING: unit $SERVICE_NAME.service not found; restart the gateway yourself"
else
    say "Restarting $SERVICE_NAME.service"
    rc=0
    capture systemctl restart "$SERVICE_NAME" || rc=$?
    if [ "$rc" -ne 0 ] && command -v sudo >/dev/null 2>&1 && capture sudo -n systemctl restart "$SERVICE_NAME"; then
        rc=0
    fi
    if [ -n "${CAP_OUT:-}" ]; then log_output "$CAP_OUT" "systemctl: "; fi
    if [ "$rc" -ne 0 ]; then
        say "WARNING: could not restart $SERVICE_NAME (exit $rc); the new version is installed but the old gateway keeps running until it is restarted"
    else
        say "Restarted $SERVICE_NAME"
    fi
fi

# ---------------------------------------------------------------------------------------------------- 9. health
config_server_value() {   # $1 = key under top-level "server:" (port | host), $2 = config.yaml
    [ -f "$2" ] || return 0
    awk -v key="$1" '
        BEGIN { in_server = 0 }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { next }
        /^[^[:space:]]/ { in_server = ($0 ~ /^server:[[:space:]]*(#.*)?$/); next }
        in_server {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            if (index(line, key ":") == 1) {
                v = substr(line, length(key) + 2)
                sub(/[[:space:]]*#.*$/, "", v)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
                gsub(/^["\047]+|["\047]+$/, "", v)
                print v
                exit
            }
        }
    ' "$2"
}

PORT="${PORT_OVERRIDE:-}"
if [ -z "$PORT" ]; then
    PORT="$( trap - ERR; config_server_value port "$CONFIG" )" || PORT=""
fi
if ! [[ "${PORT:-}" =~ ^[1-9][0-9]{0,4}$ ]] || [ "${PORT:-0}" -gt 65535 ]; then PORT=8710; fi
CFG_HOST="$( trap - ERR; config_server_value host "$CONFIG" )" || CFG_HOST=""
HOSTS=("127.0.0.1")
case "${CFG_HOST:-}" in
    ''|0.0.0.0|::|'[::]'|127.0.0.1|localhost) ;;
    *) HOSTS+=("$CFG_HOST") ;;
esac
URLS=()
for h in "${HOSTS[@]}"; do
    URLS+=( "http://$h:$PORT/healthz" "https://$h:$PORT/healthz" )
done

probe_url() {   # 200 from the local gateway (its TLS certificate is its own: not verified)
    local url="$1" code=""
    if command -v curl >/dev/null 2>&1; then
        code="$( trap - ERR; curl -k -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>/dev/null )" || code=""
        case "$code" in 200) return 0 ;; esac
        return 1
    fi
    ( trap - ERR
      exec "$PY" -c 'import ssl,sys,urllib.request
try:
    r = urllib.request.urlopen(sys.argv[1], timeout=5, context=ssl._create_unverified_context())
    sys.exit(0 if getattr(r, "status", 0) == 200 else 1)
except Exception:
    sys.exit(1)' "$url" ) >/dev/null 2>&1
}

say "Waiting for /healthz on port $PORT (up to ${HEALTH_TIMEOUT} s)"
ok=0
health_url=""
deadline=$(( $(date +%s) + HEALTH_TIMEOUT ))
while :; do
    for url in "${URLS[@]}"; do
        if probe_url "$url"; then ok=1; health_url="$url"; break; fi
    done
    if [ "$ok" = 1 ]; then break; fi
    if [ "$(date +%s)" -ge "$deadline" ]; then break; fi
    sleep "$HEALTH_POLL_SECONDS"
done
if [ "$ok" != 1 ]; then
    fail "the gateway did not answer /healthz on port $PORT within ${HEALTH_TIMEOUT} s; the new version is installed. Check: journalctl -u $SERVICE_NAME; backup: $bk"
fi
say "Health check OK ($health_url)"

# ---------------------------------------------------------------------------------------------------- 10. done
new_ver="$( read_version "$INSTALL_DIR" )" || fail "cannot read the new version from $INSTALL_DIR/goose_web/__init__.py"
SHORT="${REF:0:7}"
trap - ERR 2>/dev/null || true
say "Upgraded ${old_ver} -> ${new_ver} (commit ${SHORT}); healthz OK; backup ${bk}"
exit 0
