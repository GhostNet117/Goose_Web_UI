#!/usr/bin/env bash
# goose-web installer for Linux (Ubuntu 26.04 / Debian 12+ with its security updates; sandboxed members need
# bubblewrap 0.11+, see docs/ADMINISTRATION.md section 2) - the twin of scripts/install.ps1.
#
#   sudo bash scripts/install.sh [--repo-url URL] [--dir /opt/goose-web] [--user goose]
#                                [--data /var/lib/goose-web] [--admin NAME] [--no-service]
#
# Installs: the apt packages (python3-venv, python3-pip, git, bubblewrap, slirp4netns, util-linux, iptables,
# iproute2, busybox-static, curl, ca-certificates), the unprivileged system user (default "goose"), the git
# clone with its virtualenv (.venv, hash-locked dependencies, editable package), a starter config.yaml in
# <data>/profiles/_system/ (written once, never overwritten), the Prompt Guard 2 model (since 1.32.1: guard
# install-model --if-missing as the service user; a warning, never a stop, when it cannot be downloaded), the
# systemd unit goose-web.service (from
# scripts/goose-web.service with @USER@, @DIR@, @DATA@ filled in), the AppArmor profile
# /etc/apparmor.d/goose-web-lxc-exec for the MXC sandbox executor (needed when the kernel restricts
# unprivileged user namespaces: /proc/sys/kernel/apparmor_restrict_unprivileged_userns = 1), the fixed
# root-owned update worker (scripts/upgrade-worker.sh -> /usr/local/lib/goose-web/upgrade-worker.sh, units
# goose-web-upgrade.service and goose-web-upgrade.path), the root-owned Goose binary update worker (spec 049:
# scripts/goose-update-worker.sh -> /usr/local/lib/goose-web/goose-update-worker.sh, units goose-web-goose-update.service
# and goose-web-goose-update.path) and a polkit rule letting the service user restart / start / stop goose-web.service
# only.
#
# Safe to run again: an existing clone is fetched, an existing virtualenv and config.yaml are kept.
set -euo pipefail
set -E

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

usage_text() {
    cat <<'EOF'
Usage: sudo bash scripts/install.sh [options]

  --repo-url URL   git repository to clone (default https://github.com/GhostNet117/Goose_Web_UI.git)
  --dir PATH       install folder for the git clone and its virtualenv (default /opt/goose-web)
  --user NAME      unprivileged system user that runs the gateway (default goose)
  --data PATH      data folder: profiles, database, logs (default /var/lib/goose-web)
  --admin NAME     also run "init --admin NAME" (prints the initial password once)
  --goose-binary PATH   the goose binary the root-owned Goose update worker may replace (default /usr/local/bin/goose;
                        never read from config.yaml, which the service account owns - pass the path here, or set
                        goose.binary in config.yaml to the same path so the Updates page matches the pin)
  --goose-update-repo OWNER/NAME   the GitHub repository the Goose update worker installs releases from (default
                        block/goose; only the operator can change it)
  --no-service     do not install or start the systemd unit goose-web.service
  -h, --help       show this help
EOF
}

die_usage() {
    printf 'install.sh: %s\n\n' "$*" >&2
    usage_text >&2
    exit 2
}

say()  { printf '\n==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { trap - ERR 2>/dev/null || true; printf 'install.sh: FAILED: %s\n' "$*" >&2; exit 1; }
on_err() {
    local rc=$? line="${1:-?}"
    trap - ERR 2>/dev/null || true
    printf 'install.sh: FAILED: unexpected error at line %s (exit %s)\n' "$line" "$rc" >&2
    exit 1
}

# Run a command, capture its combined output in CAP_OUT and return its exit code.
capture() {
    local rc=0
    CAP_OUT="$( trap - ERR; "$@" 2>&1 )" || rc=$?
    return "$rc"
}

# ---------------------------------------------------------------------------------------------------- arguments
REPO_URL="https://github.com/GhostNet117/Goose_Web_UI.git"
DIR="/opt/goose-web"
USER_NAME="goose"
DATA="/var/lib/goose-web"
ADMIN=""
NO_SERVICE=0
GOOSE_UPDATE_BINARY_FLAG=""
GOOSE_UPDATE_REPO_FLAG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --repo-url)   [ $# -ge 2 ] || die_usage "--repo-url needs a value"; REPO_URL="$2"; shift 2 ;;
        --repo-url=*) REPO_URL="${1#*=}"; shift ;;
        --dir)        [ $# -ge 2 ] || die_usage "--dir needs a value"; DIR="$2"; shift 2 ;;
        --dir=*)      DIR="${1#*=}"; shift ;;
        --user)       [ $# -ge 2 ] || die_usage "--user needs a value"; USER_NAME="$2"; shift 2 ;;
        --user=*)     USER_NAME="${1#*=}"; shift ;;
        --data)       [ $# -ge 2 ] || die_usage "--data needs a value"; DATA="$2"; shift 2 ;;
        --data=*)     DATA="${1#*=}"; shift ;;
        --admin)      [ $# -ge 2 ] || die_usage "--admin needs a value"; ADMIN="$2"; shift 2 ;;
        --admin=*)    ADMIN="${1#*=}"; shift ;;
        --goose-binary)      [ $# -ge 2 ] || die_usage "--goose-binary needs a value"; GOOSE_UPDATE_BINARY_FLAG="$2"; shift 2 ;;
        --goose-binary=*)    GOOSE_UPDATE_BINARY_FLAG="${1#*=}"; shift ;;
        --goose-update-repo) [ $# -ge 2 ] || die_usage "--goose-update-repo needs a value"; GOOSE_UPDATE_REPO_FLAG="$2"; shift 2 ;;
        --goose-update-repo=*) GOOSE_UPDATE_REPO_FLAG="${1#*=}"; shift ;;
        --no-service) NO_SERVICE=1; shift ;;
        -h|--help)    usage_text; exit 0 ;;
        *)            die_usage "unknown option: $1" ;;
    esac
done

# -DIR and -DATA end up in the systemd unit and in sed: plain absolute paths only. USER_NAME is a user name.
for v in "$DIR" "$DATA"; do
    if ! [[ "$v" =~ ^/[A-Za-z0-9._/@+-]+$ ]]; then
        die_usage "path must be absolute and contain only letters, digits and . _ / @ + -: $v"
    fi
done
if ! [[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    die_usage "invalid --user '$USER_NAME'"
fi
if ! [[ "$REPO_URL" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@~%+-]*$ ]]; then
    die_usage "invalid --repo-url"
fi
if [ -n "$ADMIN" ] && ! [[ "$ADMIN" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    die_usage "invalid --admin name"
fi

if [ "$(id -u)" -ne 0 ]; then
    die "run as root: sudo bash $0 $*"
fi

# ---------------------------------------------------------------------------------------------------- self-trust
# This script runs as root. After the first install the clone at $DIR belongs to the service account, so a copy of
# this script inside it is a file that account can change: re-running it from there would run the account's code as
# root (security review round 4, new loop, finding 3). Refuse to run from anything the service account can write
# and point at a root-owned copy.
service_can_write() {   # true when the service account (if it exists) can write this path
    id -u "$USER_NAME" >/dev/null 2>&1 || return 1
    if command -v runuser >/dev/null 2>&1; then runuser -u "$USER_NAME" -- test -w "$1" 2>/dev/null; return $?; fi
    if command -v sudo >/dev/null 2>&1; then sudo -n -u "$USER_NAME" test -w "$1" 2>/dev/null; return $?; fi
    su -s /bin/sh "$USER_NAME" -c "test -w $(printf '%q' "$1")" 2>/dev/null
}
self_is_untrusted() {   # 0 when the script's own path, or any folder up to /, is writable by the service account
    local p="$1" d
    case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
    d="$(dirname -- "$p")"
    service_can_write "$p" && return 0
    while :; do
        service_can_write "$d" && return 0
        [ "$d" = "/" ] && break
        d="$(dirname -- "$d")"
    done
    return 1
}
SELF_REAL="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
if self_is_untrusted "${BASH_SOURCE[0]}" || { [ "$SELF_REAL" != "${BASH_SOURCE[0]}" ] && self_is_untrusted "$SELF_REAL"; }; then
    die "refusing to run: ${BASH_SOURCE[0]} (or a folder above it) is writable by the service account '$USER_NAME', so this script could have been changed by that account and would run as root.
Run install.sh from a root-owned copy instead:
  sudo git clone ${REPO_URL} /root/goose-web-src && sudo bash /root/goose-web-src/scripts/install.sh$([ "$DIR" != "/opt/goose-web" ] && printf ' --dir %s' "$DIR")$([ "$DATA" != "/var/lib/goose-web" ] && printf ' --data %s' "$DATA") ..."
fi

trap 'on_err $LINENO' ERR
TMP_UNIT=""
TP_ROOT=""
TRUSTED_SRC=""
cleanup() {
    if [ -n "${TMP_UNIT:-}" ] && [ -f "${TMP_UNIT:-}" ]; then rm -f -- "$TMP_UNIT"; fi
    if [ -n "${TP_ROOT:-}" ] && [ -d "${TP_ROOT:-}" ]; then rm -rf -- "$TP_ROOT"; fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------------- trusted copy
# Root installs and runs some files from the project (the update workers, the service-unit template). After the
# first install the clone at $DIR belongs to the service account, so a file read from it is that account's input.
# trusted_copy NAME sets TRUSTED_SRC to a root-only COPY of that file that the service account cannot have changed:
#  1. the folder this script was run from (already checked above to be unwritable by the service account) when it
#     holds the file as a plain file inside no symlinked folder - copied into a 0700 root-only temp folder at once,
#     so the install step never re-traverses a path (review round 4, new loop, finding 1);
#  2. else the project repository, fetched by ROOT: ALWAYS the default-branch tip the operator's --repo-url serves
#     (review round 5, new loop, finding 1: nothing about the revision comes from the service-account-owned clone -
#     not a commit id, not "an ancestor of the tip", which would let that account pick an older, weaker worker).
trusted_copy() {
    local name="$1" f d g linked tip
    [ -n "$TP_ROOT" ] || {
        TP_ROOT="$(mktemp -d /root/goose-web-trusted.XXXXXX 2>/dev/null || mktemp -d)" || die "mktemp failed"
        chmod 0700 -- "$TP_ROOT" 2>/dev/null || true
    }
    for f in "$SCRIPT_DIR/$name" "$SCRIPT_DIR/scripts/$name"; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        d="$(dirname -- "$f")"; linked=0; g="$d"
        while :; do
            [ -L "$g" ] && linked=1
            [ "$g" = "$SCRIPT_DIR" ] && break
            g="$(dirname -- "$g")"
        done
        [ "$linked" = 0 ] || continue
        if cp -f -- "$f" "$TP_ROOT/$name" 2>/dev/null && chmod 0600 -- "$TP_ROOT/$name" 2>/dev/null; then
            TRUSTED_SRC="$TP_ROOT/$name"; return 0
        fi
    done
    export GIT_TERMINAL_PROMPT=0
    if [ ! -d "$TP_ROOT/repo" ]; then
        say "Fetching a root-trusted copy of the project's scripts from $REPO_URL"
        git init -q --bare "$TP_ROOT/repo" || die "could not create a trusted copy folder"
        git -C "$TP_ROOT/repo" fetch -q "$REPO_URL" HEAD || die "could not fetch $REPO_URL for a root-trusted copy"
    fi
    tip="$(git -C "$TP_ROOT/repo" rev-parse FETCH_HEAD 2>/dev/null || true)"
    [ -n "$tip" ] || return 1
    rm -rf -- "$TP_ROOT/unpack"; mkdir -p -- "$TP_ROOT/unpack/s" || return 1
    git -C "$TP_ROOT/repo" archive --format=tar "$tip" scripts 2>/dev/null | tar -x -C "$TP_ROOT/unpack/s" || return 1
    f="$TP_ROOT/unpack/s/scripts/$name"
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    cp -f -- "$f" "$TP_ROOT/$name" 2>/dev/null && chmod 0600 -- "$TP_ROOT/$name" 2>/dev/null || return 1
    TRUSTED_SRC="$TP_ROOT/$name"
    return 0
}

# ---------------------------------------------------------------------------------------------------- packages
install_packages() {
    local pkgs=(python3-venv python3-pip git bubblewrap slirp4netns util-linux iptables iproute2 busybox-static curl ca-certificates)
    if ! command -v apt-get >/dev/null 2>&1; then
        warn "apt-get not found: install these packages yourself: ${pkgs[*]}"
        return 0
    fi
    local missing=() p
    for p in "${pkgs[@]}"; do
        if ! dpkg -s "$p" >/dev/null 2>&1; then missing+=("$p"); fi
    done
    if [ "${#missing[@]}" -eq 0 ]; then
        say "Packages: all already installed"
        return 0
    fi
    say "Installing packages: ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive
    if ! apt-get install -y --no-install-recommends "${missing[@]}"; then
        say "apt-get install failed; updating the package lists and trying once more"
        apt-get update -qq || warn "apt-get update failed"
        apt-get install -y --no-install-recommends "${missing[@]}" || die "apt-get install failed: ${missing[*]}"
    fi
}

# ---------------------------------------------------------------------------------------------------- user
ensure_user() {
    if ! getent group "$USER_NAME" >/dev/null 2>&1; then
        groupadd --system "$USER_NAME" || die "could not create group $USER_NAME"
    fi
    if ! id -u "$USER_NAME" >/dev/null 2>&1; then
        useradd -r -m -d "/home/$USER_NAME" -s /bin/bash -g "$USER_NAME" "$USER_NAME" || die "could not create user $USER_NAME"
        say "Created system user $USER_NAME (home /home/$USER_NAME)"
    else
        say "Service user $USER_NAME already exists"
    fi
}
run_as_user() {   # run a command as the service user, with its own HOME (this script runs as root)
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$USER_NAME" -- env HOME="$USER_HOME" USER="$USER_NAME" LOGNAME="$USER_NAME" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo -u "$USER_NAME" env HOME="$USER_HOME" USER="$USER_NAME" LOGNAME="$USER_NAME" "$@"
    else
        su -s /bin/bash "$USER_NAME" -c "$(printf '%q ' "$@")"
    fi
}

# ---------------------------------------------------------------------------------------------------- main
install_packages
ensure_user
USER_HOME="$( getent passwd "$USER_NAME" | cut -d: -f6 )" || USER_HOME=""
if [ -z "$USER_HOME" ]; then USER_HOME="/home/$USER_NAME"; fi

say "Code: $REPO_URL -> $DIR"
export GIT_TERMINAL_PROMPT=0
if [ -d "$DIR/.git" ]; then
    say "Updating the existing clone in $DIR"
    # A re-run: the clone is OWNED by the service user, so its .git/config, remotes and hooks are that account's
    # input. Root's git must therefore not be told to trust it (security review round 4, finding 1: naming it safe
    # for root would run the clone's hooks and merge its upstream as root). Run these git commands AS the service
    # user, the way scripts/upgrade.sh does: a hook runs as goose, never as root.
    git_user() { run_as_user env GIT_TERMINAL_PROMPT=0 git -C "$DIR" "$@"; }
    git_user fetch --tags --prune origin || die "git fetch failed in $DIR"
    if git_user symbolic-ref -q HEAD >/dev/null 2>&1; then
        if git_user rev-parse --abbrev-ref --symbolic-full-name '@{u}' >/dev/null 2>&1; then
            git_user merge --ff-only '@{u}' || warn "could not fast-forward $DIR to its upstream; keeping the current checkout"
        else
            warn "the clone in $DIR is on a branch without upstream; keeping the current checkout"
        fi
    else
        say "The clone is at a detached commit ($(git_user rev-parse --short HEAD 2>/dev/null || echo '?')); keeping it (upgrade with scripts/upgrade.sh)"
    fi
elif [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null || true)" ]; then
    die "$DIR exists and is not a git clone; move it away or choose another --dir"
else
    mkdir -p -- "$(dirname -- "$DIR")"
    git clone "$REPO_URL" "$DIR" || die "git clone $REPO_URL failed"
fi
say "Code checked out: $DIR"

# The clone (and any .venv in it, the lock file, the build files) is the service user's: on a re-run it is already
# theirs, and a fresh clone is handed to them right here. So everything that runs from that tree runs AS the service
# user, never as root: security review round 2 (new loop), finding 1 - root's pip would otherwise execute the
# service-account-owned interpreter and install from the service-account-owned tree as root.
say "Ownership: $USER_NAME:$USER_NAME on $DIR (before anything runs from it)"
chown -R "$USER_NAME:$USER_NAME" "$DIR" || die "chown failed"
VENV="$DIR/.venv"
PY="$VENV/bin/python"
say "Virtualenv: $VENV (as $USER_NAME)"
if [ ! -x "$PY" ]; then
    run_as_user python3 -m venv "$VENV" || die "python3 -m venv failed (is python3-venv installed?)"
else
    say "Keeping the existing virtualenv"
fi
[ -f "$DIR/requirements.lock" ] || die "requirements.lock is missing in $DIR"
say "Installing the locked dependencies (pip --require-hashes -r requirements.lock, as $USER_NAME)"
run_as_user "$PY" -m pip install --require-hashes -r "$DIR/requirements.lock" || die "dependency installation failed (pip --require-hashes -r requirements.lock)"
say "Installing goose-web (editable, --no-deps, as $USER_NAME)"
run_as_user "$PY" -m pip install --no-deps -e "$DIR" || die "package installation failed (pip --no-deps -e $DIR)"

SYS_DIR="$DATA/profiles/_system"
CFG="$SYS_DIR/config.yaml"
say "Data: $DATA"
mkdir -p -- "$SYS_DIR" || die "could not create $SYS_DIR"
if [ ! -f "$CFG" ]; then
    cat > "$CFG" <<EOF
# goose-web configuration (see docs/CONFIGURATION.md). Environment overrides: GOOSE_WEB__SECTION__KEY.
server:
  host: "0.0.0.0"
  port: 8710
  public_url: ""
  tls: "auto"            # auto | self-signed | files | off (Admin > System > HTTPS overrides it)
paths:
  profiles_root: "$DATA/profiles"
EOF
    chmod 0640 "$CFG" 2>/dev/null || true
    say "Wrote the starter config $CFG"
else
    say "Keeping the existing config $CFG"
fi
chmod 0750 "$DATA" "$DATA/profiles" "$SYS_DIR" 2>/dev/null || true

say "Ownership: $USER_NAME:$USER_NAME on $DIR and $DATA"
chown -R "$USER_NAME:$USER_NAME" "$DIR" "$DATA" || die "chown failed"
chmod +x "$DIR/scripts/upgrade.sh" "$DIR/scripts/install.sh" 2>/dev/null || true

# ---------------------------------------------------------------------------------------------------- --admin init
if [ -n "$ADMIN" ]; then
    say "Initialising the database and the first admin '$ADMIN' (a random initial password is printed once)"
    rc=0
    capture run_as_user "$PY" -m goose_web --config "$CFG" init --admin "$ADMIN" || rc=$?
    printf '%s\n' "$CAP_OUT"
    if [ "$rc" -ne 0 ]; then die "init failed (exit $rc)"; fi
fi

# ---------------------------------------------------------------------------------------------------- Prompt Guard model
# FIX 2026-12-25 (prompt-guard-model-and-coverage), as install.ps1 does: the Prompt Guard 2 model (about 117 MB, the
# pinned asset of this project's GitHub release prompt-guard-2-22m-onnx-1, SHA-256 checked; the gateway never
# downloads at run time). Without it Prompt Guard runs on Goose's patterns only and the Goose Web guard's classifier
# fails open. A failed download is a warning, not a failure; offline: guard install-model --file <zip>.
say "Prompt Guard 2 model: guard install-model --if-missing (as $USER_NAME)"
rc=0
run_as_user "$PY" -m goose_web --config "$CFG" guard install-model --if-missing || rc=$?
if [ "$rc" -ne 0 ]; then
    warn "the Prompt Guard 2 model is not installed (exit $rc): Prompt Guard runs on Goose's patterns only and the Goose Web guard's classifier fails open until it is - see Next steps below (docs/ADMINISTRATION.md 9.10)"
fi

# ---------------------------------------------------------------------------------------------------- AppArmor
# Needed when the kernel restricts unprivileged user namespaces to profiles
# (/proc/sys/kernel/apparmor_restrict_unprivileged_userns = 1, Ubuntu 24.04+ and derivatives): the MXC
# sandbox executor (lxc-exec) creates user namespaces. Content as shipped with Goose Web.
APPARMOR_FILE=/etc/apparmor.d/goose-web-lxc-exec
say "AppArmor profile: $APPARMOR_FILE"
mkdir -p /etc/apparmor.d
cat > "$APPARMOR_FILE" <<'EOF'
abi <abi/5.0>,
include <tunables/global>

profile goose-web-lxc-exec /opt/goose-web/vendor/mxc/*/lxc-exec flags=(attach_disconnected,mediate_deleted) {
  allow capability,
  allow file rwlkm /{**,},
  allow network,
  allow unix,
  allow ptrace,
  allow signal,
  allow mqueue,
  allow io_uring,
  allow userns,
  allow mount,
  allow umount,
  allow pivot_root,
  allow dbus,
  allow pix /**,
  include if exists <local/goose-web-lxc-exec>
}
EOF
chmod 0644 "$APPARMOR_FILE" 2>/dev/null || true
if command -v apparmor_parser >/dev/null 2>&1; then
    if apparmor_parser -r "$APPARMOR_FILE"; then
        say "Loaded the AppArmor profile goose-web-lxc-exec"
    else
        warn "apparmor_parser -r $APPARMOR_FILE failed; the MXC sandbox needs this profile when /proc/sys/kernel/apparmor_restrict_unprivileged_userns is 1"
    fi
else
    warn "apparmor_parser not found: wrote $APPARMOR_FILE but did not load it (install apparmor, then run: apparmor_parser -r $APPARMOR_FILE)"
fi
if [ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
    say "apparmor_restrict_unprivileged_userns = $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo '?')"
fi

# ---------------------------------------------------------------------------------------------------- upgrade worker
# The Update button (Admin > Settings > Updates) runs scripts/upgrade.sh as the service user. -Detached writes a
# request file <system_dir>/update/request.json; the fixed, root-owned .path unit goose-web-upgrade.path sees it
# and starts the oneshot goose-web-upgrade.service, which runs upgrade-worker.sh as the service user in its own
# cgroup - so the gateway's restart (KillMode=control-group) cannot kill it. The unit's command never changes and
# the request carries only a commit, a wait, a force flag and a log path (security review round 1, finding 1:
# the earlier design let the service account start an arbitrary transient unit through polkit).
UPGRADE_WORKER=/usr/local/lib/goose-web/upgrade-worker.sh
say "Upgrade worker: $UPGRADE_WORKER (+ units goose-web-upgrade.service, goose-web-upgrade.path)"
mkdir -p -- "$(dirname -- "$UPGRADE_WORKER")"
TRUSTED_SRC=""
if trusted_copy upgrade-worker.sh; then
    install -m 0755 -o root -g root "$TRUSTED_SRC" "$UPGRADE_WORKER" || die "could not install $UPGRADE_WORKER"
else
    die "upgrade-worker.sh not found in a root-trusted copy of the project (not in $SCRIPT_DIR, not in $REPO_URL)"
fi
SYS_DIR_FOR_UNITS="$DATA/profiles/_system"
cat > /etc/systemd/system/goose-web-upgrade.service <<EOF
# Goose Web update worker (spec 048): fixed, root-owned oneshot. Triggered by goose-web-upgrade.path when the
# gateway writes $SYS_DIR_FOR_UNITS/update/request.json. Runs the upgrade as the service user, in its own cgroup.
[Unit]
Description=Goose Web update worker
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=$USER_NAME
Group=$USER_NAME
WorkingDirectory=$DIR
Environment=GOOSE_WEB_INSTALL_DIR=$DIR
Environment=GOOSE_WEB_CONFIG=$SYS_DIR_FOR_UNITS/config.yaml
ExecStart=$UPGRADE_WORKER
TimeoutStartSec=0
EOF
cat > /etc/systemd/system/goose-web-upgrade.path <<EOF
# Goose Web update trigger (spec 048): starts goose-web-upgrade.service when the request file appears.
[Unit]
Description=Goose Web update trigger
[Path]
PathExists=$SYS_DIR_FOR_UNITS/update/request.json
Unit=goose-web-upgrade.service
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/goose-web-upgrade.service /etc/systemd/system/goose-web-upgrade.path
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || warn "systemctl daemon-reload failed"
    systemctl enable --now goose-web-upgrade.path || warn "could not enable goose-web-upgrade.path; the Update button's detached upgrade will fall back to a session that the restart may kill"
fi

# ---------------------------------------------------------------------------------------------------- goose-update worker
# Spec 049: the Goose half of Admin > Settings > Updates on Linux. The gateway writes the request file
# <system>/update/goose-request.json (VERSION and LOG only - never a command, a path, a URL or a hash);
# goose-web-goose-update.path sees the file and starts the root-owned oneshot goose-web-goose-update.service, which
# runs goose-update-worker.sh as root. The worker's target binary and release repository are PINNED in this unit
# (GOOSE_UPDATE_BINARY, GOOSE_UPDATE_REPO) - and come ONLY from the operator (--goose-binary PATH /
# --goose-update-repo OWNER/NAME) or the fixed defaults (/usr/local/bin/goose, block/goose). They are never read
# from config.yaml, which the service account owns and could rewrite (security review round 3, finding 1): the
# worker asks GitHub for the newest release of the pinned repository, checks the asset's SHA-256 against the
# release's own digest, checks the binary's --version and renames it over the pinned path as root:root 0755.
GOOSE_UPDATE_WORKER=/usr/local/lib/goose-web/goose-update-worker.sh
GOOSE_UPDATE_BINARY="${GOOSE_UPDATE_BINARY_FLAG:-/usr/local/bin/goose}"
GOOSE_UPDATE_REPO="${GOOSE_UPDATE_REPO_FLAG:-block/goose}"
if ! [[ "$GOOSE_UPDATE_BINARY" =~ ^/[A-Za-z0-9._/@+-]+$ ]] || [[ "$GOOSE_UPDATE_BINARY" == *".."* ]] || [ "$(basename -- "$GOOSE_UPDATE_BINARY")" != "goose" ]; then
    die "invalid --goose-binary '$GOOSE_UPDATE_BINARY': an absolute path ending in /goose (fixed when a root worker is installed)"
fi
if ! [[ "$GOOSE_UPDATE_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    die "invalid --goose-update-repo '$GOOSE_UPDATE_REPO': owner/name of a GitHub repository"
fi
if [ ! -d "$(dirname -- "$GOOSE_UPDATE_BINARY")" ]; then
    warn "$(dirname -- "$GOOSE_UPDATE_BINARY") does not exist: the Goose update worker is pinned to $GOOSE_UPDATE_BINARY and will only work once that folder exists"
fi
say "Goose update worker: $GOOSE_UPDATE_WORKER (+ units goose-web-goose-update.service, goose-web-goose-update.path; binary $GOOSE_UPDATE_BINARY, repo $GOOSE_UPDATE_REPO)"
TRUSTED_SRC=""
if trusted_copy goose-update-worker.sh; then
    install -m 0755 -o root -g root "$TRUSTED_SRC" "$GOOSE_UPDATE_WORKER" || die "could not install $GOOSE_UPDATE_WORKER"
else
    warn "goose-update-worker.sh not found in a root-trusted copy of the project (not in $SCRIPT_DIR, not in $REPO_URL); the Goose update button will stay unavailable on this host"
fi
cat > /etc/systemd/system/goose-web-goose-update.service <<EOF
# Goose binary update worker (spec 049): fixed, root-owned oneshot. Triggered by goose-web-goose-update.path when
# the gateway writes $SYS_DIR_FOR_UNITS/update/goose-request.json. GOOSE_UPDATE_BINARY and GOOSE_UPDATE_REPO are the
# only path and repository this worker will ever use (a request can never change them).
[Unit]
Description=Goose binary update worker
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
Environment=GOOSE_WEB_CONFIG=$SYS_DIR_FOR_UNITS/config.yaml
Environment=GOOSE_UPDATE_BINARY=$GOOSE_UPDATE_BINARY
Environment=GOOSE_UPDATE_REPO=$GOOSE_UPDATE_REPO
ExecStart=$GOOSE_UPDATE_WORKER
TimeoutStartSec=0
EOF
cat > /etc/systemd/system/goose-web-goose-update.path <<EOF
# Goose binary update trigger (spec 049): starts goose-web-goose-update.service when the request file appears.
[Unit]
Description=Goose binary update trigger
[Path]
PathExists=$SYS_DIR_FOR_UNITS/update/goose-request.json
Unit=goose-web-goose-update.service
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/goose-web-goose-update.service /etc/systemd/system/goose-web-goose-update.path
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || warn "systemctl daemon-reload failed"
    systemctl enable --now goose-web-goose-update.path || warn "could not enable goose-web-goose-update.path; the Goose update button cannot install a root-owned goose binary"
fi

# ---------------------------------------------------------------------------------------------------- polkit
# The upgrade worker restarts goose-web.service with "systemctl restart" (its own user, the service user). This
# rule allows the service user that one action on that one unit - restart, start or stop - and nothing else:
# no other unit, no other verb, no transient units.
POLKIT_DIR=/etc/polkit-1/rules.d
POLKIT_FILE="$POLKIT_DIR/50-goose-web.rules"
if [ -d /etc/polkit-1 ] || command -v polkitd >/dev/null 2>&1 || [ -d /usr/lib/polkit-1 ]; then
    say "polkit rule: $POLKIT_FILE (lets $USER_NAME restart/start/stop goose-web.service only)"
    mkdir -p "$POLKIT_DIR"
    cat > "$POLKIT_FILE" <<EOF
// Goose Web (Linux, spec 048): the gateway's own service account (and the update worker running as it) may
// restart, start or stop the goose-web.service unit. Nothing else: no other unit, no other verb, no transient
// units (security review round 1, finding 1).
polkit.addRule(function(action, subject) {
    if (subject.user !== "$USER_NAME") { return; }
    if (action.id === "org.freedesktop.systemd1.manage-units") {
        var unit = action.lookup("unit");
        var verb = action.lookup("verb");
        if (unit === "goose-web.service" && (verb === "restart" || verb === "start" || verb === "stop")) {
            return polkit.Result.YES;
        }
    }
});
EOF
    chmod 0644 "$POLKIT_FILE" 2>/dev/null || true
    systemctl try-reload-or-restart polkit.service >/dev/null 2>&1 || \
        systemctl kill -s HUP polkit.service >/dev/null 2>&1 || \
        warn "could not reload polkit; rebooting (or: systemctl restart polkit) loads $POLKIT_FILE"
else
    warn "polkit not found: without $POLKIT_FILE the Update button's detached upgrade falls back to a detached session that the service restart may kill; see docs/ADMINISTRATION.md (Linux)"
fi

# ---------------------------------------------------------------------------------------------------- systemd
UNIT_DST=/etc/systemd/system/goose-web.service
if [ "$NO_SERVICE" = 1 ]; then
    say "Skipping the systemd unit and the service (--no-service)"
else
    TRUSTED_SRC=""
    if ! trusted_copy goose-web.service; then die "goose-web.service template not found in a root-trusted copy of the project (not in $SCRIPT_DIR, not in $REPO_URL)"; fi
    TMP_UNIT="$(mktemp)" || die "mktemp failed"
    sed -e "s|@DIR@|$DIR|g" -e "s|@DATA@|$DATA|g" -e "s|@USER@|$USER_NAME|g" "$TRUSTED_SRC" > "$TMP_UNIT" || die "could not render the unit from $TRUSTED_SRC"
    install -m 0644 "$TMP_UNIT" "$UNIT_DST" || die "could not install $UNIT_DST"
    rm -f -- "$TMP_UNIT"; TMP_UNIT=""
    say "Installed $UNIT_DST"
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload || warn "systemctl daemon-reload failed"
        systemctl enable --now goose-web.service || die "systemctl enable --now goose-web failed (see: journalctl -u goose-web)"
        say "Enabled and started goose-web.service"
    else
        warn "systemd is not running here: the unit is installed but not enabled; start it with: systemctl daemon-reload && systemctl enable --now goose-web"
    fi
fi

# ---------------------------------------------------------------------------------------------------- next steps
cat <<EOF

Goose Web is installed.

  Code:       $DIR
  Virtualenv: $VENV
  Config:     $CFG
  Data:       $DATA
  User:       $USER_NAME
  Service:    goose-web.service (systemd unit /etc/systemd/system/goose-web.service)

Next steps:
  1. Create the database and the first administrator (prints the initial password once), unless you passed --admin:
       sudo -u $USER_NAME $VENV/bin/python -m goose_web --config $CFG init --admin NAME
     (a chosen password instead of a generated one: add --password-file FILE or --password-file - for stdin)
  2. Install the MXC sandbox executor (needed by sandboxed members; scripts/upgrade.sh also does this):
       sudo -u $USER_NAME $VENV/bin/python -m goose_web --config $CFG sandbox install-mxc --if-missing
  3. If the Prompt Guard 2 model could not be installed above (a WARNING), install it (offline: --file <zip>):
       sudo -u $USER_NAME $VENV/bin/python -m goose_web --config $CFG guard install-model --if-missing
  4. Run the diagnostics:
       sudo -u $USER_NAME $VENV/bin/python -m goose_web --config $CFG check
  5. Open https://<host>:8710/ - the gateway makes its own HTTPS certificate at first start (tls status).
EOF
