#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Control-plane MariaDB replication helper for nftable-missioncontrol.
#
# Keeps the API/database Unix-socket-only: the standby reaches the primary's
# MariaDB through an SSH tunnel bound to 127.0.0.1, never by exposing MariaDB
# on the network.
#
# Usage:
#   sudo ./deploy/replication.sh status [--json]
#   sudo ./deploy/replication.sh init-primary [--server-id N] [--primary-url URL] [--yes]
#   sudo ./deploy/replication.sh bridge [--port 3307]
#   sudo ./deploy/replication.sh tunnel <ssh-target> [--port 3307] [--remote-port 3307] [--ssh-key PATH] [--user USER]
#   sudo ./deploy/replication.sh join-replica --primary-ssh TARGET [--primary-url URL] [--server-id N] [--yes]
#   sudo ./deploy/replication.sh promote [--force --reason TEXT] [--primary-url URL]
#   sudo ./deploy/replication.sh demote [--yes]
#   sudo ./deploy/replication.sh standby
#   sudo ./deploy/replication.sh activate
#
# Files:
#   /etc/nftmc/replication.cnf                              (0600)
#   /etc/mysql/mariadb.conf.d/99-nftmc-replication.cnf
#   /etc/systemd/system/nftmc-replication-tunnel.service
#
set -euo pipefail

CONF="/etc/nftmc/replication.cnf"
MYCNF="/etc/mysql/mariadb.conf.d/99-nftmc-replication.cnf"
TUNNEL_UNIT="/etc/systemd/system/nftmc-replication-tunnel.service"
SITE_AVAILABLE="/etc/nginx/sites-available/nftmc"
SITE_ENABLED="/etc/nginx/sites-enabled/nftmc"
DB_NAME="nftmc"
FENCE_CONFIG="${FENCE_CONFIG:-/etc/nftmc/fence.cnf}"
VIP_CONF="${VIP_CONF:-/etc/nftmc/vip.cnf}"
HA_LOCK="/run/nftmc-ha.lock"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ROLE=""
SERVER_ID=""
PRIMARY_SSH=""
PRIMARY_URL=""
TUNNEL_PORT="3307"
REPL_USER="repl"
REPL_PASSWORD=""
PROMOTED_AT=""

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

need_root() { [[ ${EUID} -eq 0 ]] || die "Run as root (sudo)."; }

# Host-key policy: pin via NFTMC_KNOWN_HOSTS when provided; otherwise
# accept-new (TOFU) with a warning, since these channels carry DB dumps and
# root commands.
SSH_HOSTKEY_OPTS=()
SSH_HOSTKEY_UNIT_OPTS=""
setup_hostkey_opts() {
    if [[ -n "${NFTMC_KNOWN_HOSTS:-}" ]]; then
        [[ -f "$NFTMC_KNOWN_HOSTS" ]] || die "NFTMC_KNOWN_HOSTS not found: $NFTMC_KNOWN_HOSTS"
        local re_unsafe='[[:space:]"'"'"'\\]'
        if [[ "$NFTMC_KNOWN_HOSTS" =~ $re_unsafe ]]; then
            die "NFTMC_KNOWN_HOSTS path contains unsafe characters"
        fi
        SSH_HOSTKEY_OPTS=(-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$NFTMC_KNOWN_HOSTS")
        SSH_HOSTKEY_UNIT_OPTS="-o StrictHostKeyChecking=yes -o UserKnownHostsFile=${NFTMC_KNOWN_HOSTS}"
    else
        SSH_HOSTKEY_OPTS=(-o StrictHostKeyChecking=accept-new)
        SSH_HOSTKEY_UNIT_OPTS="-o StrictHostKeyChecking=accept-new"
        warn "SSH host keys are accepted on first use (TOFU); set NFTMC_KNOWN_HOSTS to pin them"
    fi
}

load_conf() {
    if [[ -f "$CONF" ]]; then
        local owner mode
        owner=$(stat -c %U "$CONF" 2>/dev/null || echo unknown)
        mode=$(stat -c %a "$CONF" 2>/dev/null || echo 777)
        [[ "$owner" == "root" ]] || die "$CONF must be owned by root (is $owner)"
        (( (8#$mode & 8#022) == 0 )) || die "$CONF must not be group/other writable (mode $mode)"
        # shellcheck disable=SC1090
        source "$CONF"
    fi
}

acquire_ha_lock() {
    [[ "${NFTMC_HA_LOCK_HELD:-0}" == "1" ]] && return 0
    exec 8>"$HA_LOCK"
    flock -n 8 || die "another HA operation is running"
    export NFTMC_HA_LOCK_HELD=1
}

set_replica_read_only() {
    local want="$1"
    [[ -f "$MYCNF" ]] || return 0
    if grep -qE '^[[:space:]]*read_only' "$MYCNF"; then
        sed -i -E "s|^[[:space:]]*read_only.*|read_only = ${want}|" "$MYCNF"
    else
        printf 'read_only = %s\n' "$want" >> "$MYCNF"
    fi
}

wait_for_relay_drain() {
    local timeout="${1:-30}"
    local deadline=$((SECONDS + timeout)) data sql lag state
    while (( SECONDS < deadline )); do
        data=$(dbql -e "SHOW REPLICA STATUS\\G" 2>/dev/null || true)
        [[ -z "$data" ]] && return 0
        sql=$(replica_field "Slave_SQL_Running" "Replica_SQL_Running" "$data")
        lag=$(replica_field "Seconds_Behind_Master" "Seconds_Behind_Source" "$data")
        state=$(replica_field "Slave_SQL_Running_State" "Replica_SQL_Running_State" "$data")
        if [[ "$sql" == "Yes" && ( "$lag" == "0" || "$state" == *"has read all relay log"* ) ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

write_conf() {
    install -d -m 0755 /etc/nftmc
    {
        echo "# nftmc control-plane replication settings (generated)"
        local var
        for var in ROLE SERVER_ID PRIMARY_SSH PRIMARY_URL TUNNEL_PORT \
                   REPL_USER REPL_PASSWORD PROMOTED_AT; do
            if [[ -n "${!var:-}" ]]; then
                printf '%s=%q\n' "$var" "${!var}"
            fi
        done
    } > "$CONF"
    chmod 0600 "$CONF"
}

sql()  { mariadb -u root "$@"; }
dbq()  { mariadb -u root -N -B "$@"; }
# Like dbq but keeps column names (needed for SHOW ... STATUS\G parsing).
dbql() { mariadb -u root -B "$@"; }

wait_for_mariadb() {
    for _ in $(seq 1 30); do
        if mariadb-admin -u root ping >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    die "MariaDB did not become ready"
}

derive_server_id() {
    local base="${1:-100}"
    local ip
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    local octet=1
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.([0-9]+)$ ]]; then octet="${BASH_REMATCH[1]}"; fi
    echo $((base + octet))
}

valid_server_id() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 4294967295 ))
}

confirm() {
    local prompt="$1" yes="${2:-0}"
    [[ "$yes" -eq 1 ]] && return 0
    [[ -t 0 ]] || die "$prompt (re-run with --yes in non-interactive mode)"
    local answer
    read -r -p "$prompt [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]]
}

replica_field() {
    local key="$1" alt="$2" data="$3"
    local value
    value=$(printf '%s\n' "$data" | awk -F': ' -v k="$key" '{n=$1; sub(/^[ \t]+/,"",n)} n==k {print $2; exit}')
    if [[ -z "$value" && -n "$alt" ]]; then
        value=$(printf '%s\n' "$data" | awk -F': ' -v k="$alt" '{n=$1; sub(/^[ \t]+/,"",n)} n==k {print $2; exit}')
    fi
    printf '%s' "$value"
}

collect_status() {
    local info
    info=$(dbq -e "SELECT @@server_id, @@read_only, @@log_bin, @@binlog_format, @@gtid_binlog_pos, @@gtid_slave_pos" 2>/dev/null || true)
    IFS=$'\t' read -r ST_SERVER_ID ST_READ_ONLY ST_LOG_BIN ST_FORMAT ST_GTID_BINLOG ST_GTID_SLAVE <<< "$info"
    ST_MASTER=$(dbq -e "SHOW MASTER STATUS" 2>/dev/null || true)
    ST_REPLICA=$(dbql -e "SHOW REPLICA STATUS\\G" 2>/dev/null || true)
    ST_IO=$(replica_field "Slave_IO_Running" "Replica_IO_Running" "$ST_REPLICA")
    ST_SQL=$(replica_field "Slave_SQL_Running" "Replica_SQL_Running" "$ST_REPLICA")
    ST_LAG=$(replica_field "Seconds_Behind_Master" "Seconds_Behind_Source" "$ST_REPLICA")
    ST_ERR=$(replica_field "Last_Error" "Last_SQL_Error" "$ST_REPLICA")
    ST_ROLE="standalone"
    if [[ -n "$ST_REPLICA" ]]; then ST_ROLE="standby"
    elif [[ "$ST_LOG_BIN" == "1" ]]; then ST_ROLE="primary"; fi
}

json_escape() {
    local s="$1"
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/ }
    s=${s//$'\t'/ }
    printf '%s' "$s"
}

print_status() {
    collect_status
    if [[ "${1:-}" == "--json" ]]; then
        printf '{'
        printf '"role":"%s",' "$(json_escape "$ST_ROLE")"
        printf '"configured_role":"%s",' "$(json_escape "${ROLE:-}")"
        printf '"server_id":%s,' "${ST_SERVER_ID:-0}"
        printf '"read_only":%s,' "$([[ "$ST_READ_ONLY" == "1" ]] && echo true || echo false)"
        printf '"log_bin":%s,' "$([[ "$ST_LOG_BIN" == "1" ]] && echo true || echo false)"
        printf '"binlog_format":"%s",' "$(json_escape "$ST_FORMAT")"
        printf '"gtid_binlog_pos":"%s",' "$(json_escape "$ST_GTID_BINLOG")"
        printf '"gtid_slave_pos":"%s",' "$(json_escape "$ST_GTID_SLAVE")"
        printf '"replica_io_running":"%s",' "$(json_escape "$ST_IO")"
        printf '"replica_sql_running":"%s",' "$(json_escape "$ST_SQL")"
        printf '"seconds_behind":%s,' "${ST_LAG:-0}"
        printf '"last_error":"%s"' "$(json_escape "$ST_ERR")"
        printf '}\n'
        return 0
    fi
    echo "Role (detected):   $ST_ROLE"
    echo "Role (configured): ${ROLE:-<none>}"
    echo "Server id:         ${ST_SERVER_ID:-?}"
    echo "read_only:         ${ST_READ_ONLY:-?}"
    echo "log_bin:           ${ST_LOG_BIN:-?} (${ST_FORMAT:-?})"
    echo "GTID binlog pos:   ${ST_GTID_BINLOG:-<empty>}"
    echo "GTID slave pos:    ${ST_GTID_SLAVE:-<empty>}"
    if [[ -n "$ST_REPLICA" ]]; then
        echo "Replica IO/SQL:    ${ST_IO:-?} / ${ST_SQL:-?}"
        echo "Seconds behind:    ${ST_LAG:-?}"
        [[ -n "$ST_ERR" ]] && echo "Last error:        $ST_ERR"
    fi
    if [[ -n "$ST_MASTER" ]]; then
        echo "Master binlog:     $ST_MASTER"
    fi
    if [[ -n "$PRIMARY_SSH" ]]; then echo "Primary SSH:       $PRIMARY_SSH"; fi
    if [[ -n "$PRIMARY_URL" ]]; then echo "Primary URL:       $PRIMARY_URL"; fi
}

cmd_status() {
    need_root
    load_conf
    print_status "${1:-}"
}

cmd_init_primary() {
    local yes=0 server_id="" primary_url=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --server-id) server_id="${2:-}"; shift 2 ;;
            --primary-url) primary_url="${2:-}"; shift 2 ;;
            --yes|-y) yes=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    load_conf
    if ! confirm "Enable MariaDB binary logging and GTID on this host?" "$yes"; then
        die "Aborted"
    fi
    if [[ -z "$server_id" ]]; then
        if valid_server_id "${SERVER_ID:-}"; then server_id="$SERVER_ID"; else server_id=$(derive_server_id 100); fi
    fi
    valid_server_id "$server_id" || die "Invalid --server-id"
    SERVER_ID="$server_id"
    [[ -n "$primary_url" ]] && PRIMARY_URL="$primary_url"
    ROLE="primary"

    install -d -m 0755 -o mysql -g mysql /var/log/mysql
    cat > "$MYCNF" <<EOF
[mysqld]
# Managed by deploy/replication.sh - control-plane replication
server-id = ${SERVER_ID}
log_bin = /var/log/mysql/mariadb-bin
binlog_format = ROW
gtid_strict_mode = 1
log_slave_updates = 1
expire_logs_days = 7
max_binlog_size = 256M
EOF
    chmod 0644 "$MYCNF"

    log "Restarting MariaDB with binary logging..."
    systemctl restart mariadb
    wait_for_mariadb

    if [[ -z "$REPL_PASSWORD" ]]; then
        REPL_PASSWORD=$(openssl rand -hex 24)
    fi
    # All replication traffic arrives via the SSH tunnel bound to 127.0.0.1,
    # so the replication user only needs access from localhost — not from any
    # host (%).
    sql -e "CREATE USER IF NOT EXISTS '${REPL_USER}'@'127.0.0.1' IDENTIFIED BY '${REPL_PASSWORD}';
            ALTER USER '${REPL_USER}'@'127.0.0.1' IDENTIFIED BY '${REPL_PASSWORD}';
            GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO '${REPL_USER}'@'127.0.0.1';
            FLUSH PRIVILEGES;"
    write_conf
    if command -v socat >/dev/null 2>&1; then
        cmd_bridge --port 3307
    else
        warn "socat not installed; install it and run: replication.sh bridge"
    fi
    log "Primary configured (server-id ${SERVER_ID})."
    print_status
}

cmd_bridge() {
    local port="3307"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port) port="${2:-}"; shift 2 ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    [[ "$port" =~ ^[0-9]+$ ]] || die "Invalid port"
    command -v socat >/dev/null || die "socat not installed (apt-get install socat)"
    cat > /etc/systemd/system/nftmc-replication-bridge.service <<EOF
[Unit]
Description=nftmc replication bridge (loopback TCP to MariaDB socket)
After=mariadb.service

[Service]
ExecStart=/usr/bin/socat TCP-LISTEN:${port},bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/mysqld/mysqld.sock
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now nftmc-replication-bridge
    log "Loopback bridge listening on 127.0.0.1:${port} -> MariaDB Unix socket"
}

cmd_tunnel() {
    local target="${1:-}" port="3307" remote_port="3307" key="" run_user="root"
    [[ -n "$target" ]] || die "Usage: replication.sh tunnel <ssh-target> [--port P] [--remote-port P] [--ssh-key PATH] [--user USER]"
    shift
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port) port="${2:-}"; shift 2 ;;
            --remote-port) remote_port="${2:-}"; shift 2 ;;
            --ssh-key) key="${2:-}"; shift 2 ;;
            --user) run_user="${2:-}"; shift 2 ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    load_conf
    setup_hostkey_opts
    # Validate every value that is interpolated into the root-owned unit file:
    # newlines/quotes/spaces could inject arbitrary systemd directives.
    [[ "$port" =~ ^[0-9]+$ ]] || die "Invalid port"
    [[ "$remote_port" =~ ^[0-9]+$ ]] || die "Invalid remote port"
    (( port >= 1 && port <= 65535 )) || die "Port must be 1-65535"
    (( remote_port >= 1 && remote_port <= 65535 )) || die "Remote port must be 1-65535"
    [[ "$run_user" =~ ^[A-Za-z0-9_-]+$ ]] || die "Invalid run user"
    local re_target='^[A-Za-z0-9._@:%=-]+$|^\[[0-9A-Fa-f:]+\](:[0-9]+)?$'
    [[ "$target" =~ $re_target ]] || die "Invalid SSH target"
    [[ "$target" != -* ]] || die "Invalid SSH target (must not start with '-')"
    if [[ -n "$key" ]]; then
        [[ "$key" == /* ]] || die "SSH key must be an absolute path"
        [[ -f "$key" ]] || die "SSH key not found: $key"
        local re_unsafe='[[:space:]"'"'"'\\]'
        if [[ "$key" =~ $re_unsafe ]]; then die "Invalid SSH key path"; fi
    fi
    local keyopt=""
    [[ -n "$key" ]] && keyopt="-i ${key}"

    cat > "$TUNNEL_UNIT" <<EOF
[Unit]
Description=nftmc replication tunnel to ${target}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${run_user}
ExecStart=/usr/bin/ssh -N -o BatchMode=yes ${SSH_HOSTKEY_UNIT_OPTS} -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 ${keyopt} -L 127.0.0.1:${port}:127.0.0.1:${remote_port} ${target}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now nftmc-replication-tunnel
    sleep 1
    if ss -ltn | grep -q "127.0.0.1:${port} "; then
        PRIMARY_SSH="$target"
        TUNNEL_PORT="$port"
        write_conf
        log "Tunnel listening on 127.0.0.1:${port} -> ${target}:${remote_port}"
    else
        systemctl status nftmc-replication-tunnel --no-pager || true
        die "Tunnel did not open (check SSH key auth to ${target})"
    fi
}

vip_control() {
    local action="$1"
    local vip_sh="${SCRIPT_DIR}/vip.sh"
    if [[ ! -x "$vip_sh" ]]; then
        # vip.sh must be co-located with this script (see AUTO-FAILOVER.md).
        # Stay quiet for pure-replication setups, but never silently swallow a
        # configured VIP: that would promote the database without moving the
        # address and leave clients pointed at a dead primary.
        if [[ -f "$VIP_CONF" ]]; then
            warn "vip.sh not found next to replication.sh; VIP '$action' SKIPPED - co-locate deploy/vip.sh (see AUTO-FAILOVER.md)"
        fi
        return 0
    fi
    if [[ "$action" != "set-priority" && ! -f "$VIP_CONF" ]]; then return 0; fi
    "$vip_sh" "$@" || warn "vip.sh $action failed"
}

cmd_standby() {
    log "Putting the panel in standby mode..."
    systemctl disable --now nftmc-api 2>/dev/null || true
    if [[ -L "$SITE_ENABLED" ]]; then
        rm -f "$SITE_ENABLED"
        if nginx -t >/dev/null 2>&1; then systemctl reload nginx || true; fi
    fi
    vip_control deactivate
}

cmd_activate() {
    if [[ -f "$SITE_AVAILABLE" ]]; then
        ln -sf "$SITE_AVAILABLE" "$SITE_ENABLED"
        nginx -t
        systemctl reload nginx 2>/dev/null || systemctl restart nginx
    fi
    systemctl enable --now nftmc-api
    sleep 1
    systemctl is-active --quiet nftmc-api || die "nftmc-api failed to start"
    vip_control activate
}

cmd_join_replica() {
    local yes=0 server_id="" primary_ssh="" primary_url="" ssh_key=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --primary-ssh) primary_ssh="${2:-}"; shift 2 ;;
            --primary-url) primary_url="${2:-}"; shift 2 ;;
            --server-id) server_id="${2:-}"; shift 2 ;;
            --ssh-key) ssh_key="${2:-}"; shift 2 ;;
            --yes|-y) yes=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    load_conf
    setup_hostkey_opts
    [[ -n "$primary_ssh" ]] && PRIMARY_SSH="$primary_ssh"
    [[ -n "$primary_url" ]] && PRIMARY_URL="$primary_url"
    [[ -n "$PRIMARY_SSH" ]] || die "--primary-ssh is required (e.g. dev@192.168.122.10)"
    # The SSH target ends up in root shell commands: whitelist its characters.
    local re_target='^[A-Za-z0-9._@:%=-]+$|^\[[0-9A-Fa-f:]+\](:[0-9]+)?$'
    [[ "$PRIMARY_SSH" =~ $re_target ]] || die "Invalid --primary-ssh target"
    [[ "$PRIMARY_SSH" != -* ]] || die "Invalid --primary-ssh target (must not start with '-')"
    if [[ -n "$ssh_key" ]]; then
        [[ "$ssh_key" == /* && -f "$ssh_key" ]] || die "Invalid --ssh-key path"
    fi
    [[ -n "$REPL_PASSWORD" ]] || die "Replication credentials missing: copy /etc/nftmc/replication.cnf from the primary first"

    if [[ -z "$server_id" ]]; then server_id=$(derive_server_id 200); fi
    valid_server_id "$server_id" || die "Invalid --server-id"
    SERVER_ID="$server_id"
    ROLE="standby"

    ss -ltn | grep -q "127.0.0.1:${TUNNEL_PORT} " || \
        die "No tunnel on 127.0.0.1:${TUNNEL_PORT}; run: replication.sh tunnel ${PRIMARY_SSH}"

    cmd_standby

    install -d -m 0755 -o mysql -g mysql /var/log/mysql
    cat > "$MYCNF" <<EOF
[mysqld]
# Managed by deploy/replication.sh - standby replica
server-id = ${SERVER_ID}
log_bin = /var/log/mysql/mariadb-bin
binlog_format = ROW
gtid_strict_mode = 1
log_slave_updates = 1
read_only = 1
relay_log = /var/log/mysql/mariadb-relay
expire_logs_days = 7
max_binlog_size = 256M
EOF
    chmod 0644 "$MYCNF"
    log "Restarting MariaDB as a replica..."
    systemctl restart mariadb
    wait_for_mariadb

    if ! confirm "Replace the local ${DB_NAME} database with a dump from ${PRIMARY_SSH}?" "$yes"; then
        die "Aborted before seeding"
    fi
    # World-readable /tmp with a predictable name would leak password hashes
    # and session tokens (and allow symlink races as root): use mktemp + umask.
    local dump
    dump=$(umask 077; mktemp /tmp/nftmc-replica-dump.XXXXXXXXXX.sql)
    trap 'rm -f "$dump"' EXIT
    local keyopt=()
    [[ -n "$ssh_key" ]] && keyopt=(-i "$ssh_key")
    log "Dumping ${DB_NAME} from ${PRIMARY_SSH}..."
    # shellcheck disable=SC2086
    ssh -o BatchMode=yes "${SSH_HOSTKEY_OPTS[@]}" "${keyopt[@]}" "$PRIMARY_SSH" \
        "sudo mariadb-dump -u root --single-transaction --routines --triggers --events --gtid --master-data=1 --databases ${DB_NAME}" > "$dump"
    chmod 0600 "$dump"
    log "Importing dump..."
    # Clear local GTID state and do not write the imported rows into our binlog:
    # the dump carries the primary's GTID position.
    sql -e "STOP SLAVE; RESET SLAVE ALL; RESET MASTER; SET GLOBAL gtid_slave_pos='';"
    { echo "SET sql_log_bin=0;"; cat "$dump"; } | sql
    rm -f "$dump"
    trap - EXIT

    log "Configuring replication from the tunnel..."
    sql -e "STOP SLAVE; RESET SLAVE ALL;
            CHANGE MASTER TO MASTER_HOST='127.0.0.1', MASTER_PORT=${TUNNEL_PORT},
                MASTER_USER='${REPL_USER}', MASTER_PASSWORD='${REPL_PASSWORD}',
                MASTER_USE_GTID=current_pos;
            START SLAVE;"
    write_conf
    sleep 1
    print_status
}

cmd_promote() {
    local force=0 reason="" url=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --force) force=1; shift ;;
            --reason) reason="${2:-}"; shift 2 ;;
            --primary-url) url="${2:-}"; shift 2 ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    load_conf
    acquire_ha_lock
    [[ -n "$url" ]] && PRIMARY_URL="$url"
    local check_url="$PRIMARY_URL"
    if [[ -z "$check_url" && -n "$PRIMARY_SSH" ]]; then
        check_url="http://${PRIMARY_SSH#*@}/api/v1/health"
    fi
    if [[ -n "$check_url" ]]; then
        if curl -fsS --max-time 3 "$check_url" >/dev/null 2>&1; then
            if [[ "$force" -ne 1 ]]; then
                die "Primary still answers at ${check_url}; fence it first or use --force"
            fi
            warn "Primary still answers at ${check_url}; promoting anyway (--force)"
        fi
    fi

    # Fencing is mandatory when configured. Promotion without any proof that
    # the old primary is down requires an explicit, logged emergency override.
    local fenced=0
    if [[ -f "$FENCE_CONFIG" ]]; then
        [[ -x "${SCRIPT_DIR}/fence.sh" ]] || die "Fence config exists but ${SCRIPT_DIR}/fence.sh is missing"
        export FENCE_CONFIG
        if [[ "$force" -ne 1 ]]; then
            log "Fencing the old primary before promotion..."
            "${SCRIPT_DIR}/fence.sh" off || die "Fencing failed; refusing to promote"
            "${SCRIPT_DIR}/fence.sh" verify-off || die "Cannot verify the old primary is off; refusing to promote"
            if [[ -n "$check_url" ]] && curl -fsS --max-time 3 "$check_url" >/dev/null 2>&1; then
                die "Primary still answers at ${check_url} after fencing; refusing to promote"
            fi
            fenced=1
        else
            warn "Skipping fencing because --force was given"
        fi
    fi

    if [[ "$fenced" -ne 1 ]]; then
        if [[ -n "$check_url" ]] && ! curl -fsS --max-time 3 "$check_url" >/dev/null 2>&1; then
            log "Old primary unreachable at ${check_url}; proceeding without STONITH"
        elif [[ "$force" -eq 1 && -n "$reason" ]]; then
            warn "EMERGENCY promotion without verified fencing: ${reason}"
            logger -t nftmc-replication --priority=err "EMERGENCY promotion without fencing: ${reason}" || true
        else
            die "Cannot verify the old primary is down and no fencing was performed. Configure $FENCE_CONFIG, or use --force --reason \"...\" for an explicit emergency promotion."
        fi
    fi
    if [[ "$fenced" -eq 1 ]]; then
        FENCE_CONFIG="$FENCE_CONFIG" "${SCRIPT_DIR}/fence.sh" hold || \
            warn "the fence backend does not support a keep-off policy"
    fi

    log "Waiting for the relay log to drain..."
    wait_for_relay_drain 30 || die "Relay log did not drain; not promoting (the old primary stays fenced)"

    log "Promoting this host to primary..."
    sql -e "STOP SLAVE; RESET SLAVE ALL;
            SET GLOBAL read_only=OFF;
            SET GLOBAL super_read_only=OFF;" 2>/dev/null || \
        sql -e "STOP SLAVE; RESET SLAVE ALL; SET GLOBAL read_only=OFF;"
    set_replica_read_only 0
    vip_control set-priority 200
    ROLE="primary"
    # Persisted indirectly through write_conf()'s ${!var} lookup.
    # shellcheck disable=SC2034
    PROMOTED_AT=$(date -Is)
    write_conf
    cmd_activate
    log "Promoted. Update DNS/VIP and point clients at this host."
    print_status
}

cmd_demote() {
    local yes=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --yes|-y) yes=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    load_conf
    acquire_ha_lock
    confirm "Demote this control plane to standby?" "$yes" || die "Aborted"
    cmd_standby
    sql -e "SET GLOBAL super_read_only=ON;" 2>/dev/null || true
    sql -e "SET GLOBAL read_only=ON;"
    set_replica_read_only 1
    vip_control set-priority 100
    ROLE="standby"
    write_conf
    log "Demoted; rejoin with join-replica against the new primary."
}

main() {
    local cmd="${1:-}"
    [[ -n "$cmd" ]] || { sed -n '2,30p' "$0"; exit 1; }
    shift || true
    case "$cmd" in
        status)       cmd_status "$@" ;;
        init-primary) cmd_init_primary "$@" ;;
        bridge)       cmd_bridge "$@" ;;
        tunnel)       cmd_tunnel "$@" ;;
        join-replica) cmd_join_replica "$@" ;;
        promote)      cmd_promote "$@" ;;
        demote)       cmd_demote "$@" ;;
        standby)      need_root; load_conf; cmd_standby ;;
        activate)     need_root; load_conf; cmd_activate ;;
        *) die "Unknown command: $cmd" ;;
    esac
}

# Run only when executed directly; when sourced (e.g. by the test suite) the
# functions are exposed without invoking main.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
