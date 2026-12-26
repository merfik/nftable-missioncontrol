#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Remote commands intentionally expand local values on the client side.
# shellcheck disable=SC2029
#
# keepalived VIP management for the nftable-missioncontrol control plane.
#
# This manages the virtual IP ONLY. Automatic failover is intentionally
# disabled: keepalived never promotes a host. A host may hold the VIP only
# while its nftmc-api is active, and promotion is always the manual
# `deploy/replication.sh promote` step. Do not enable automatic promotion
# until a hardware/hypervisor fencing (STONITH) mechanism is integrated.
#
# Usage (run on the primary):
#   sudo ./deploy/vip.sh init <vip> --peer <user@standby> [options]
#   sudo ./deploy/vip.sh activate     # after a manual promotion
#   sudo ./deploy/vip.sh deactivate   # before demoting / rejoining
#   sudo ./deploy/vip.sh set-priority 200
#   sudo ./deploy/vip.sh status
#   sudo ./deploy/vip.sh remove
#
# Options for init:
#   --peer USER@HOST       SSH target of the standby (uses sudo there)
#   --ssh-key PATH         SSH key for the peer
#   --interface IF         Local interface (default: autodetect)
#   --peer-interface IF    Standby interface (default: same as local)
#   --prefix LEN           VIP prefix length (default: autodetect, else 24)
#   --vrid N               VRRP router id, 1-255 (default: 51)
#   --auth PASS            VRRP password, max 8 chars (default: random)
#   --force                Allow a VIP that already answers ping
#
set -euo pipefail

CONF="/etc/nftmc/vip.cnf"
KEEPALIVED_CONF="/etc/keepalived/keepalived.conf"
NOTIFY_SCRIPT="/usr/local/bin/nftmc-vip-notify.sh"

VIP=""
PEER=""
SSH_KEY=""
INTERFACE=""
PEER_INTERFACE=""
PREFIX=""
VRID="51"
AUTH=""
FORCE=0
SSH_OPTS=()

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die()  { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

need_root() { [[ ${EUID} -eq 0 ]] || die "Run as root (sudo)."; }

load_conf() {
    if [[ -f "$CONF" ]]; then
        # shellcheck disable=SC1090
        source "$CONF"
    fi
}

write_conf_file() {
    local path="$1"
    {
        echo "# nftmc VIP settings (managed by deploy/vip.sh)"
        printf 'VIP=%q\n' "$VIP"
        printf 'VRID=%q\n' "$VRID"
        printf 'AUTH=%q\n' "$AUTH"
        printf 'INTERFACE=%q\n' "$INTERFACE"
        printf 'PEER=%q\n' "$PEER"
        printf 'SSH_KEY=%q\n' "$SSH_KEY"
        printf 'PEER_IP=%q\n' "$PEER_IP"
        printf 'PEER_INTERFACE=%q\n' "$PEER_INTERFACE"
        printf 'PREFIX=%q\n' "$PREFIX"
    } > "$path"
    chmod 0600 "$path"
}

setup_ssh_opts() {
    # Host-key policy: pin via NFTMC_KNOWN_HOSTS when provided; otherwise
    # accept-new (TOFU) with a warning, since this channel carries DB dumps
    # and root commands.
    if [[ -n "${NFTMC_KNOWN_HOSTS:-}" ]]; then
        [[ -f "$NFTMC_KNOWN_HOSTS" ]] || die "NFTMC_KNOWN_HOSTS not found: $NFTMC_KNOWN_HOSTS"
        SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$NFTMC_KNOWN_HOSTS")
    else
        SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new)
        warn "SSH host keys are accepted on first use (TOFU); set NFTMC_KNOWN_HOSTS to pin them"
    fi
    [[ -n "$SSH_KEY" ]] && SSH_OPTS+=(-i "$SSH_KEY")
}

remote() {
    ssh "${SSH_OPTS[@]}" "$PEER" "$@"
}

local_ip_towards() {
    ip -4 route get "$1" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

iface_for_ip() {
    ip -o -4 addr show | awk -v ip="$1" '$4 ~ ("^" ip "/") {print $2; exit}'
}

detect_prefix() {
    ip -o -4 addr show dev "$INTERFACE" | awk '{print $4; exit}' | cut -d/ -f2
}

install_notify_script() {
    cat > "$NOTIFY_SCRIPT" <<'EOF'
#!/usr/bin/env bash
# keepalived notify hook - never promotes a host.
state="${1:-unknown}"
logger -t nftmc-vip "VIP ${state} on $(hostname); automatic promotion is disabled - promote manually with deploy/replication.sh promote"
EOF
    chmod 0755 "$NOTIFY_SCRIPT"
}

render_keepalived_conf() {
    local priority="$1" src_ip="$2" peer_ip="$3" iface="$4" hostname="$5"
    cat <<EOF
# Managed by deploy/vip.sh
#
# AUTOMATIC FAILOVER IS DISABLED.
# keepalived moves the VIP only between hosts whose nftmc-api is active.
# Promotion of a standby is always manual (deploy/replication.sh promote)
# and automatic promotion must stay off until hardware/hypervisor fencing
# (STONITH) is integrated.

global_defs {
    router_id nftmc-${hostname}
    enable_script_security
    script_user root
}

vrrp_script chk_panel {
    script "/usr/bin/systemctl is-active --quiet nftmc-api"
    interval 2
    fall 3
    rise 2
    weight -200
}

vrrp_instance NFTMC {
    state BACKUP
    interface ${iface}
    virtual_router_id ${VRID}
    priority ${priority}
    advert_int 1
    nopreempt

    unicast_src_ip ${src_ip}
    unicast_peer {
        ${peer_ip}
    }

    authentication {
        auth_type PASS
        auth_pass ${AUTH}
    }

    virtual_ipaddress {
        ${VIP}/${PREFIX} dev ${iface}
    }

    track_script {
        chk_panel
    }

    notify_master "${NOTIFY_SCRIPT} MASTER"
    notify_backup "${NOTIFY_SCRIPT} BACKUP"
    notify_fault  "${NOTIFY_SCRIPT} FAULT"
}
EOF
}

cmd_init() {
    VIP="${1:-}"
    [[ -n "$VIP" ]] || die "Usage: vip.sh init <vip> --peer user@standby"
    shift
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --peer) PEER="${2:-}"; shift 2 ;;
            --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
            --interface) INTERFACE="${2:-}"; shift 2 ;;
            --peer-interface) PEER_INTERFACE="${2:-}"; shift 2 ;;
            --prefix) PREFIX="${2:-}"; shift 2 ;;
            --vrid) VRID="${2:-}"; shift 2 ;;
            --auth) AUTH="${2:-}"; shift 2 ;;
            --force) FORCE=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    need_root
    [[ -n "$PEER" ]] || die "--peer user@standby is required"
    setup_ssh_opts
    [[ "$VIP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid IPv4 VIP"
    if ! [[ "$VRID" =~ ^[0-9]+$ ]] || (( VRID < 1 || VRID > 255 )); then
        die "VRID must be 1-255"
    fi

    # Every value below ends up in a root-owned keepalived.conf or a root
    # remote shell command: whitelist characters before interpolation.
    local re_peer='^[A-Za-z0-9._@:%=-]+$|^\[[0-9A-Fa-f:]+\](:[0-9]+)?$'
    [[ "$PEER" =~ $re_peer ]] || die "Invalid --peer target"
    [[ "$PEER" != -* ]] || die "Invalid --peer target (must not start with '-')"
    if [[ -n "$SSH_KEY" ]]; then
        [[ "$SSH_KEY" == /* && -f "$SSH_KEY" ]] || die "Invalid --ssh-key path"
        local re_unsafe='[[:space:]"'"'"'\\]'
        if [[ "$SSH_KEY" =~ $re_unsafe ]]; then die "Invalid --ssh-key path"; fi
    fi
    [[ -z "$INTERFACE" || "$INTERFACE" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "Invalid --interface"
    [[ -z "$PEER_INTERFACE" || "$PEER_INTERFACE" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "Invalid --peer-interface"
    if [[ -n "$PREFIX" ]]; then
        [[ "$PREFIX" =~ ^[0-9]{1,2}$ ]] || die "Invalid --prefix"
        (( PREFIX <= 32 )) || die "Invalid --prefix"
    fi
    [[ -z "$AUTH" || "$AUTH" =~ ^[A-Za-z0-9]{1,8}$ ]] || die "Invalid --auth (A-Za-z0-9, max 8)"

    command -v keepalived >/dev/null 2>&1 || apt-get install -y keepalived >/dev/null

    PEER_IP=$(remote "hostname -I" | awk '{print $1}')
    [[ -n "$PEER_IP" ]] || die "Cannot determine peer IP"
    [[ "$PEER_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "Unexpected peer IP from standby"
    local octet
    for octet in ${PEER_IP//./ }; do
        # 10# forces base 10 (a leading-zero octet would be read as octal).
        (( 10#$octet <= 255 )) || die "Invalid peer IP from standby"
    done
    LOCAL_IP=$(local_ip_towards "$PEER_IP")
    [[ -n "$LOCAL_IP" ]] || die "Cannot determine local IP towards $PEER_IP"
    [[ -n "$INTERFACE" ]] || INTERFACE=$(iface_for_ip "$LOCAL_IP")
    [[ -n "$INTERFACE" ]] || die "Cannot determine local interface; pass --interface"
    [[ -n "$PEER_INTERFACE" ]] || PEER_INTERFACE="$INTERFACE"
    [[ -n "$PREFIX" ]] || PREFIX=$(detect_prefix)
    [[ -n "$PREFIX" ]] || PREFIX=24

    if [[ -z "$AUTH" ]]; then AUTH=$(openssl rand -hex 4); fi
    [[ ${#AUTH} -le 8 ]] || die "VRRP auth password must be at most 8 characters"

    if ping -c1 -W1 "$VIP" >/dev/null 2>&1; then
        [[ "$FORCE" -eq 1 ]] || die "$VIP already answers ping; use --force if it is stale"
        warn "$VIP already answers ping (forced)"
    fi

    log "Configuring keepalived: primary ${LOCAL_IP} (${INTERFACE}), standby ${PEER_IP} (${PEER_INTERFACE}), VIP ${VIP}/${PREFIX}"

    install -d -m 0755 /etc/keepalived /etc/nftmc
    install_notify_script
    render_keepalived_conf 150 "$LOCAL_IP" "$PEER_IP" "$INTERFACE" "$(hostname -s)" > "$KEEPALIVED_CONF"
    chmod 0644 "$KEEPALIVED_CONF"
    systemctl enable keepalived >/dev/null 2>&1
    systemctl restart keepalived

    local hostname_peer
    hostname_peer=$(remote "hostname -s")
    [[ "$hostname_peer" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "Unexpected peer hostname"
    local tmp_conf tmp_notify tmp_cnf
    tmp_conf=$(mktemp); tmp_notify=$(mktemp); tmp_cnf=$(mktemp)
    render_keepalived_conf 100 "$PEER_IP" "$LOCAL_IP" "$PEER_INTERFACE" "$hostname_peer" > "$tmp_conf"
    cp "$NOTIFY_SCRIPT" "$tmp_notify"
    write_conf_file "$tmp_cnf"

    scp -q "${SSH_OPTS[@]}" "$tmp_conf" "$tmp_notify" "$tmp_cnf" "$PEER:/tmp/" || die "Cannot copy files to peer"
    remote "sudo apt-get install -y keepalived >/dev/null 2>&1; \
            sudo install -d -m 0755 /etc/keepalived /etc/nftmc; \
            sudo install -m 0644 /tmp/$(basename "$tmp_conf") /etc/keepalived/keepalived.conf; \
            sudo install -m 0755 /tmp/$(basename "$tmp_notify") $NOTIFY_SCRIPT; \
            sudo install -m 0600 /tmp/$(basename "$tmp_cnf") $CONF; \
            rm -f /tmp/$(basename "$tmp_conf") /tmp/$(basename "$tmp_notify") /tmp/$(basename "$tmp_cnf"); \
            sudo systemctl disable --now keepalived >/dev/null 2>&1 || true"
    rm -f "$tmp_conf" "$tmp_notify" "$tmp_cnf"

    write_conf_file "$CONF"
    sleep 3
    cmd_status
}

cmd_status() {
    need_root
    load_conf
    [[ -n "${VIP:-}" ]] || die "No VIP configured (run vip.sh init first)"
    setup_ssh_opts
    local local_vip="no" peer_vip="no"
    ip -4 addr show | grep -qw "$VIP" && local_vip="yes"
    if [[ -n "${PEER:-}" ]]; then
        if ssh "${SSH_OPTS[@]}" "$PEER" "ip -4 addr show | grep -qw '$VIP'" 2>/dev/null; then peer_vip="yes"; fi
    fi
    echo "VIP:              $VIP/$PREFIX"
    echo "Local keepalived: $(systemctl is-active keepalived 2>/dev/null || true) (VIP here: $local_vip)"
    echo "Peer keepalived:  $(remote 'systemctl is-active keepalived' 2>/dev/null || true) (VIP there: $peer_vip)"
    if [[ "$local_vip" == yes && "$peer_vip" == yes ]]; then
        warn "VIP is present on both hosts (split brain) - check keepalived"
    elif [[ "$local_vip" == no && "$peer_vip" == no ]]; then
        echo "VIP holder:       none (no host has an active nftmc-api, or both are in fault)"
    fi
    echo "Automatic failover: DISABLED (manual promotion only; STONITH not integrated)"
}

cmd_activate() {
    need_root
    load_conf
    [[ -n "${VIP:-}" ]] || die "No VIP configured (run vip.sh init first)"
    systemctl enable keepalived >/dev/null 2>&1
    systemctl restart keepalived
    sleep 3
    cmd_status
}

cmd_deactivate() {
    need_root
    systemctl disable --now keepalived >/dev/null 2>&1 || true
    log "keepalived stopped on $(hostname -s); no VIP held here"
}

cmd_set_priority() {
    local prio="${1:-}"
    [[ "$prio" =~ ^[0-9]+$ ]] || die "priority must be numeric"
    need_root
    [[ -f "$KEEPALIVED_CONF" ]] || die "No keepalived configuration at $KEEPALIVED_CONF"
    grep -qE '^[[:space:]]*priority[[:space:]]+[0-9]+' "$KEEPALIVED_CONF" || \
        die "No priority line in $KEEPALIVED_CONF"
    sed -i -E "s/^([[:space:]]*priority[[:space:]]+)[0-9]+/\1${prio}/" "$KEEPALIVED_CONF"
    if systemctl is-active --quiet keepalived; then systemctl restart keepalived; fi
    log "Local keepalived priority set to ${prio}"
}

cmd_remove() {
    need_root
    load_conf
    setup_ssh_opts
    systemctl disable --now keepalived >/dev/null 2>&1 || true
    rm -f "$KEEPALIVED_CONF"
    if [[ -n "${PEER:-}" ]]; then
        ssh "${SSH_OPTS[@]}" "$PEER" "sudo systemctl disable --now keepalived >/dev/null 2>&1 || true; sudo rm -f '$KEEPALIVED_CONF'" || warn "Could not clean up the peer"
    fi
    rm -f "$CONF"
    log "keepalived VIP management removed (package left installed)"
}

case "${1:-}" in
    init)       shift; cmd_init "$@" ;;
    activate)   cmd_activate ;;
    deactivate) cmd_deactivate ;;
    set-priority) shift; cmd_set_priority "$@" ;;
    status)     cmd_status ;;
    remove)     cmd_remove ;;
    *) sed -n '2,24p' "$0"; exit 1 ;;
esac
