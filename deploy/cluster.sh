#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Cluster enrolment and health helper for nftable-missioncontrol.
#
# The main panel connects outbound to each node's nftmc-api through nginx,
# authenticated with a client certificate issued by the node's own client CA.
# There is no agent process and no inbound port on the main panel.
#
# Usage:
#   sudo ./deploy/cluster.sh main add <name> <https-url> [sha256-pin]
#   sudo ./deploy/cluster.sh main install-cert <server-id> <cert.pem>
#   sudo ./deploy/cluster.sh main status
#   sudo ./deploy/cluster.sh main remove <server-id>
#
#   sudo ./deploy/cluster.sh node init [hostname]
#   sudo ./deploy/cluster.sh node accept <csr.pem> <name>
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="/etc/nftmc/api.conf"
CLUSTER_DIR="/etc/nftmc/cluster"
MTLS_DIR="/etc/nftmc/mtls"
SITE="/etc/nginx/sites-available/nftmc"
SNIPPET="/etc/nginx/snippets/nftmc-mtls.conf"
DB="nftmc"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage:
  $0 main add <name> <https-url> [sha256-pin]   Register a node and create its CSR
  $0 main install-cert <id> <cert.pem>          Install the certificate signed by the node
  $0 main status                                Show registered servers and health
  $0 main remove <id>                           Remove a node and its local key material

  $0 node init [hostname]                       Create node CA, server cert and TLS vhost
  $0 node accept <csr.pem> <name>               Sign a main panel CSR and register the identity
EOF
}

require_root() { [[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"; }
db_root() { mariadb -u root "$@"; }

table_exists() {
    [[ "$(db_root -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB' AND table_name='$1'" 2>/dev/null || echo 0)" == "1" ]]
}

valid_name() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,63}$ ]]; }
valid_id() { [[ "$1" =~ ^[0-9]+$ ]] && [[ "$1" != "0" ]]; }
# DNS name: used for certificate CN/SAN and nginx server_name (root config).
valid_domain() {
    [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

set_config_flag() {
    local key="$1" value="$2"
    [[ -f "$CONF" ]] || die "$CONF not found"
    if grep -q "^${key}[[:space:]]*=" "$CONF"; then
        sed -i "s|^${key}.*|${key} = ${value}|" "$CONF"
    else
        echo "${key} = ${value}" >> "$CONF"
    fi
}

ensure_cluster_dir() {
    install -d -m 0700 -o nftmc -g nftmc "$CLUSTER_DIR"
}

ensure_user() {
    db_root "$DB" -e "INSERT INTO users (tenant_id, username, password_hash, role) \
        VALUES (1, 'cluster-main', '!', 'admin') \
        ON DUPLICATE KEY UPDATE role='admin'"
}

cmd_main_add() {
    local name="${1:-}" endpoint="${2:-}" pin="${3:-}"
    [[ -n "$name" && -n "$endpoint" ]] || die "Usage: $0 main add <name> <https-url> [sha256-pin]"
    valid_name "$name" || die "Name may only contain A-Za-z0-9_.- (max 63)"
    [[ "$endpoint" =~ ^https://[^/?[:space:]]+$ ]] || die "Endpoint must be https://host[:port] with no path or query"
    [[ "$endpoint" != *"@"* ]] || die "Endpoint must not contain userinfo"
    if [[ -n "$pin" ]]; then
        local hex="${pin//:/}"
        hex="${hex// /}"
        [[ "$hex" =~ ^[0-9A-Fa-f]{64}$ ]] || die "Pin must be a SHA-256 fingerprint (64 hex digits, optional colons)"
    fi
    table_exists servers || die "servers table missing - run the migration first"

    local escaped_name escaped_endpoint escaped_pin
    escaped_name=${name//\'/\'\'}
    escaped_endpoint=${endpoint//\'/\'\'}
    escaped_pin=${pin//\'/\'\'}
    db_root "$DB" -e "INSERT INTO servers (tenant_id,name,endpoint,cert_fingerprint) \
        VALUES (1,'$escaped_name','$escaped_endpoint',NULLIF('$escaped_pin',''))"
    local id
    id=$(db_root "$DB" -N -B -e "SELECT id FROM servers WHERE tenant_id=1 AND name='$escaped_name'")
    valid_id "$id" || die "Could not determine the new server id"

    ensure_cluster_dir
    local key="$CLUSTER_DIR/$id.key" csr="$CLUSTER_DIR/$id.csr"
    openssl genrsa -out "$key" 2048 2>/dev/null
    chmod 0600 "$key"
    openssl req -new -key "$key" -subj "/CN=cluster-main/OU=$name/O=nftable-missioncontrol" \
        -out "$csr" 2>/dev/null
    chown nftmc:nftmc "$key" "$csr"

    log_info "Registered server '$name' with id $id"
    log_info "CSR written to $csr"
    echo
    echo "Next: copy $csr to the node and run"
    echo "  sudo ./deploy/cluster.sh node accept $csr $name"
    echo "then copy the signed certificate back and run"
    echo "  sudo ./deploy/cluster.sh main install-cert $id <cert.pem>"
}

cmd_main_install_cert() {
    local id="${1:-}" cert="${2:-}"
    valid_id "$id" || die "Usage: $0 main install-cert <id> <cert.pem>"
    [[ -f "$cert" ]] || die "Certificate file not found: $cert"
    ensure_cluster_dir
    local key="$CLUSTER_DIR/$id.key"
    [[ -f "$key" ]] || die "Private key $key missing - register the server first"
    openssl x509 -in "$cert" -noout 2>/dev/null || die "Not a PEM certificate: $cert"
    # Verify the certificate matches the private key BEFORE installing: a
    # mismatched pair fails every TLS handshake with the node.
    local cert_pub key_pub
    cert_pub=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)
    key_pub=$(openssl pkey -in "$key" -pubout 2>/dev/null)
    [[ -n "$cert_pub" && -n "$key_pub" ]] || die "Cannot read certificate or key public material"
    [[ "$cert_pub" == "$key_pub" ]] || die "The certificate does not match $key - refusing to install"
    install -m 0600 -o nftmc -g nftmc "$cert" "$CLUSTER_DIR/$id.crt"
    log_info "Installed certificate for server $id at $CLUSTER_DIR/$id.crt"
}

cmd_main_status() {
    table_exists servers || die "servers table missing"
    db_root -t "$DB" -e \
        "SELECT id,name,endpoint,role,status,latency_ms,last_seen,last_error \
         FROM servers ORDER BY priority,id"
    echo
    for f in "$CLUSTER_DIR"/*.crt; do
        [[ -f "$f" ]] || continue
        local end
        end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)
        echo "cert $(basename "$f") expires $end"
    done
}

cmd_main_remove() {
    local id="${1:-}"
    valid_id "$id" || die "Usage: $0 main remove <id>"
    db_root "$DB" -e "DELETE FROM servers WHERE id=$id"
    rm -f "$CLUSTER_DIR/$id.key" "$CLUSTER_DIR/$id.csr" "$CLUSTER_DIR/$id.crt"
    log_info "Removed server $id"
}

write_mtls_snippet() {
    install -d -m 0755 "$(dirname "$SNIPPET")"
    cat > "$SNIPPET" <<EOF
# Managed by deploy/cluster.sh - do not edit by hand.
ssl_client_certificate $MTLS_DIR/ca.crt;
ssl_verify_client optional;
ssl_verify_depth 2;
EOF
    chmod 0644 "$SNIPPET"
}

ensure_node_ca() {
    install -d -m 0700 "$MTLS_DIR"
    if [[ ! -f "$MTLS_DIR/ca.crt" || ! -f "$MTLS_DIR/ca.key" ]]; then
        log_info "Creating node client CA in $MTLS_DIR..."
        openssl genrsa -out "$MTLS_DIR/ca.key" 4096 2>/dev/null
        chmod 0600 "$MTLS_DIR/ca.key"
        openssl req -x509 -new -key "$MTLS_DIR/ca.key" -sha256 -days 3650 \
            -subj "/CN=nftmc Node Client CA/O=nftable-missioncontrol" \
            -out "$MTLS_DIR/ca.crt"
        chmod 0644 "$MTLS_DIR/ca.crt"
    fi
}

ensure_node_server_cert() {
    local host="${1:-$(hostname -f 2>/dev/null || hostname)}"
    # The host lands in openssl -subj/-addext and the generated nginx vhost.
    valid_domain "$host" || die "Invalid hostname for node certificate/vhost: $host"
    ensure_cluster_dir
    local crt="$CLUSTER_DIR/node.crt" key="$CLUSTER_DIR/node.key"
    if [[ ! -f "$crt" || ! -f "$key" ]]; then
        log_info "Creating self-signed TLS certificate for $host..."
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 -sha256 \
            -keyout "$key" -out "$crt" \
            -subj "/CN=$host/O=nftable-missioncontrol" \
            -addext "subjectAltName=DNS:$host" 2>/dev/null
        chmod 0600 "$key" "$crt"
        chown nftmc:nftmc "$key" "$crt"
    fi
    NODE_HOST="$host"
    NODE_CRT="$crt"
    NODE_KEY="$key"
}

write_node_vhost() {
    install -d -m 0755 "$(dirname "$SITE")"
    local host="$NODE_HOST" crt="$NODE_CRT" key="$NODE_KEY"
    cat > "$SITE" <<EOF
# Managed node vhost - deploy/cluster.sh. TLS + client certificates for the main panel.
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    listen [::]:80;
    server_name $host;

    # Never serve the API over plain HTTP: it would allow password login and
    # token use in the clear. Everything except ACME goes to HTTPS.
    location /.well-known/acme-challenge/ {
        root /var/www/html/nftmc;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $host;

    ssl_certificate     $crt;
    ssl_certificate_key $key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    include $SNIPPET;

    location /api/v1/terminal {
        proxy_pass http://unix:/run/nftmc/nftmc.sock:;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header Sec-WebSocket-Protocol \$http_sec_websocket_protocol;
        proxy_set_header X-Client-Verify \$ssl_client_verify;
        proxy_set_header X-Client-Fingerprint \$ssl_client_fingerprint;
        proxy_set_header X-Nftmc-Actor "";
        proxy_set_header X-Nftmc-Server "";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    location /api/ {
        proxy_pass http://unix:/run/nftmc/nftmc.sock:;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Client-Verify \$ssl_client_verify;
        proxy_set_header X-Client-Fingerprint \$ssl_client_fingerprint;
        proxy_set_header X-Nftmc-Actor "";
        proxy_set_header X-Nftmc-Server "";
        proxy_buffering on;
        chunked_transfer_encoding off;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }

    location / { return 404; }

    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'self'" always;
}
EOF
    ln -sf "$SITE" /etc/nginx/sites-enabled/nftmc
    rm -f /etc/nginx/sites-enabled/default
}

cmd_node_init() {
    local host="${1:-$(hostname -f 2>/dev/null || hostname)}"
    ensure_node_ca
    ensure_node_server_cert "$host"
    write_mtls_snippet
    write_node_vhost
    set_config_flag mtls_enabled true
    nginx -t || die "nginx configuration test failed"
    systemctl restart nftmc-api
    systemctl reload nginx
    local pin
    pin=$(openssl x509 -in "$NODE_CRT" -noout -fingerprint -sha256 | sed 's/^.*=//')
    log_info "Node ready. TLS host: $host"
    echo "  server certificate: $NODE_CRT"
    echo "  server pin (SHA-256): $pin"
    echo
    echo "On the main panel:"
    echo "  sudo ./deploy/cluster.sh main add <name> https://$host \"$pin\""
}

cmd_node_accept() {
    local csr="${1:-}" name="${2:-}"
    [[ -n "$csr" && -n "$name" ]] || die "Usage: $0 node accept <csr.pem> <name>"
    [[ -f "$csr" ]] || die "CSR not found: $csr"
    valid_name "$name" || die "Name may only contain A-Za-z0-9_.- (max 63)"
    openssl req -in "$csr" -noout 2>/dev/null || die "Not a PEM certificate request: $csr"
    ensure_node_ca
    ensure_cluster_dir

    local out="$CLUSTER_DIR/incoming"
    install -d -m 0700 -o nftmc -g nftmc "$out"
    local crt="$out/$name.crt" ext
    ext=$(mktemp)
    printf 'extendedKeyUsage = clientAuth\nkeyUsage = digitalSignature, keyEncipherment\n' > "$ext"
    openssl x509 -req -in "$csr" -CA "$MTLS_DIR/ca.crt" -CAkey "$MTLS_DIR/ca.key" \
        -CAcreateserial -out "$crt" -days 825 -sha256 -extfile "$ext" 2>/dev/null
    rm -f "$ext"
    chmod 0644 "$crt"
    chown nftmc:nftmc "$crt"

    ensure_user
    local fp subject serial
    fp=$(openssl x509 -in "$crt" -noout -fingerprint -sha1 | sed 's/^.*=//' | tr -d ':' | tr 'A-F' 'a-f')
    subject=$(openssl x509 -in "$crt" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')
    serial=$(openssl x509 -in "$crt" -noout -serial | cut -d= -f2)
    # RFC2253 does not escape apostrophes: double them before SQL interpolation
    # (the CSR subject is attacker-influenced when accepting an external CSR).
    local q="'"
    local subject_esc="${subject//$q/$q$q}"
    [[ "$fp" =~ ^[0-9a-f]{40}$ ]] || die "Unexpected fingerprint format"
    [[ "$serial" =~ ^[0-9A-Fa-f]+$ ]] || die "Unexpected serial format"
    db_root "$DB" -e "INSERT INTO client_certs (user_id, fingerprint, label, subject, serial) \
        SELECT id, '$fp', 'cluster-$name', '$subject_esc', '$serial' FROM users WHERE username='cluster-main' \
        ON DUPLICATE KEY UPDATE user_id=VALUES(user_id), label=VALUES(label), revoked=0"

    log_info "Signed certificate for '$name': $crt"
    echo "  fingerprint: $fp"
    echo "Copy this file to the main panel and run:"
    echo "  sudo ./deploy/cluster.sh main install-cert <id> $crt"
}

cmd="${1:-}"
[[ -n "$cmd" ]] || { usage; exit 1; }
shift || true
sub="${1:-}"
[[ -n "$sub" ]] || { usage; exit 1; }
shift || true

case "$cmd:$sub" in
    main:add)           require_root "$@"; cmd_main_add "$@" ;;
    main:install-cert)  require_root "$@"; cmd_main_install_cert "$@" ;;
    main:status)        require_root "$@"; cmd_main_status "$@" ;;
    main:remove)        require_root "$@"; cmd_main_remove "$@" ;;
    node:init)          require_root "$@"; cmd_node_init "$@" ;;
    node:accept)        require_root "$@"; cmd_node_accept "$@" ;;
    help:*|-h:*|--help:*) usage ;;
    *) usage; exit 1 ;;
esac
