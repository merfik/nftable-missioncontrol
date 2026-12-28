#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Client-certificate (mTLS) login management.
#
# Usage:
#   sudo ./deploy/mtls.sh enable
#   sudo ./deploy/mtls.sh issue <user> <label>
#   sudo ./deploy/mtls.sh revoke <id|fingerprint>
#   sudo ./deploy/mtls.sh list
#   sudo ./deploy/mtls.sh status
#   sudo ./deploy/mtls.sh disable
#
# Password login remains the default and keeps working when mTLS is enabled.
#
set -euo pipefail

MTLS_DIR="/etc/nftmc/mtls"
CLIENTS_DIR="$MTLS_DIR/clients"
SNIPPET="/etc/nginx/snippets/nftmc-mtls.conf"
SITE="/etc/nginx/sites-available/nftmc"
CONF="/etc/nftmc/api.conf"
DB="nftmc"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: $0 {enable|disable|status|issue <user> <label>|revoke <id|fingerprint>|list}

  enable      Create the client CA, turn on nginx verification and the API flag
  disable     Turn client-certificate login off (password login is unaffected)
  status      Show the current mTLS state
  issue       Issue a client certificate + .p12 for a user
  revoke      Revoke a certificate by database id or SHA-1 fingerprint
  list        List registered client certificates
EOF
}

require_root() { [[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"; }
db_root() { mariadb -u root "$@"; }

table_exists() {
    [[ "$(db_root -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB' AND table_name='client_certs'" 2>/dev/null || echo 0)" == "1" ]]
}

write_snippet_enabled() {
    install -d -m 0755 "$(dirname "$SNIPPET")"
    cat > "$SNIPPET" <<'EOF'
# Managed by deploy/mtls.sh - do not edit by hand.
ssl_client_certificate /etc/nftmc/mtls/ca.crt;
ssl_verify_client optional;
ssl_verify_depth 2;
EOF
    chmod 0644 "$SNIPPET"
}

write_snippet_disabled() {
    install -d -m 0755 "$(dirname "$SNIPPET")"
    cat > "$SNIPPET" <<'EOF'
# Managed by deploy/mtls.sh - do not edit by hand.
# Client certificate login is disabled.
ssl_verify_client off;
EOF
    chmod 0644 "$SNIPPET"
}

set_config_flag() {
    local value="$1"
    [[ -f "$CONF" ]] || die "$CONF not found"
    if grep -q '^mtls_enabled' "$CONF"; then
        sed -i "s/^mtls_enabled.*/mtls_enabled = $value/" "$CONF"
    else
        echo "mtls_enabled = $value" >> "$CONF"
    fi
}

ensure_include() {
    grep -q 'nftmc-mtls.conf' "$SITE" && return 0
    if grep -q 'ssl_session_timeout' "$SITE"; then
        sed -i '/ssl_session_timeout/a\    include /etc/nginx/snippets/nftmc-mtls.conf;' "$SITE"
    elif grep -q 'ssl_certificate_key' "$SITE"; then
        sed -i '/ssl_certificate_key/a\    include /etc/nginx/snippets/nftmc-mtls.conf;' "$SITE"
    else
        return 1
    fi
}

cmd="${1:-}"
[[ -n "$cmd" ]] || { usage; exit 1; }
shift || true

case "$cmd" in
    enable)
        require_root "$@"
        [[ -f "$SITE" ]] || die "nginx site $SITE not found - install first"
        grep -q 'ssl_certificate' "$SITE" || die "mTLS requires HTTPS: run deploy/tls.sh <domain> first"
        install -d -m 0700 "$MTLS_DIR" "$CLIENTS_DIR"
        if [[ ! -f "$MTLS_DIR/ca.crt" ]]; then
            log_info "Creating client CA in $MTLS_DIR..."
            openssl genrsa -out "$MTLS_DIR/ca.key" 4096 2>/dev/null
            chmod 0600 "$MTLS_DIR/ca.key"
            openssl req -x509 -new -key "$MTLS_DIR/ca.key" -sha256 -days 3650 \
                -subj "/CN=nftmc Client CA/O=nftable-missioncontrol" \
                -out "$MTLS_DIR/ca.crt"
            chmod 0644 "$MTLS_DIR/ca.crt"
        fi
        table_exists || die "client_certs table missing - run: mariadb -u root nftmc < deploy/migrate_v2_client_certs.sql"
        write_snippet_enabled
        ensure_include || die "could not add the mTLS include to $SITE"
        nginx -t || die "nginx configuration test failed"
        set_config_flag true
        systemctl restart nftmc-api
        systemctl reload nginx
        log_info "mTLS enabled. Issue a certificate: $0 issue <user> <label>"
        ;;
    disable)
        require_root "$@"
        write_snippet_disabled
        set_config_flag false
        nginx -t && systemctl reload nginx
        systemctl restart nftmc-api
        # Invalidate all sessions: certificate-authenticated sessions can no
        # longer be validated (nginx stops verifying client certs), so every
        # client must re-authenticate (password login is unaffected).
        if table_exists; then
            db_root "$DB" -e "DELETE FROM sessions"
        fi
        log_info "mTLS disabled (password login unaffected; all sessions invalidated)."
        ;;
    status)
        require_root "$@"
        if [[ -f "$SNIPPET" ]] && grep -q 'ssl_verify_client optional' "$SNIPPET"; then
            echo "nginx client verification: enabled"
        else
            echo "nginx client verification: disabled"
        fi
        grep -E '^mtls_enabled' "$CONF" 2>/dev/null || echo "api flag: mtls_enabled unset (false)"
        if [[ -f "$MTLS_DIR/ca.crt" ]]; then
            echo "client CA: $MTLS_DIR/ca.crt"
        else
            echo "client CA: not created"
        fi
        if table_exists; then
            echo "active certificates: $(db_root -N -B "$DB" -e 'SELECT COUNT(*) FROM client_certs WHERE revoked=0')"
        fi
        ;;
    issue)
        require_root "$@"
        USER_NAME="${1:-}"
        LABEL="${2:-$(date +%Y%m%d)}"
        [[ "$USER_NAME" =~ ^[A-Za-z0-9_.-]+$ ]] || die "Usage: $0 issue <user> <label> (valid user name required)"
        [[ "$LABEL" =~ ^[A-Za-z0-9_.-]+$ ]] || die "Label may only contain A-Za-z0-9_.-"
        [[ -f "$MTLS_DIR/ca.crt" && -f "$MTLS_DIR/ca.key" ]] || die "Client CA missing - run '$0 enable' first"
        table_exists || die "client_certs table missing - run the migration first"
        [[ "$(db_root -N -B "$DB" -e "SELECT COUNT(*) FROM users WHERE username='$USER_NAME'")" == "1" ]] \
            || die "User '$USER_NAME' not found"

        DIR="$CLIENTS_DIR/$USER_NAME"
        install -d -m 0700 "$DIR"
        KEY="$DIR/$LABEL.key.pem"
        CRT="$DIR/$LABEL.crt.pem"
        CSR="$DIR/$LABEL.csr.pem"
        P12="$DIR/$USER_NAME-$LABEL.p12"

        openssl req -new -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CSR" \
            -subj "/CN=$USER_NAME/OU=$LABEL/O=nftable-missioncontrol" 2>/dev/null
        EXT=$(mktemp)
        printf 'extendedKeyUsage = clientAuth\nkeyUsage = digitalSignature, keyEncipherment\n' > "$EXT"
        openssl x509 -req -in "$CSR" -CA "$MTLS_DIR/ca.crt" -CAkey "$MTLS_DIR/ca.key" \
            -CAcreateserial -out "$CRT" -days 365 -sha256 -extfile "$EXT" 2>/dev/null
        rm -f "$CSR" "$EXT"
        chmod 0600 "$KEY" "$CRT"

        FP=$(openssl x509 -in "$CRT" -noout -fingerprint -sha1 | sed 's/^.*=//' | tr -d ':' | tr 'A-F' 'a-f')
        SUBJECT=$(openssl x509 -in "$CRT" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')
        SERIAL=$(openssl x509 -in "$CRT" -noout -serial | cut -d= -f2)
        P12PASS=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-12)
        openssl pkcs12 -export -out "$P12" -inkey "$KEY" -in "$CRT" \
            -certfile "$MTLS_DIR/ca.crt" -passout "pass:$P12PASS" 2>/dev/null
        chmod 0600 "$P12"

        db_root "$DB" -e "INSERT INTO client_certs (user_id, fingerprint, label, subject, serial) \
            SELECT id, '$FP', '$LABEL', '$SUBJECT', '$SERIAL' FROM users WHERE username='$USER_NAME'"

        log_info "Certificate issued for '$USER_NAME' ($LABEL)"
        echo "  fingerprint: $FP"
        echo "  p12 file:    $P12"
        echo "  p12 password:$P12PASS"
        echo "  Import the .p12 into your browser/OS certificate store, then"
        echo "  sign in with the client certificate (password login still works)."
        ;;
    revoke)
        require_root "$@"
        IDENT="${1:-}"
        [[ -n "$IDENT" ]] || die "Usage: $0 revoke <id|fingerprint>"
        table_exists || die "client_certs table missing"
        if [[ "$IDENT" =~ ^[0-9]+$ ]]; then
            ROWS=$(db_root -N -B "$DB" -e "UPDATE client_certs SET revoked=1 WHERE id=$IDENT; SELECT ROW_COUNT();")
        else
            FP=$(echo "$IDENT" | tr -d ':' | tr 'A-F' 'a-f')
            [[ "$FP" =~ ^[0-9a-f]{40}$ ]] || die "Not a valid fingerprint"
            ROWS=$(db_root -N -B "$DB" -e "UPDATE client_certs SET revoked=1 WHERE fingerprint='$FP'; SELECT ROW_COUNT();")
        fi
        [[ "$ROWS" == "1" ]] || die "No certificate matched '$IDENT'"
        # Invalidate all sessions for the affected user so they must re-authenticate.
        if [[ "$IDENT" =~ ^[0-9]+$ ]]; then
            USER_ID=$(db_root -N -B "$DB" -e "SELECT user_id FROM client_certs WHERE id=$IDENT" 2>/dev/null || true)
        else
            FP=$(echo "$IDENT" | tr -d ':' | tr 'A-F' 'a-f')
            USER_ID=$(db_root -N -B "$DB" -e "SELECT user_id FROM client_certs WHERE fingerprint='$FP'" 2>/dev/null || true)
        fi
        if [[ "$USER_ID" =~ ^[0-9]+$ && "$USER_ID" != "0" ]]; then
            db_root "$DB" -e "DELETE FROM sessions WHERE user_id=$USER_ID"
        fi
        log_info "Certificate revoked; user sessions invalidated."
        ;;
    list)
        require_root "$@"
        table_exists || die "client_certs table missing"
        db_root -t "$DB" -e "SELECT cc.id, u.username, cc.label, cc.fingerprint, cc.revoked, cc.last_seen \
            FROM client_certs cc JOIN users u ON u.id=cc.user_id ORDER BY cc.id"
        ;;
    -h|--help|help)
        usage
        ;;
    *)
        die "Unknown command: $cmd"
        ;;
esac
