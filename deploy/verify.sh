#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# nftable-missioncontrol verification
#
# Usage: sudo ./deploy/verify.sh
#
# Read-only checks of an installed deployment. Exits non-zero if any check
# fails. Set ADMIN_PASSWORD to also test a real login.
#
set -uo pipefail

PASS=0
WARN=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf '  [ OK ] %s\n' "$*"; }
warn() { WARN=$((WARN + 1)); printf '  [WARN] %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
    echo "Run as root: sudo $0" >&2
    exit 2
fi

# Follow the deployed vhost: HTTPS when a TLS site is configured.
SCHEME="http"
CURL_OPTS=(-sS)
if [[ -f /etc/nginx/sites-available/nftmc ]] && grep -q 'ssl_certificate' /etc/nginx/sites-available/nftmc 2>/dev/null; then
    SCHEME="https"
    # Verify certificates by default; skipping verification is opt-in for
    # explicitly self-signed lab setups only (it would hide MITM/revocation
    # problems and send ADMIN_PASSWORD to an unverified endpoint).
    if [[ "${NFTMC_VERIFY_INSECURE:-0}" == "1" ]]; then
        CURL_OPTS=(-ksS)
        echo "note: certificate verification disabled (NFTMC_VERIFY_INSECURE=1)"
    fi
fi

echo "nftable-missioncontrol verification"
echo "-----------------------------------"

# Service
if systemctl is-active --quiet nftmc-api; then
    ok "nftmc-api service is active"
else
    bad "nftmc-api service is not active (systemctl status nftmc-api)"
fi

# Binary
if [[ -x /opt/nftmc/bin/nftmc-api ]]; then
    ok "binary installed at /opt/nftmc/bin/nftmc-api"
else
    bad "binary missing at /opt/nftmc/bin/nftmc-api"
fi

# Socket
SOCK=/run/nftmc/nftmc.sock
if [[ -S "$SOCK" ]]; then
    read -r mode owner group <<<"$(stat -c '%a %U %G' "$SOCK")"
    if [[ "$mode" == "660" && "$owner" == "nftmc" && "$group" == "www-data" ]]; then
        ok "socket permissions 0660 nftmc:www-data"
    else
        bad "socket is $mode $owner:$group (expected 660 nftmc:www-data)"
    fi
else
    bad "socket $SOCK missing"
fi

# Health over the Unix socket as www-data (as nginx would)
if command -v curl >/dev/null && runuser -u www-data -- curl -fsS --unix-socket "$SOCK" http://localhost/api/v1/health 2>/dev/null | grep -q '"status":"ok"'; then
    ok "API health over Unix socket"
else
    bad "API health check failed over Unix socket"
fi

# Database access as the service user
if runuser -u nftmc -- mariadb -u nftmc nftmc -e 'SELECT 1' >/dev/null 2>&1; then
    ok "database access as nftmc (unix_socket auth)"
else
    bad "cannot connect to MariaDB as nftmc (unix_socket)"
fi

# Schema
COLS=$(mariadb -N -B -u root -e "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema='nftmc' AND table_name='nft_rules' AND column_name IN ('expr_raw','expr_version','render_error')" 2>/dev/null || echo 0)
if [[ "$COLS" == "3" ]]; then
    ok "nft_rules AST columns present"
else
    bad "nft_rules is missing AST columns (run deploy/migrate_v2_rules_columns.sql)"
fi

ADMINS=$(mariadb -N -B -u root nftmc -e "SELECT COUNT(*) FROM users WHERE username='admin'" 2>/dev/null || echo 0)
if [[ "$ADMINS" -ge 1 ]]; then
    ok "admin account exists"
else
    bad "no admin account (run deploy/install.sh; schema.sql ships no default credential)"
fi

UNIQ=$(mariadb -N -B -u root -e "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema='nftmc' AND table_name='sessions' AND index_name='uniq_sessions_user'" 2>/dev/null || echo 1)
if [[ "$UNIQ" == "0" ]]; then
    ok "multi-session schema"
else
    bad "sessions still enforces one session per user (run deploy/migrate_v4_sessions.sql)"
fi

# sudoers
if visudo -cf /etc/sudoers.d/nftmc >/dev/null 2>&1; then
    ok "sudoers rules valid"
    NFT_CHECK=$(mktemp)
    chmod 0644 "$NFT_CHECK"
    if runuser -u nftmc -- sudo -n /usr/sbin/nft -c -f "$NFT_CHECK" >/dev/null 2>&1; then
        ok "nft dry-run allowed via sudoers"
    else
        bad "nftmc cannot run 'nft -c -f' via sudo"
    fi
    rm -f "$NFT_CHECK"
else
    bad "sudoers file missing or invalid"
fi

# nginx
if command -v nginx >/dev/null; then
    if nginx -t >/dev/null 2>&1; then
        ok "nginx configuration valid"
    else
        bad "nginx configuration invalid (nginx -t)"
    fi
    if [[ -L /etc/nginx/sites-enabled/nftmc ]]; then
        ok "nginx site enabled"
    else
        bad "nginx site not enabled"
    fi
    if [[ "$SCHEME" == "https" ]]; then
        ok "TLS vhost configured"
    fi
    CODE=$(curl "${CURL_OPTS[@]}" -o /dev/null -w '%{http_code}' "$SCHEME://localhost/api/v1/health" 2>/dev/null || true)
    if [[ "$CODE" == "200" ]]; then
        ok "$SCHEME /api/v1/health returns 200"
    else
        bad "$SCHEME /api/v1/health returned ${CODE:-no response}"
    fi
    CODE=$(curl "${CURL_OPTS[@]}" -o /dev/null -w '%{http_code}' "$SCHEME://localhost/api/v1/firewall/tables" 2>/dev/null || true)
    if [[ "$CODE" == "401" ]]; then
        ok "API rejects unauthenticated requests (401)"
    else
        bad "API should return 401 without a token, got ${CODE:-no response}"
    fi
    if curl "${CURL_OPTS[@]}" -I "$SCHEME://localhost/" 2>/dev/null | grep -qi '^content-security-policy:'; then
        ok "Content-Security-Policy header present"
    else
        warn "Content-Security-Policy header missing"
    fi
    if [[ -f /var/www/html/nftmc/index.html ]]; then
        ok "web frontend deployed"
    else
        warn "web frontend not found (node installation?)"
    fi
else
    warn "nginx is not installed"
fi

# File permissions on the web root
if [[ -d /var/www/html/nftmc ]]; then
    BADPERMS=$(find /var/www/html/nftmc \( -type d ! -perm 0750 \) -o \( -type f ! -perm 0640 \) 2>/dev/null)
    if [[ -z "$BADPERMS" ]]; then
        ok "web root permissions (0750 dirs / 0640 files)"
    else
        N_BAD=$(printf '%s\n' "$BADPERMS" | wc -l)
        warn "$N_BAD path(s) with unexpected permissions; first: $(printf '%s\n' "$BADPERMS" | head -1)"
    fi
fi

# Optional login test
if [[ -n "${ADMIN_PASSWORD:-}" ]] && command -v curl >/dev/null; then
    # Escape backslashes and quotes before embedding in the JSON body.
    PW_ESC=${ADMIN_PASSWORD//\\/\\\\}
    PW_ESC=${PW_ESC//\"/\\\"}
    # Capture body and HTTP status separately. A plain-text error body
    # (e.g. "Invalid credentials") must never be mistaken for a token:
    # sed passes non-matching input through unchanged, so require an
    # explicit 200 plus a real "token":"..." match.
    LOGIN_RESP=$(curl "${CURL_OPTS[@]}" -s -w '\n%{http_code}' -X POST \
        -H 'Content-Type: application/json' \
        -d "{\"username\":\"admin\",\"password\":\"$PW_ESC\"}" \
        "$SCHEME://localhost/api/v1/auth/login")
    HTTP_CODE=${LOGIN_RESP##*$'\n'}
    TOKEN=$(printf '%s\n' "${LOGIN_RESP%$'\n'*}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    if [[ "$HTTP_CODE" == "200" && -n "$TOKEN" ]]; then
        ok "admin login works"
    else
        bad "admin login failed with ADMIN_PASSWORD (HTTP ${HTTP_CODE:-???})"
    fi
fi

# mTLS (optional)
if [[ -f /etc/nginx/snippets/nftmc-mtls.conf ]] && grep -q 'ssl_verify_client optional' /etc/nginx/snippets/nftmc-mtls.conf 2>/dev/null; then
    if [[ -f /etc/nftmc/mtls/ca.crt ]]; then
        ok "mTLS enabled (client CA present)"
    else
        bad "mTLS enabled but /etc/nftmc/mtls/ca.crt is missing"
    fi
    if mariadb -N -B -u root nftmc -e "SELECT 1 FROM client_certs LIMIT 1" >/dev/null 2>&1; then
        ACTIVE=$(mariadb -N -B -u root nftmc -e "SELECT COUNT(*) FROM client_certs WHERE revoked=0" 2>/dev/null || echo 0)
        ok "client_certs table present ($ACTIVE active)"
    else
        bad "client_certs table missing (run deploy/migrate_v2_client_certs.sql)"
    fi
    if grep -q '^mtls_enabled = true' /etc/nftmc/api.conf 2>/dev/null; then
        ok "API mTLS flag enabled"
    else
        bad "API mtls_enabled flag is not true"
    fi
else
    ok "mTLS not enabled (password auth only)"
fi

# Cluster (optional)
if [[ -x /opt/nftmc/bin/cluster.sh ]]; then
    ok "cluster helper installed"
else
    warn "cluster helper missing at /opt/nftmc/bin/cluster.sh"
fi
if mariadb -N -B -u root nftmc -e "SELECT 1 FROM servers LIMIT 1" >/dev/null 2>&1; then
    SERVERS=$(mariadb -N -B -u root nftmc -e "SELECT COUNT(*) FROM servers" 2>/dev/null || echo 0)
    ok "servers table present ($SERVERS registered)"
else
    warn "servers table missing (run deploy/migrate_v6_cluster.sql)"
fi
if [[ -d /etc/nftmc/cluster && "$(find /etc/nftmc/cluster -maxdepth 1 -name '*.key' 2>/dev/null | wc -l)" -gt 0 ]]; then
    if find /etc/nftmc/cluster -maxdepth 1 -name '*.key' -perm /077 2>/dev/null | grep -q .; then
        bad "cluster client keys have permissions wider than 0600"
    else
        ok "cluster client keys present (0600)"
    fi
fi

# Groups, tags, policy templates and rollouts
MISSING_POLICY=""
for t in server_groups tags policy_templates rollouts rollout_targets; do
    mariadb -N -B -u root nftmc -e "SELECT 1 FROM $t LIMIT 1" >/dev/null 2>&1 || MISSING_POLICY="$MISSING_POLICY $t"
done
if [[ -z "$MISSING_POLICY" ]]; then
    ok "groups/tags/policy/rollout tables present"
else
    warn "policy tables missing:$MISSING_POLICY (run deploy/migrate_v7_groups_policies.sql)"
fi

# Scoped roles and approvals
MISSING_APPROVAL=""
for t in role_bindings approval_policies approval_requests approval_votes; do
    mariadb -N -B -u root nftmc -e "SELECT 1 FROM $t LIMIT 1" >/dev/null 2>&1 || MISSING_APPROVAL="$MISSING_APPROVAL $t"
done
if [[ -z "$MISSING_APPROVAL" ]]; then
    ok "scoped role/approval tables present"
else
    warn "approval tables missing:$MISSING_APPROVAL (run deploy/migrate_v8_rbac_approvals.sql and migrate_v10_approval_votes.sql)"
fi

# Operational alerts
MISSING_ALERTS=""
for t in alert_channels alert_rules alert_events; do
    mariadb -N -B -u root nftmc -e "SELECT 1 FROM $t LIMIT 1" >/dev/null 2>&1 || MISSING_ALERTS="$MISSING_ALERTS $t"
done
if [[ -z "$MISSING_ALERTS" ]]; then
    ok "alert tables present"
else
    warn "alert tables missing:$MISSING_ALERTS (run deploy/migrate_v9_alerts.sql)"
fi

# Backups and log rotation
if systemctl is-enabled --quiet nftmc-backup.timer 2>/dev/null; then
    ok "scheduled backup timer enabled"
else
    warn "nftmc-backup.timer is not enabled"
fi
if [[ -x /opt/nftmc/bin/backup.sh ]]; then
    ok "backup script installed"
else
    warn "backup script missing at /opt/nftmc/bin/backup.sh"
fi
if [[ -f /etc/logrotate.d/nftmc ]]; then
    ok "log rotation configured"
else
    warn "log rotation config missing"
fi

# Network exposure
if ss -tlnp 2>/dev/null | grep -q 'nftmc-api'; then
    bad "nftmc-api is listening on a TCP port (must be Unix socket only)"
else
    ok "nftmc-api has no TCP listener"
fi
if ss -tln 2>/dev/null | grep -q ':3306 '; then
    warn "MariaDB listens on TCP 3306 (consider skip-networking if nothing else needs it)"
else
    ok "MariaDB has no TCP listener"
fi

echo "-----------------------------------"
printf 'Passed: %d  Warnings: %d  Failed: %d\n' "$PASS" "$WARN" "$FAIL"
if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
if [[ $WARN -gt 0 ]]; then
    exit 0
fi
echo "All checks passed."
