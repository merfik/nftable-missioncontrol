#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Enable HTTPS for the nftmc control panel.
#
# Usage:
#   sudo ./deploy/tls.sh <domain>                 # Let's Encrypt (needs public DNS)
#   sudo ./deploy/tls.sh --self-signed <name>     # lab/test certificate
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELF_SIGNED=0
DOMAIN=""

usage() {
    cat <<EOF
Usage: $0 [--self-signed] <domain>

  --self-signed   Generate a local self-signed certificate (testing/labs)
  <domain>        DNS name the panel is served under
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --self-signed) SELF_SIGNED=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             DOMAIN="$1"; shift ;;
    esac
done

[[ -n "$DOMAIN" ]] || { usage; exit 1; }
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
# The domain is substituted into nginx config and openssl args as root:
# require a plain DNS name (no sed/openssl metacharacters).
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]] || {
    echo "Invalid domain: $DOMAIN" >&2; exit 1;
}

if [[ $SELF_SIGNED -eq 1 ]]; then
    apt-get update
    apt-get install -y --no-install-recommends openssl nginx
    install -d -m 0750 -o root -g root /etc/nftmc/tls
    if [[ -f /etc/nftmc/tls/server.key && -f /etc/nftmc/tls/server.crt ]]; then
        echo "Reusing existing /etc/nftmc/tls/server.{crt,key}"
    else
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
            -keyout /etc/nftmc/tls/server.key \
            -out /etc/nftmc/tls/server.crt \
            -subj "/CN=$DOMAIN" \
            -addext "subjectAltName=DNS:$DOMAIN,DNS:localhost,IP:127.0.0.1"
        chmod 0600 /etc/nftmc/tls/server.key
        chmod 0644 /etc/nftmc/tls/server.crt
    fi
    CERT=/etc/nftmc/tls/server.crt
    KEY=/etc/nftmc/tls/server.key
else
    apt-get update
    apt-get install -y --no-install-recommends nginx certbot python3-certbot-nginx
    certbot certonly --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "admin@$DOMAIN" || \
        certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos -m "admin@$DOMAIN"
    CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"
    KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
fi

sed -e "s/__DOMAIN__/$DOMAIN/g" \
    -e "s#/etc/letsencrypt/live/$DOMAIN/fullchain.pem#$CERT#" \
    -e "s#/etc/letsencrypt/live/$DOMAIN/privkey.pem#$KEY#" \
    "$SCRIPT_DIR/nginx-nftmc-tls.conf" > /etc/nginx/sites-available/nftmc
ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
nginx -t
systemctl reload nginx
if [[ $SELF_SIGNED -eq 1 ]]; then
    echo "TLS enabled for $DOMAIN (self-signed - browsers will warn)"
else
    echo "TLS enabled for $DOMAIN (Let's Encrypt)"
fi
