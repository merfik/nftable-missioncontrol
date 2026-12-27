#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Generate the Ed25519 key pair used to sign threat-intel/audit exports.
# The private key stays on the host (readable only by the nftmc service user);
# the public key can be distributed for offline verification.
#
# Usage: sudo ./deploy/gen-audit-key.sh [KEYDIR]
#   Default KEYDIR is /etc/nftmc.
#
# Outputs:
#   <KEYDIR>/audit-signing.key  (PKCS#8 Ed25519 private key, 0640 nftmc:adm)
#   <KEYDIR>/audit-signing.pub  (SPKI Ed25519 public key, 0644 root:root)
#
# Security note: an on-host signing key protects the audit log against
# database tampering, NOT against full host compromise. Rotate periodically
# and keep the public key + past exports somewhere offline.
set -euo pipefail

KEYDIR="${1:-/etc/nftmc}"
KEY="$KEYDIR/audit-signing.key"
PUB="$KEYDIR/audit-signing.pub"

if [[ -e "$KEY" ]]; then
    echo "Refusing to overwrite existing key: $KEY" >&2
    echo "Move it aside first if you really want to rotate." >&2
    exit 1
fi

install -d -m 0750 "$KEYDIR"
openssl genpkey -algorithm Ed25519 -out "$KEY"
openssl pkey -in "$KEY" -pubout -out "$PUB"
chown root:nftmc "$KEY" 2>/dev/null || chown root:root "$KEY"
chmod 0640 "$KEY"
chmod 0644 "$PUB"

echo "Generated Ed25519 audit signing key pair:"
echo "  private: $KEY (0640, sign via /api/v1/audit/export)"
echo "  public:  $PUB (distribute for verification)"
echo
echo "Verify an export with:"
echo "  nftmc-api --audit-verify export.jsonl export.sig $PUB"
