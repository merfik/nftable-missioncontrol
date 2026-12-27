#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# nftable-missioncontrol tarball builder
# Usage: ./make-tarball.sh [VERSION]
# Creates dist/nftable-missioncontrol-<VERSION>.tar.gz

set -euo pipefail

VERSION="${1:-0.10.0}"
# VERSION lands in staging/dist paths: reject traversal and shell metachars.
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "Invalid version: $VERSION" >&2; exit 1; }
[[ "$VERSION" != *..* ]] || { echo "Invalid version: $VERSION" >&2; exit 1; }
PKG_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
NAME="nftable-missioncontrol-$VERSION"

cleanup() {
    rm -rf "$STAGE"
}
trap cleanup EXIT

log_info() { echo -e "\033[0;32m[INFO]\033[0m $*"; }
log_error() { echo -e "\033[0;31m[ERROR]\033[0m $*"; }

log_info "Building tarball: $NAME"

mkdir -p "$STAGE/$NAME"

# Copy source files
rsync -a \
    --exclude='build*' \
    --exclude='*.tar.gz' \
    --exclude='dist' \
    --exclude='.git' \
    --exclude='.gitignore' \
    --exclude='deploy/make-deb.sh' \
    --exclude='deploy/make-source-deb.sh' \
    --exclude='deploy/provision-dev-vms.sh' \
    --exclude='deploy/vm-bootstrap-dev-user.sh' \
    "$PKG_ROOT/" "$STAGE/$NAME/"

# Ensure deploy scripts are executable
chmod 0755 "$STAGE/$NAME/deploy/"*.sh

# Create dist directory
mkdir -p "$PKG_ROOT/dist"

# Create tarball
tar -czf "$PKG_ROOT/dist/$NAME.tar.gz" -C "$STAGE" "$NAME"

log_info "Created: dist/$NAME.tar.gz"
sha256sum "$PKG_ROOT/dist/$NAME.tar.gz"