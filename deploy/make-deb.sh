#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build native Debian 13 (.deb) and pre-compiled binary (.tar.gz) packages.
# Usage: ./deploy/make-deb.sh [VERSION] [DEB_REV]
# When VERSION is omitted it is read from CMakeLists.txt.
set -euo pipefail

PKG_NAME="nftable-missioncontrol"
PKG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${1:-}" ]]; then
    VERSION="$1"
else
    VERSION=$(sed -n 's/^project(nftable-missioncontrol VERSION \([^ ]*\).*/\1/p' \
        "$PKG_ROOT/CMakeLists.txt" | head -1)
fi
DEB_REV="${2:-1}"
[[ -n "$VERSION" ]] || { echo "Cannot determine version from CMakeLists.txt" >&2; exit 1; }
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "Invalid version: $VERSION" >&2; exit 1; }
[[ "$VERSION" != *..* ]] || { echo "Invalid version: $VERSION" >&2; exit 1; }
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

log() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
die() { printf '\033[0;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

command -v rsync >/dev/null 2>&1 || die "rsync is required"
command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required"
command -v pkg-config >/dev/null 2>&1 || die "pkg-config is required"
pkg-config --exists libnetfilter_queue libmnl || \
    die "DPI build dependencies missing (install libnetfilter-queue-dev libmnl-dev)"

NDPI_ARGS=""
if pkg-config --exists libndpi 2>/dev/null; then
    NDPI_ARGS="-DENABLE_NDPI=ON"
    log "nDPI build dependency found; enabling application detection"
else
    log "libndpi-dev missing; nftmc-dpi will be built without nDPI application detection"
fi

log "Building Release binaries for ${PKG_NAME} ${VERSION} (${ARCH}, DPI enabled)..."
BUILD_DIR="$STAGE/build"
cmake -S "$PKG_ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release -DENABLE_DPI=ON ${NDPI_ARGS}
cmake --build "$BUILD_DIR" -j"$(nproc)"
ctest --test-dir "$BUILD_DIR" --output-on-failure

BIN="$BUILD_DIR/services/nftmc-api/nftmc-api"
BIN_DPI="$BUILD_DIR/services/nftmc-dpi/nftmc-dpi"
[[ -x "$BIN" ]] || die "Missing compiled binary $BIN"
[[ -x "$BIN_DPI" ]] || die "Missing compiled DPI daemon $BIN_DPI"
strip --strip-unneeded "$BIN" "$BIN_DPI" || true

# --- 1. Pre-compiled binary tarball ---
BIN_STAGE="$STAGE/${PKG_NAME}-${VERSION}-linux-${ARCH}"
install -d "$BIN_STAGE/bin" "$BIN_STAGE/deploy" "$BIN_STAGE/web" "$BIN_STAGE/docs"
install -m 0750 "$BIN" "$BIN_STAGE/bin/nftmc-api"
install -m 0755 "$BIN_DPI" "$BIN_STAGE/bin/nftmc-dpi"
cp -a "$PKG_ROOT/deploy/." "$BIN_STAGE/deploy/"
rm -f "$BIN_STAGE/deploy/make-deb.sh" "$BIN_STAGE/deploy/make-source-deb.sh" \
      "$BIN_STAGE/deploy/provision-dev-vms.sh" "$BIN_STAGE/deploy/vm-bootstrap-dev-user.sh"
cp -a "$PKG_ROOT/web/." "$BIN_STAGE/web/"
cp -a "$PKG_ROOT/docs/." "$BIN_STAGE/docs/"
cp -a "$PKG_ROOT/README.md" "$PKG_ROOT/CHANGELOG.md" \
      "$PKG_ROOT/LICENSE" "$PKG_ROOT/NOTICE" "$BIN_STAGE/"

mkdir -p "$PKG_ROOT/dist"
tar -czf "$PKG_ROOT/dist/${PKG_NAME}-${VERSION}-linux-${ARCH}.tar.gz" \
    -C "$STAGE" "${PKG_NAME}-${VERSION}-linux-${ARCH}"

# --- 2. Debian 13 (.deb) package ---
DEB_ROOT="$STAGE/deb"
install -d \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/opt/nftmc/bin" \
    "$DEB_ROOT/usr/share/nftmc/deploy" \
    "$DEB_ROOT/usr/share/nftmc/web" \
    "$DEB_ROOT/usr/share/doc/${PKG_NAME}"

install -m 0750 "$BIN" "$DEB_ROOT/opt/nftmc/bin/nftmc-api"
install -m 0755 "$BIN_DPI" "$DEB_ROOT/opt/nftmc/bin/nftmc-dpi"
install -m 0750 "$PKG_ROOT/deploy/cluster.sh" "$DEB_ROOT/opt/nftmc/bin/cluster.sh"
cp -a "$PKG_ROOT/deploy/." "$DEB_ROOT/usr/share/nftmc/deploy/"
rm -f "$DEB_ROOT/usr/share/nftmc/deploy/make-deb.sh" \
      "$DEB_ROOT/usr/share/nftmc/deploy/make-source-deb.sh" \
      "$DEB_ROOT/usr/share/nftmc/deploy/provision-dev-vms.sh" \
      "$DEB_ROOT/usr/share/nftmc/deploy/vm-bootstrap-dev-user.sh"
cp -a "$PKG_ROOT/web/." "$DEB_ROOT/usr/share/nftmc/web/"
cp -a "$PKG_ROOT/docs/." "$DEB_ROOT/usr/share/doc/${PKG_NAME}/"
cp -a "$PKG_ROOT/README.md" "$PKG_ROOT/CHANGELOG.md" "$DEB_ROOT/usr/share/doc/${PKG_NAME}/"
cp -a "$PKG_ROOT/LICENSE" "$PKG_ROOT/NOTICE" "$DEB_ROOT/usr/share/doc/${PKG_NAME}/"

# Debian machine-readable copyright (MIT).
cat > "$DEB_ROOT/usr/share/doc/${PKG_NAME}/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: nftable-missioncontrol
Upstream-Contact: Michal Cyganik <mike.cyganik@gmail.com>
Source: https://github.com/merfik/nftable-missioncontrol

Files: *
Copyright: 2024-2026 nftable-missioncontrol contributors
License: MIT
 Permission is hereby granted, free of charge, to any person obtaining a
 copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 DEALINGS IN THE SOFTWARE.
EOF

cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}-${DEB_REV}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Michal Cyganik <mike.cyganik@gmail.com>
Depends: nftables, mariadb-server, libmariadb3, libssl3t64, libnetfilter-queue1, libmnl0, libndpi1, openssl, curl, sudo
Recommends: nginx
Description: Zero-agent nftables and mTLS cluster control panel for Debian 13
 Hardened C17 Unix-socket control panel, multi-node mTLS proxy and
 nftmc-dpi NFQUEUE inspection daemon for nftables.
EOF

cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "configure" ]; then
    id -u nftmc >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc
    id -u nftmc-dpi >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc-dpi
    usermod -aG www-data nftmc
    usermod -aG nftmc nftmc-dpi
    install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin /var/lib/nftmc
    install -d -m 0750 -o nftmc -g adm   /var/log/nftmc
    install -d -m 0750 -o root  -g root  /etc/nftmc
    install -d -m 0700 -o nftmc -g nftmc /etc/nftmc/cluster
    chown nftmc:nftmc /opt/nftmc/bin/nftmc-api /opt/nftmc/bin/cluster.sh
    chmod 0750 /opt/nftmc/bin/nftmc-api /opt/nftmc/bin/cluster.sh
    if [ -f /opt/nftmc/bin/nftmc-dpi ]; then
        chown root:root /opt/nftmc/bin/nftmc-dpi
        chmod 0755 /opt/nftmc/bin/nftmc-dpi
    fi
    echo "nftable-missioncontrol installed. Run /usr/share/nftmc/deploy/install.sh or configure /etc/nftmc/api.conf to initialize DB and nginx."
fi
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

cat > "$DEB_ROOT/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop nftmc-api 2>/dev/null || true
    systemctl disable nftmc-api 2>/dev/null || true
    systemctl stop nftmc-dpi 2>/dev/null || true
    systemctl disable nftmc-dpi 2>/dev/null || true
fi
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/prerm"

DEB_FILE="$PKG_ROOT/dist/${PKG_NAME}_${VERSION}-${DEB_REV}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_FILE"

# Also build source archive if make-tarball.sh exists
if [[ -x "$PKG_ROOT/deploy/make-tarball.sh" ]]; then
    "$PKG_ROOT/deploy/make-tarball.sh" "$VERSION" >/dev/null
fi

(
    cd "$PKG_ROOT/dist"
    # Include the binary tarball, .deb and source tarball for this version.
    sha256sum ./*"${VERSION}"* > SHA256SUMS
)
log "Release artifacts written to $PKG_ROOT/dist:"
ls -lh "$PKG_ROOT/dist"/*"${VERSION}"*
