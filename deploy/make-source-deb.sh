#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build Debian 13 (trixie) source package (.dsc, .orig.tar.gz, .debian.tar.xz).
# Usage: ./deploy/make-source-deb.sh [VERSION] [DEB_REV]
set -euo pipefail

VERSION="${1:-1.0.0}"
DEB_REV="${2:-1}"
PKG_NAME="nftable-missioncontrol"
PKG_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

log() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }

command -v dpkg-source >/dev/null 2>&1 || {
    echo "dpkg-source not found. Install with: sudo apt-get install -y dpkg-dev debhelper" >&2
    exit 1
}

SRC_DIR="$STAGE/${PKG_NAME}-${VERSION}"
mkdir -p "$SRC_DIR"

log "Staging clean source tree for ${PKG_NAME} ${VERSION}..."
rsync -a \
    --exclude='build*' \
    --exclude='dist' \
    --exclude='.git' \
    --exclude='.gitignore' \
    --exclude='*.tar.gz' \
    --exclude='*.deb' \
    --exclude='*.dsc' \
    --exclude='*.changes' \
    --exclude='*.buildinfo' \
    "$PKG_ROOT/" "$SRC_DIR/"

# 1. Create upstream .orig.tar.gz (required for Debian 3.0 quilt source format)
log "Creating ${PKG_NAME}_${VERSION}.orig.tar.gz..."
tar -czf "$STAGE/${PKG_NAME}_${VERSION}.orig.tar.gz" -C "$STAGE" "${PKG_NAME}-${VERSION}"

# 2. Populate debian/ packaging metadata inside staged tree
mkdir -p "$SRC_DIR/debian/source"
printf '3.0 (quilt)\n' > "$SRC_DIR/debian/source/format"

# Machine-readable copyright (MIT); the repo LICENSE/NOTICE travel in the
# orig tarball.
cat > "$SRC_DIR/debian/copyright" <<'EOF'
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

cat > "$SRC_DIR/debian/control" <<EOF
Source: ${PKG_NAME}
Section: net
Priority: optional
Maintainer: Michal Cyganik <mike.cyganik@gmail.com>
Build-Depends: debhelper-compat (= 13), cmake (>= 3.16), pkg-config, libmariadb-dev, libssl-dev
Standards-Version: 4.7.0

Package: ${PKG_NAME}
Architecture: any
Depends: \${shlibs:Depends}, \${misc:Depends}, nftables, mariadb-server, libmariadb3, libssl3t64, openssl, curl, sudo
Recommends: nginx
Description: Zero-agent nftables and mTLS cluster control panel for Debian 13
 Hardened C17 Unix-socket control panel and multi-node mTLS proxy for nftables.
EOF

cat > "$SRC_DIR/debian/changelog" <<EOF
${PKG_NAME} (${VERSION}-${DEB_REV}) trixie; urgency=medium

  * Release ${VERSION}: mTLS multi-node cluster proxy, hardened local/remote
    WebSocket terminal relay, and Prometheus metrics.

 -- Mike <mike@localhost>  $(date -R)
EOF

cat > "$SRC_DIR/debian/rules" <<'EOF'
#!/usr/bin/make -f
%:
	dh $@ --buildsystem=cmake

override_dh_auto_configure:
	dh_auto_configure -- -DCMAKE_BUILD_TYPE=Release

override_dh_auto_install:
	install -D -m 0750 obj-*/services/nftmc-api/nftmc-api debian/nftable-missioncontrol/opt/nftmc/bin/nftmc-api
	install -D -m 0750 deploy/cluster.sh debian/nftable-missioncontrol/opt/nftmc/bin/cluster.sh
	install -d debian/nftable-missioncontrol/usr/share/nftmc/deploy
	install -d debian/nftable-missioncontrol/usr/share/nftmc/web
	cp -a deploy/. debian/nftable-missioncontrol/usr/share/nftmc/deploy/
	cp -a web/. debian/nftable-missioncontrol/usr/share/nftmc/web/
EOF
chmod 0755 "$SRC_DIR/debian/rules"

cat > "$SRC_DIR/debian/postinst" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "configure" ]; then
    id -u nftmc >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc
    usermod -aG www-data nftmc
    install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin /var/lib/nftmc
    install -d -m 0750 -o nftmc -g adm   /var/log/nftmc
    install -d -m 0750 -o root  -g root  /etc/nftmc
    install -d -m 0700 -o nftmc -g nftmc /etc/nftmc/cluster
    chown -R nftmc:nftmc /opt/nftmc/bin
    chmod 0750 /opt/nftmc/bin/nftmc-api /opt/nftmc/bin/cluster.sh
fi
EOF
chmod 0755 "$SRC_DIR/debian/postinst"

# 3. Build the Debian source package (.dsc + .debian.tar.xz)
log "Building Debian source package..."
(cd "$SRC_DIR" && dpkg-source -b .)

mkdir -p "$PKG_ROOT/dist"
cp -f \
    "$STAGE/${PKG_NAME}_${VERSION}.orig.tar.gz" \
    "$STAGE/${PKG_NAME}_${VERSION}-${DEB_REV}.dsc" \
    "$STAGE/${PKG_NAME}_${VERSION}-${DEB_REV}.debian.tar.xz" \
    "$PKG_ROOT/dist/"

(cd "$PKG_ROOT/dist" && sha256sum ./* > SHA256SUMS)
log "Source package artifacts written to $PKG_ROOT/dist:"
ls -lh "$PKG_ROOT/dist/${PKG_NAME}_${VERSION}"*

