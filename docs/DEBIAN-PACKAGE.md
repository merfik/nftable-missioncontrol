# Debian 13 native package (.deb)

`deploy/make-deb.sh` builds two artifacts from the same tree:

- `dist/nftable-missioncontrol_<version>-1_amd64.deb` — native Debian 13
  package (`nftmc-api` + NFQUEUE-enabled `nftmc-dpi` binaries + deploy/web/docs
  trees, runtime dependencies on `libnetfilter-queue1` and `libmnl0`)
- `dist/nftable-missioncontrol-<version>-linux-amd64.tar.gz` — prebuilt
  binary tarball with the same binaries and assets (no compiler needed on the
  target)

`deploy/make-source-deb.sh` builds a source package
(`.orig.tar.gz` + `.debian.tar.xz` + `.dsc`) for reproducible rebuilds.

`deploy/install.sh` picks its mode automatically:

- **source tree** (`CMakeLists.txt` present — git checkout or source
  tarball): compiles `nftmc-api` and the NFQUEUE-enabled `nftmc-dpi` from
  source when the DPI development libraries are present,
- **prebuilt binary tarball** (`bin/nftmc-api` next to `deploy/`+`web/`):
  installs the shipped `nftmc-api` and NFQUEUE-enabled `nftmc-dpi` binaries
  (previous binaries are saved as `.bak`),
- **.deb layout** (binary already at `/opt/nftmc/bin/nftmc-api`, trees under
  `/usr/share/nftmc`): reuses the installed binary.

All three paths are covered by the verified flow below.

## Build

On a Debian 13 host with `build-essential`, `cmake`, `pkg-config`,
`libmariadb-dev`, `libssl-dev`, `libnetfilter-queue-dev`, `libmnl-dev`,
`dpkg-dev`, `debhelper` and `rsync`:

```bash
./deploy/make-deb.sh 2.0.1 1
# or, from the repo root:
./deploy/make-deb.sh            # version defaults to CMakeLists.txt (2.0.1)
```

The script compiles with `-DENABLE_DPI=ON`, runs `ctest`, strips both
binaries, assembles the package (`dpkg-deb --build --root-owner-group`),
writes `dist/SHA256SUMS` and also produces the source tarball via
`make-tarball.sh`.

## Source package

`deploy/make-source-deb.sh 2.0.1 1` produces a Debian source package
(`.dsc` + `.orig.tar.gz` + `.debian.tar.xz`, format `3.0 (quilt)`). Rebuild
the binary package from it (build-deps: `debhelper`, `cmake`, `pkg-config`,
`libmariadb-dev`, `libssl-dev`, `libnetfilter-queue-dev`, `libmnl-dev`,
`fakeroot`):

```bash
dpkg-source -x nftable-missioncontrol_2.0.1-1.dsc
cd nftable-missioncontrol-2.0.1
dpkg-buildpackage -us -uc -b
```

## Install

```bash
# apt resolves the Depends (nftables, mariadb-server, libmariadb3, …) itself:
sudo apt install ./dist/nftable-missioncontrol_2.0.1-1_amd64.deb
# (dpkg -i works too, once the dependencies are present)

sudo /usr/share/nftmc/deploy/install.sh --role main --yes   # control panel
# or, for a managed node:
sudo /usr/share/nftmc/deploy/install.sh --role node --yes
```

`postinst` creates the `nftmc` and `nftmc-dpi` users and directories and sets
ownership/modes on `/opt/nftmc/bin/nftmc-api` and
`/opt/nftmc/bin/nftmc-dpi`; the actual configuration (MariaDB schema,
migrations, systemd units, nginx, admin password, enabling/restarting both
services) is performed by `install.sh`, which detects the packaged layout and
reuses the prebuilt binaries instead of compiling.

> `install.sh` generates a random admin password when `ADMIN_PASSWORD` is not
> set and prints it once. Rotate later with
> `sudo /usr/share/nftmc/deploy/updatepasswd.sh --user admin --password …`.

## Verify

```bash
sudo /usr/share/nftmc/deploy/verify.sh
```

Expect `Failed: 0`. A `MariaDB listens on TCP 3306` warning is benign unless
you enable `skip-networking`.

## Upgrade

```bash
sudo apt install ./dist/nftable-missioncontrol_<new>-1_amd64.deb
sudo /usr/share/nftmc/deploy/install.sh --role main --yes
```

`install.sh` takes a pre-upgrade database backup
(`/var/lib/nftmc/backups/pre-upgrade-*.sql.gz`), re-runs the version-gated
migrations and restarts the service; database content is preserved. The `.deb`
upgrade replaces the binaries in place (source-tree and prebuilt-tarball
re-installs save the previous binaries as `/opt/nftmc/bin/nftmc-api.bak` and
`/opt/nftmc/bin/nftmc-dpi.bak`).

Re-running `install.sh` **keeps the existing admin password** unless
`ADMIN_PASSWORD` is set (a fresh install without `ADMIN_PASSWORD` generates a
random one and prints it exactly once), so upgrades never lock you out.

## Uninstall

```bash
# Stops/disables the services and units, removes the nginx site, /etc/nftmc,
# /opt/nftmc, the web UI and logs. --purge additionally drops the database,
# /var/lib/nftmc and the nftmc user.
sudo /usr/share/nftmc/deploy/uninstall.sh --purge --yes
sudo apt purge -y nftable-missioncontrol
```

Omit `--purge` to keep database/user/data for a reinstall. A manual
fallback (unit/nginx/config cleanup) is documented in DEPLOYMENT.md.

## Verified flow (clean Debian 13 VM, 2026-12-28, v1.0.0)

Run on `pkg-test-01` — a fresh Debian 13 (trixie) VM created from the lab's
base image (cloud-init seed, nothing preinstalled), packages from
`deb.debian.org`:

**Build.** `./deploy/make-deb.sh 1.0.0 1` → Release build, `ctest`
**20/20 passed**, artifacts in `dist/` (`.deb`, prebuilt tarball, source
tarball, `SHA256SUMS`).

**Source package.** `make-source-deb.sh 1.0.0 1` → `.dsc` + `.orig.tar.gz` +
`.debian.tar.xz`; `dpkg-source -x` round-trips and `dpkg-buildpackage -us
-uc -b` rebuilds the binary package from source (ctest 20/20 again,
`SRCBUILD_RC=0`).

**Install + verify.**

```
$ sudo apt install ./dist/nftable-missioncontrol_1.0.0-1_amd64.deb
Setting up nftable-missioncontrol (1.0.0-1) ...
nftable-missioncontrol installed. Run /usr/share/nftmc/deploy/install.sh ...

$ sudo ADMIN_PASSWORD=… /usr/share/nftmc/deploy/install.sh --role main --yes
[INFO] Using prebuilt binary already installed at /opt/nftmc/bin/nftmc-api
[INFO] Installation complete!

$ sudo /usr/share/nftmc/deploy/verify.sh
Passed: 27  Warnings: 1  Failed: 0
$ curl -s http://localhost/api/v1/health
{"status":"ok","service":"nftmc-api"}
```

(The single warning is the benign `MariaDB listens on TCP 3306` one.)

**Upgrade.** `1.0.0-1` → `1.0.0-2` via `apt install` + `install.sh` re-run:
pre-upgrade DB backup taken (`pre-upgrade-*.sql.gz`), admin password kept,
`verify.sh` again `Passed: 27  Warnings: 1  Failed: 0`, login works after
the upgrade.

**Uninstall.** `uninstall.sh --purge --yes` + `apt purge`: package gone
(`dpkg-query`: not installed), `nftmc` user gone, `nftmc-api` inactive,
`/opt/nftmc` + `/etc/nftmc` removed, `nftmc` database dropped, nginx vhost
removed — nothing left behind.

**Tarball path.** On the same VM after the purge: extract
`nftable-missioncontrol-1.0.0-linux-amd64.tar.gz` → `install.sh --role main`
installs the shipped `bin/nftmc-api` → `verify.sh` `Passed: 27  Warnings: 1
Failed: 0` and login works — the prebuilt-tarball flow installs cleanly from
scratch. (This exposed a real bug, fixed here: `install.sh` previously
required the binary to already exist at `/opt/nftmc/bin/` and never installed
the tarball's own `bin/nftmc-api`.)

> The flow above is the historical v1.0.0 packaging verification. The
> v2.0.1 release ships the NFQUEUE-enabled `nftmc-dpi` daemon in both the
> `.deb` and prebuilt tarball and requires the DPI development libraries for
> source/source-package builds; the v2.0.1 build/package checks are recorded
> in the release notes.
