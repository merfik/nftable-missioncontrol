# Debian 13 native package (.deb)

`deploy/make-deb.sh` builds two artifacts from the same tree:

- `dist/nftable-missioncontrol_<version>-1_amd64.deb` — native Debian 13
  package (prebuilt binary + deploy/web/docs trees)
- `dist/nftable-missioncontrol-<version>-linux-amd64.tar.gz` — prebuilt
  binary tarball (no compiler needed on the target)

`deploy/make-source-deb.sh` builds a source package
(`.orig.tar.gz` + `.debian.tar.xz` + `.dsc`) for reproducible rebuilds.

The tarball installer path (`deploy/make-tarball.sh` + `deploy/install.sh`
from a source tree) is unaffected: `install.sh` compiles from source when it
finds `CMakeLists.txt`, and switches to the prebuilt binary shipped by the
`.deb` (under `/usr/share/nftmc`) when it does not.

## Build

On a Debian 13 host with `build-essential`, `cmake`, `libmariadb-dev`,
`libssl-dev` and `dpkg-dev`:

```bash
./deploy/make-deb.sh 1.0.0 1
# or, from the repo root after a release tag:
./deploy/make-deb.sh            # defaults to the current version
```

The script compiles, runs `ctest`, strips the binary, assembles the package
(`dpkg-deb --build --root-owner-group`), writes
`dist/SHA256SUMS` and also produces the source tarball via
`make-tarball.sh`.

## Install

```bash
sudo dpkg -i dist/nftable-missioncontrol_1.0.0-1_amd64.deb
sudo /usr/share/nftmc/deploy/install.sh --role main --yes   # control panel
# or, for a managed node:
sudo /usr/share/nftmc/deploy/install.sh --role node --yes
```

`postinst` only creates the `nftmc` user and directories; the actual
configuration (MariaDB schema, migrations, systemd units, nginx, admin
password) is performed by `install.sh`, which detects the packaged layout and
reuses the prebuilt binary instead of compiling.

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
sudo dpkg -i dist/nftable-missioncontrol_<new>-1_amd64.deb
sudo /usr/share/nftmc/deploy/install.sh --role main --yes
```

`install.sh` backs up the previous binary to
`/opt/nftmc/bin/nftmc-api.bak`, re-runs idempotent migrations and restarts the
service. Database content is preserved.

## Uninstall

```bash
sudo dpkg --purge nftable-missioncontrol
```

`prerm` stops/disables `nftmc-api`; dpkg removes the package-owned binary and
the `/usr/share/nftmc` tree. **Configuration and data are intentionally
preserved** (`/etc/nftmc`, `/var/lib/nftmc`, the MariaDB database, nginx vhost
and systemd units installed by `install.sh`), so a reinstall picks up the
existing setup. Remove those manually only when you really want a clean slate:

```bash
sudo systemctl disable --now nftmc-api nftmc-backup.timer
sudo rm -rf /etc/nftmc /var/lib/nftmc /var/log/nftmc /var/www/html/nftmc
sudo rm -f /etc/systemd/system/nftmc-*.service /etc/systemd/system/nftmc-*.timer
sudo rm -f /etc/nginx/sites-enabled/nftmc /etc/nginx/sites-available/nftmc
sudo rm -f /etc/nginx/snippets/nftmc-mtls.conf /etc/logrotate.d/nftmc
sudo rm -f /etc/tmpfiles.d/nftmc.conf /etc/sudoers.d/nftmc
sudo userdel nftmc
```

## Verified flow (Debian 13, lab panel VM)

```
$ sudo dpkg -i nftable-missioncontrol_1.0.0-1_amd64.deb
Setting up nftable-missioncontrol (1.0.0-1) ...
nftable-missioncontrol installed. Run /usr/share/nftmc/deploy/install.sh ...

$ sudo /usr/share/nftmc/deploy/install.sh --role main --yes
[INFO] Using prebuilt binary shipped with the .deb package
[INFO] Installation complete!

$ sudo /usr/share/nftmc/deploy/verify.sh
Passed: 28  Warnings: 1  Failed: 0

$ sudo dpkg --purge nftable-missioncontrol
Removing nftable-missioncontrol (1.0.0-1) ...
$ dpkg -s nftable-missioncontrol
dpkg-query: package 'nftable-missioncontrol' is not installed ...
```

After purging, restoring the previous binary and restarting the service
returns the host to a healthy state (`verify.sh` `Failed: 0`), confirming the
package is safely removable without data loss.
