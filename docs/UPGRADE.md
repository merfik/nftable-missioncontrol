# Upgrading nftable-missioncontrol

This guide covers in-place upgrades of an existing control panel or node. The
migration runner is **version-gated**: `deploy/schema_migrations` records which
migrations have been applied, so re-running `install.sh` is safe and each
migration runs exactly once.

## Before you upgrade

1. **Read the CHANGELOG** for the target version. Note any new mandatory
   migrations, config keys or behaviour changes.
2. **Take your own backup** in addition to the automatic pre-upgrade dump:
   ```bash
   sudo mariadb-dump -u root nftmc | gzip > /root/nftmc-manual-$(date -u +%F).sql.gz
   sudo cp -a /etc/nftmc /root/nftmc-etc-$(date -u +%F)
   ```
3. Confirm the target host is **Debian 13** and the service is healthy:
   ```bash
   sudo /usr/share/nftmc/deploy/verify.sh   # or deploy/verify.sh from a tree
   ```

## Upgrading from a tarball / source tree

```bash
# new code on the host
git fetch && git checkout v2.0.1        # or unpack the new tarball
./deploy/install.sh --role main --yes   # or --role node --yes
```

`install.sh` will:

1. create/refresh the `nftmc` database user and the `schema_migrations` table;
2. if the database already contains tables, write a compressed **pre-upgrade
   backup** to `/var/lib/nftmc/backups/pre-upgrade-<UTC>.sql.gz` (keeps the 5
   most recent);
3. apply the idempotent base schema;
4. apply each **pending** migration in order and record it in
   `schema_migrations`;
5. rebuild/reinstall the binaries (source tree) or reuse the packaged binaries
   (`.deb`), refresh configuration, systemd units and nginx, then restart.

Source-tree installs compile the NFQUEUE-enabled `nftmc-dpi` daemon when
`libnetfilter-queue-dev` and `libmnl-dev` are available and install/restart it
alongside `nftmc-api`; release `.deb` and prebuilt binary tarballs already
ship it. Previous binaries are kept as `/opt/nftmc/bin/nftmc-api.bak` and
`/opt/nftmc/bin/nftmc-dpi.bak`.

## Upgrading a `.deb` install

```bash
sudo dpkg -i nftable-missioncontrol_<new>-1_amd64.deb
sudo /usr/share/nftmc/deploy/install.sh --role main --yes
```

The package only swaps files; the migration runner above does the schema work.

## After upgrading

```bash
sudo systemctl status nftmc-api
# when the DPI daemon is installed:
sudo systemctl status nftmc-dpi
/opt/nftmc/bin/nftmc-dpi --version   # -> nftmc-dpi 2.0.1 (nfqueue)
sudo /usr/share/nftmc/deploy/verify.sh
curl -s --unix-socket /run/nftmc/nftmc.sock http://localhost/api/v1/health
```

Check the migration log and the applied set:

```bash
sudo mariadb -u root nftmc -e "SELECT name, applied_at FROM schema_migrations ORDER BY id;"
```

### Expected behaviour changes

- **All sessions are invalidated.** Bearer tokens are now stored hashed
  (`sessions.id` holds a SHA-256 digest), so `migrate_v15_sessions_hashed_tokens.sql`
  clears the `sessions` table: every browser/CLI client must log in again after
  the upgrade. This also applies to `mtls.sh revoke` (affected user) and
  `mtls.sh disable` (everyone).
- **The admin password is no longer `admin`.** `schema.sql` ships no default
  credential; `install.sh` creates the admin user with `ADMIN_PASSWORD` or a
  generated random password that is printed once. Rotate later with
  `sudo deploy/updatepasswd.sh --user admin`.
- **Webhook channels must be public HTTPS.** Channel create/update now rejects
  `http://`, loopback and link-local targets (SSRF protection); delivery re-checks
  and pins the resolved address.
- **Rollout target listings are tenant-scoped.** A rollout can no longer reveal
  another tenant's server names or endpoints.

## Rolling back

- **Binaries**: `install.sh` saves the previous binaries as
  `/opt/nftmc/bin/nftmc-api.bak` (and `nftmc-dpi.bak` when the daemon is
  replaced); restore them and restart if the new build misbehaves.
- **Database**: migrations are forward-only. To revert data, restore the
  automatic pre-upgrade dump (or your manual backup):
  ```bash
  sudo gunzip < /var/lib/nftmc/backups/pre-upgrade-<STAMP>.sql.gz | sudo mariadb -u root nftmc
  ```
  Then restore the old binary/config. There is no automated down-migration;
  plan schema changes accordingly.

## Automated upgrade test

`deploy/test-migrations.sh` exercises the runner against a throwaway database
(`nftmc_migtest`): fresh apply records every migration, a re-run is a no-op,
and deleting one record re-applies exactly that migration.

```bash
sudo ./deploy/test-migrations.sh
```

A full cross-version upgrade test (v2.0.0 → v2.0.1, or older → v2.0.1) belongs on a lab VM:
install the old release, then run the steps above and confirm `verify.sh`
passes against the upgraded schema.
