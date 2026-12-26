# Manual Installation (step by step)

For administrators who do not want to run the installer scripts. Every step is
the exact equivalent of what `deploy/install.sh` does. Commands assume
**Debian 13 (trixie)**, a root shell (or `sudo`), and the source tree at
`$SRC` (the repository root).

Set the variables used below:

```bash
SRC=/path/to/nftable-missioncontrol
cd "$SRC"
```

> Two host roles are possible: **main** (control panel with web UI) and
> **node** (managed server, API only). Differences are marked
> `[main only]` / `[node only]`.

---

## 1. Install packages

```bash
apt-get update
apt-get install -y --no-install-recommends \
    nftables mariadb-server nginx \
    build-essential cmake pkg-config libmariadb-dev libssl-dev curl
```

`nginx` can be omitted on a node that will not expose the API over HTTP.

## 2. Create the service user

```bash
useradd -r -s /usr/sbin/nologin -d /opt/nftmc nftmc    # if it does not exist yet
usermod -aG www-data nftmc
```

## 3. Create directories

```bash
install -d -m 0750 -o nftmc -g nftmc /opt/nftmc/bin
install -d -m 0750 -o nftmc -g adm   /var/log/nftmc
install -d -m 0750 -o nftmc -g nftmc /var/lib/nftmc
install -d -m 0750 -o root  -g nftmc /etc/nftmc
install -d -m 0750 -o root  -g www-data /var/www/html/nftmc   # [main only]
```

## 4. MariaDB database and user

```bash
systemctl enable --now mariadb
# wait for the socket
for i in {1..30}; do [ -S /run/mysqld/mysqld.sock ] && break; sleep 1; done
```

```bash
mariadb -u root <<'SQL'
CREATE DATABASE IF NOT EXISTS nftmc CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
SQL
```

Authentication is `unix_socket`: the OS user `nftmc` maps to the DB user
`nftmc`, so no password is stored anywhere.

## 5. Apply the schema

```bash
mariadb -u root nftmc < deploy/schema.sql
# only needed when upgrading a database created before these columns/tables existed
# (each file is idempotent):
for m in deploy/migrate_*.sql; do mariadb -u root nftmc < "$m"; done
```

`schema.sql` is idempotent (`CREATE TABLE IF NOT EXISTS`) and seeds the
`admin` account and the default tenant.

## 6. Build from source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

The binary is `build/services/nftmc-api/nftmc-api`. Optional checks:

```bash
ctest --test-dir build --output-on-failure
```

## 7. Install the binary

```bash
install -m 0750 -o nftmc -g nftmc \
    build/services/nftmc-api/nftmc-api /opt/nftmc/bin/nftmc-api
```

## 8. Configuration file

```bash
install -m 0640 -o nftmc -g nftmc deploy/api.conf /etc/nftmc/api.conf
```

Content (`/etc/nftmc/api.conf`):

```ini
socket = /run/nftmc/nftmc.sock
db_socket = /run/mysqld/mysqld.sock
db_name = nftmc
db_pool = 4
log_level = info
```

The path can be overridden for tests with `NFTMC_CONFIG=/tmp/test.conf`.

## 9. Runtime directories (tmpfiles)

```bash
install -m 0644 deploy/nftmc-tmpfiles.conf /etc/tmpfiles.d/nftmc.conf
systemd-tmpfiles --create /etc/tmpfiles.d/nftmc.conf
```

`/run/nftmc` is normally created by systemd (`RuntimeDirectory=nftmc`,
mode `2750`, group `www-data`).

## 10. Sudoers (privileged nft operations)

```bash
install -m 0440 -o root -g root deploy/nftmc-sudoers /etc/sudoers.d/nftmc
visudo -cf /etc/sudoers.d/nftmc
```

Rules installed:

```
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -f *
nftmc ALL=(root) NOPASSWD: /usr/sbin/nft -c -f *
```

Test it:

```bash
sudo -u nftmc sudo -n /usr/sbin/nft -c -f /dev/null && echo OK
```

## 11. systemd service

```bash
install -m 0644 deploy/nftmc-api.service /etc/systemd/system/nftmc-api.service
systemctl daemon-reload
systemctl enable --now nftmc-api
systemctl status nftmc-api --no-pager
```

Unit summary: runs as `User=nftmc`, `Group=www-data`,
`RuntimeDirectory=nftmc` (`2750`), `ProtectSystem=full`,
`ReadWritePaths=/opt/nftmc /var/log/nftmc /run/nftmc`.

## 12. nginx

### [main] Full web UI vhost

```bash
install -m 0644 deploy/nginx-nftmc.conf /etc/nginx/sites-available/nftmc
ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
```

### [node] API-only vhost

```bash
install -m 0644 deploy/nginx-nftmc-node.conf /etc/nginx/sites-available/nftmc
ln -sf /etc/nginx/sites-available/nftmc /etc/nginx/sites-enabled/nftmc
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx
```

For HTTPS use `deploy/tls.sh <domain>` after DNS is pointed at the host.

To let a main panel manage this node, run `deploy/cluster.sh node init <hostname>`
instead of installing the plain API-only vhost: it creates a node client CA, a
TLS certificate and an HTTPS vhost that accepts the panel's client certificate.
See [INSTALL.md](INSTALL.md#add-a-node).

## 13. Web frontend [main only]

```bash
rm -rf /var/www/html/nftmc/*
cp -r web/. /var/www/html/nftmc/
chown -R root:www-data /var/www/html/nftmc
find /var/www/html/nftmc -type d -exec chmod 0750 {} +
find /var/www/html/nftmc -type f -exec chmod 0640 {} +
```

## 14. Admin password

The `admin` account starts with the schema's seeded hash; set a real
password immediately. Prefer the stdin variant so the password never
appears in the process list:

```bash
HASH=$(printf '%s' 'your-new-password' | /opt/nftmc/bin/nftmc-api --hash-password-stdin)
mariadb -u root nftmc -e \
    "UPDATE users SET password_hash='$HASH' WHERE username='admin'; DELETE FROM sessions;"
# or simply:
./deploy/updatepasswd.sh
```

## 15. Verification

```bash
# health over the Unix socket, as nginx would call it
runuser -u www-data -- curl -fsS --unix-socket /run/nftmc/nftmc.sock \
    http://localhost/api/v1/health

# login
TOKEN=$(curl -s -X POST -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"your-new-password"}' \
    http://localhost/api/v1/auth/login | sed 's/.*"token":"\([^"]*\)".*/\1/')

# authenticated request
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/firewall/tables

# unauthenticated request must be rejected
curl -s -o /dev/null -w '%{http_code}\n' http://localhost/api/v1/firewall/tables   # 401

# or run the full check suite
./deploy/verify.sh
```

## 15b. Optional: client-certificate (mTLS) login [main only, HTTPS]

Password login remains the default. See [MTLS.md](MTLS.md) for the design.
The short version, after HTTPS is configured:

```bash
# snippet included by nginx-nftmc-tls.conf
install -d -m 0755 /etc/nginx/snippets
install -m 0644 deploy/nginx-mtls.conf /etc/nginx/snippets/nftmc-mtls.conf

# then use the helper (creates the CA, enables verification, issues certs)
sudo ./deploy/mtls.sh enable
sudo ./deploy/mtls.sh issue admin laptop
```

The `/api/` location of the TLS vhost must pass the identity headers; the
templates in this repository already do:

```nginx
proxy_set_header X-Client-Verify $ssl_client_verify;
proxy_set_header X-Client-Fingerprint $ssl_client_fingerprint;
```

and `/etc/nftmc/api.conf` must contain `mtls_enabled = true`.

## 16. Upgrade

```bash
cmake --build build -j"$(nproc)"
systemctl stop nftmc-api
install -m 0750 -o nftmc -g nftmc build/services/nftmc-api/nftmc-api /opt/nftmc/bin/nftmc-api
mariadb -u root nftmc < deploy/schema.sql
mariadb -u root nftmc < deploy/migrate_v2_rules_columns.sql   # no-op on new schemas
[ -d web ] && { cp -r web/. /var/www/html/nftmc/ && chown -R root:www-data /var/www/html/nftmc; }
systemctl start nftmc-api
```

## 17. Uninstall

```bash
systemctl disable --now nftmc-api
rm -f /etc/systemd/system/nftmc-api.service && systemctl daemon-reload
rm -f /etc/nginx/sites-enabled/nftmc /etc/nginx/sites-available/nftmc
nginx -t && systemctl reload nginx
rm -f /etc/sudoers.d/nftmc /etc/tmpfiles.d/nftmc.conf
rm -rf /etc/nftmc /opt/nftmc /var/www/html/nftmc /var/log/nftmc

# optional: remove data too
mariadb -u root -e "DROP DATABASE nftmc; DROP USER 'nftmc'@'localhost';"
rm -rf /var/lib/nftmc
userdel nftmc
```

Or run `deploy/uninstall.sh`.
