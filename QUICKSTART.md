# QUICKSTART - fresh Debian 13 VPS

Short checklist. Full details: [docs/INSTALL.md](docs/INSTALL.md) ·
manual steps: [docs/MANUAL-INSTALL.md](docs/MANUAL-INSTALL.md).

## 0. Before you start
- [ ] Debian 13 (trixie) minimal install, root (or sudo)
- [ ] Internet access to the Debian mirrors (the installer uses `apt-get`)
- [ ] Tarball on the host: `nftable-missioncontrol-2.0.1.tar.gz`
- [ ] Optional: a DNS name pointing at the host (for HTTPS)

## 1. Unpack
```bash
tar -xzf nftable-missioncontrol-2.0.1.tar.gz
cd nftable-missioncontrol-2.0.1
```

## 2. Install (pick ONE role per host)
```bash
# Control panel (API + MariaDB + nginx + web UI)
sudo ./deploy/install.sh --role main --yes

# ...or a managed node (API only, no web UI)
sudo ./deploy/install.sh --role node --yes
```
Optional: `--tls panel.example.com` gets a Let's Encrypt certificate,
`ADMIN_PASSWORD='...' sudo -E ./deploy/install.sh ...` sets the admin password.
The installer also builds and enables the NFQUEUE-enabled `nftmc-dpi` daemon
when the DPI development libraries are installed (they are included in the
installer's package list). See [docs/NFTMC-DPI.md](docs/NFTMC-DPI.md).

## 3. Record / rotate the admin password
The installer printed the generated admin password once (or used
`ADMIN_PASSWORD`). Rotate it any time:
```bash
sudo ./deploy/updatepasswd.sh
```

## 4. Check it
```bash
sudo ./deploy/verify.sh
# or also test a real login:
sudo ADMIN_PASSWORD='...' ./deploy/verify.sh
```
Expected: `Failed: 0`.

## 5. Open it
- Web UI: `http://<host>/` (or `https://` with TLS)
- Health: `http://<host>/api/v1/health`
- Login as `admin` with the password printed by the installer or set via `ADMIN_PASSWORD`.

## 6. After deploy (recommended)
- [ ] Enable HTTPS: `sudo ./deploy/tls.sh <domain>`
- [ ] Optional mTLS: `sudo ./deploy/mtls.sh enable && sudo ./deploy/mtls.sh issue admin laptop`
- [ ] Add nodes: `sudo ./deploy/cluster.sh node init` on the node, then
      `sudo ./deploy/cluster.sh main add` on the panel (see
      [docs/INSTALL.md](docs/INSTALL.md#add-a-node))
- [ ] Check scheduled backups: `systemctl list-timers nftmc-backup.timer`
- [ ] Take a first manual backup: `sudo /opt/nftmc/bin/backup.sh`
- [ ] Keep the tarball / dist checksum for rollback

## Remove it
```bash
sudo ./deploy/uninstall.sh          # keeps database + /var/lib/nftmc
sudo ./deploy/uninstall.sh --purge  # removes everything
```

## If something is wrong
```bash
journalctl -u nftmc-api -n 50
sudo ./deploy/verify.sh
ls -la /run/nftmc/
```
