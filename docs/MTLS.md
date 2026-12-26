# Client Certificate (mTLS) Login - Design & Operations

Optional passwordless login with X.509 client certificates, terminated by
nginx. Password login stays the default and keeps working when mTLS is on.

## Why mTLS (and not the alternatives)

| Option | Verdict |
|--------|---------|
| **Nginx mTLS** | Chosen. nginx/OpenSSL already terminate TLS; we only add certificate verification, two trusted headers and one DB lookup. ~150 lines of glue, no new cryptography. |
| Challenge-response (Ed25519/RSA in the browser) | Rejected for now: private keys would live in browser storage (XSS-exfiltratable), Ed25519 WebCrypto support is not universal, and nonce/replay handling is custom security code to own forever. |
| Custom TLS/DSA handshake in C | Rejected: re-implementing a TLS state machine is 1,500+ lines of memory-unsafe risk with zero benefit over nginx. |

WebAuthn/passkeys would be the standard passwordless answer long-term, but the
server-side C implementation is a much larger project.

## Architecture

```
Browser ──TLS + client cert──► nginx ──Unix socket──► nftmc-api
                               │  verifies cert against the
                               │  nftmc client CA, sets
                               │  X-Client-Verify / X-Client-Fingerprint
```

1. nginx (HTTPS vhost only) is configured with
   `ssl_client_certificate /etc/nftmc/mtls/ca.crt; ssl_verify_client optional;`
   so a certificate is requested but not required (password login still works).
2. The `/api/` location of the TLS vhost passes `$ssl_client_verify` and
   `$ssl_client_fingerprint` to the API as headers (they must be set in the
   location itself - nginx does not inherit `proxy_set_header` when a location
   defines its own). On the plain-HTTP vhosts nginx explicitly forces
   `X-Client-Verify: NONE`, so a client cannot spoof the headers over port 80.
3. `auth_guard()` accepts a request when either:
   - a valid `Bearer` session token is present (existing path), or
   - `mtls_enabled = true` in `api.conf`, `X-Client-Verify` is `SUCCESS`, and
     the SHA-1 fingerprint matches an active row in `client_certs`.
4. The matched user/role/tenant is attached to the request as a session, so
   tenant scoping and `/auth/me` work exactly like password sessions.

### Why SHA-1 fingerprints?

`$ssl_client_fingerprint` is nginx's SHA-1 fingerprint (lowercase hex, no
separators). It is an *identity lookup* for a certificate that nginx has
already verified against our CA - not a signature. A second-preimage attack on
SHA-1 is still infeasible, and a collision would require our CA to sign the
attacker's certificate. Revocation is immediate: delete or flag the DB row.

### Trust boundaries

- The API socket is `0660 nftmc:www-data`; nginx (www-data) is the only HTTP
  ingress. Any process in group `www-data` can forge headers - that is the same
  trust boundary as nginx itself.
- `mtls_enabled` defaults to **false**, so headers are ignored unless the
  administrator explicitly enabled certificate login.
- Client certificates only exist inside TLS: mTLS requires the HTTPS vhost
  (`deploy/tls.sh <domain>`).

Cluster nodes reuse the same `client_certs` and `X-Client-*` header mechanism,
but with a **separate** client CA (`/etc/nftmc/mtls/` on the node, managed by
`deploy/cluster.sh`) that signs only the main panel's client certificate. On a
node, the `cluster-main` user exists solely for certificate authentication and
has a locked password. See [ARCHITECTURE.md](ARCHITECTURE.md#cluster).

## Data model

```sql
CREATE TABLE client_certs (
  id INT PRIMARY KEY AUTO_INCREMENT,
  user_id INT NOT NULL,
  fingerprint CHAR(40) NOT NULL,   -- nginx $ssl_client_fingerprint (SHA-1 hex)
  label VARCHAR(64),
  subject VARCHAR(255),
  serial VARCHAR(64),
  revoked TINYINT NOT NULL DEFAULT 0,
  last_seen TIMESTAMP NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_cert_fingerprint (fingerprint),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
```

A separate table (rather than a column on `users`) allows multiple
certificates per user, per-certificate labels, revocation and last-seen
tracking. Migration: `deploy/migrate_v2_client_certs.sql`.

## Operations

Prerequisites: the control panel is installed with TLS (`deploy/tls.sh`).

```bash
# 1. Enable mTLS (creates the client CA, enables nginx verification + API flag)
sudo ./deploy/mtls.sh enable

# 2. Issue a certificate for a user (creates a .p12 for browser import)
sudo ./deploy/mtls.sh issue admin laptop

# 3. Inspect / revoke
sudo ./deploy/mtls.sh list
sudo ./deploy/mtls.sh revoke <id|fingerprint>

# 4. Turn it off again (password login is unaffected either way)
sudo ./deploy/mtls.sh disable
```

`issue` prints the PKCS#12 path, its import password and the certificate
fingerprint. Import the `.p12` into the OS/browser certificate store:

- Chrome/Chromium/Edge (Linux): NSS store, e.g.
  `pk12util -i admin-laptop.p12 -d sql:$HOME/.pki/nssdb`
- Firefox: Settings → Certificates → Your Certificates → Import
- macOS: Keychain Access → double-click the `.p12`
- Windows: double-click → Certificate Import Wizard → Personal

The next visit to the HTTPS panel offers the certificate; the API then
authenticates the request without a password.

## Files

| Path | Purpose |
|------|---------|
| `/etc/nftmc/mtls/ca.crt`, `ca.key` | Client certificate authority (key 0600 root) |
| `/etc/nftmc/mtls/clients/<user>/` | Issued keys/certs/`.p12` (0600) |
| `/etc/nginx/snippets/nftmc-mtls.conf` | `ssl_verify_client` + trusted proxy headers |
| `/etc/nftmc/api.conf` | `mtls_enabled = true|false` |

## Security notes

- Keep `ca.key` offline/root-only. Anyone with it can mint client certs.
- Revocation is a DB update; there is no CRL/OCSP plumbing needed.
- Password login remains available; disable it later if you want cert-only by
  adding an auth policy (not implemented yet).
- Always access the panel over HTTPS; the HTTP vhost deliberately forces
  `X-Client-Verify: NONE`.
- `verify.sh` reports the mTLS state when configured.

## Testing

- Unit: fingerprint normalisation and header trust logic (integration below).
- Integration (this server): temporary self-signed TLS vhost on port 8443,
  client certificate signed by the test CA, API instance with
  `mtls_enabled = true` and a `client_certs` row:
  - no certificate → 401
  - valid certificate → 200 (`/auth/me` returns the mapped user)
  - revoked certificate → 401
  - spoofed `X-Client-Verify: SUCCESS` over plain HTTP → 401
