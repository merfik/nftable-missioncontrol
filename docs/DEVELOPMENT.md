# Development Guide

> **Legacy (v1) content.** Parts of this guide describe the pre-v2 layout
> (`src/`). For the current development workflow see
> [ARCHITECTURE.md](ARCHITECTURE.md) and [INSTALL.md](INSTALL.md); the API is
> documented in [API.md](API.md). For multi-VM cluster/mTLS and remote-terminal
> testing see [MULTI-VM-LAB.md](MULTI-VM-LAB.md).

## Getting Started

### Prerequisites
- Debian 13 (Trixie) or compatible
- GCC 12+ (C17 support)
- CMake 3.16+
- pkg-config
- libmariadb-dev
- nginx (for testing)
- MariaDB server

### Setup Development Environment

```bash
# Clone repository
git clone <repository-url>
cd nftable-missioncontrol

# Install build dependencies
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libmariadb-dev

# Install runtime dependencies
sudo apt-get install -y nginx mariadb-server nftables

# Set up database
sudo systemctl enable --now mariadb
sudo mariadb -u root <<'EOF'
CREATE DATABASE IF NOT EXISTS nftmc;
CREATE USER IF NOT EXISTS 'nftmc'@'localhost' IDENTIFIED VIA unix_socket;
GRANT ALL PRIVILEGES ON nftmc.* TO 'nftmc'@'localhost';
FLUSH PRIVILEGES;
EOF

# Apply schema
sudo mariadb -u root nftmc < deploy/schema.sql

# Build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
```

## Project Structure

```
nftable-missioncontrol/
├── CMakeLists.txt          # Build configuration
├── README.md               # User documentation
├── LICENSE                 # MIT license
├── AGENT.md                # Agent instructions
├── PLAN.md                 # Implementation plan
├── src/                    # C source code
│   ├── main.c              # HTTP server, signal handling
│   ├── server.c            # HTTP routing, JSON responses
│   ├── api.c               # REST endpoints, business logic
│   ├── db.c                # MariaDB connection pool
│   ├── json.c/.h           # JSON parser/writer
│   ├── nft.c               # nft command execution
│   └── nftmc_api.h         # Public API definitions
├── web/                    # Frontend SPA
│   ├── index.html
│   ├── style.css
│   └── app.js
├── deploy/                 # Deployment artifacts
│   ├── install.sh
│   ├── make-tarball.sh
│   ├── schema.sql
│   ├── nftmc-api.service
│   ├── nftmc-api-wrapper
│   ├── nftmc-tmpfiles.conf
│   ├── nftmc-sudoers
│   └── nginx-nftmc.conf
├── web/                    # Frontend assets
│   ├── index.html
│   ├── style.css
│   └── app.js
├── docs/                   # Documentation
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── DEPLOYMENT.md
│   └── SECURITY.md
├── dist/                   # Generated tarballs (gitignored)
├── build/                  # Build output (gitignored)
└── .gitignore
```

## Building

### Debug Build (Default)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
```

### Release Build
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

### Clean Build
```bash
rm -rf build
cmake -S . -B build
cmake --build build -j$(nproc)
```

### Run Tests
```bash
ctest --test-dir build --output-on-failure
```

The suites cover shared helpers (JSON/HTTP/config/password/route wildcards),
WebSocket framing (masked and unmasked), core RBAC/rate-limit/audit, admin
validators, firewall AST rendering and import validation, diagnostics input,
TOTP RFC vectors, cluster URL/proxy/RBAC validation and terminal concurrency
limits. For a manual smoke test:
sleep 1
curl --unix-socket /run/nftmc/nftmc.sock http://localhost/api/v1/health
```

## Code Style

### C Code Conventions
- **Standard**: C17 (ISO/IEC 9899:2018)
- **Indentation**: 4 spaces, no tabs
- **Line Length**: 100 characters max
- **Braces**: K&R style (opening brace on same line)
- **Naming**:
  - Functions: `snake_case` (e.g., `parse_request`)
  - Types: `snake_case_t` (e.g., `http_request_t`)
  - Constants: `UPPER_SNAKE_CASE` (e.g., `MAX_BODY_SIZE`)
  - Static functions: `static` prefix
  - Global variables: avoid, use `static` file-scope

### Error Handling
```c
// Always check return values
MYSQL_STMT *stmt = p_prepare(conn, "SELECT ...");
if (!stmt) {
    log_error("prepare failed: %s", mysql_error(conn));
    return -1;
}

// Check execute
if (mysql_stmt_execute(stmt) != 0) {
    log_error("execute failed: %s", mysql_stmt_error(stmt));
    mysql_stmt_close(stmt);
    return -1;
}
```

### Memory Management
```c
// Always check allocations
char *buf = malloc(size);
if (!buf) return -1;

// Use calloc for zero-initialization
json_value_t *v = calloc(1, sizeof(*v));
if (!v) return NULL;

// Free in reverse order of allocation
free(buf);
json_free(obj);
```

### String Handling
```c
// Safe string copy
char *safe_strdup(const char *src) {
    if (!src) return NULL;
    size_t len = strlen(src) + 1;
    char *dst = malloc(len);
    if (dst) memcpy(dst, src, len);
    return dst;
}

// Bounds-checked copy
void safe_strncpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || !src || dst_size == 0) return;
    strncpy(dst, src, dst_size - 1);
    dst[dst_size - 1] = '\0';
}
```

## Code Organization

### Module Responsibilities

| Module | Responsibility |
|--------|----------------|
| `main.c` | HTTP server, signal handling, connection loop |
| `server.c` | HTTP routing, request parsing, JSON responses |
| `api.c` | REST endpoints, CRUD, auth, nft apply logic |
| `db.c` | MariaDB connection, prepared statements |
| `json.c` | JSON parser/writer (custom, no deps) |
| `nft.c` | nft command execution via sudo |
| `nftmc_api.h` | Public types and function declarations |

### Adding New Endpoints

1. Add handler function in `api.c`:
```c
static int handle_new_endpoint(int client_fd, const http_request_t *req) {
    // Parse request
    // Validate input
    // Execute DB operations
    // Return JSON response
}
```

2. Add route to `routes[]` array:
```c
static const route_t routes[] = {
    // ... existing routes ...
    {"POST", "/api/v1/new-endpoint", handle_new_endpoint, 1},
};
```

3. Add SQL queries in `api.c` using prepared statements:
```c
MYSQL_STMT *stmt = p_prepare(db_conn, "INSERT INTO ... VALUES (?,?)");
// Bind parameters, execute, check affected rows
```

### Database Migrations

Schema changes go in `deploy/schema.sql`:
```sql
-- Migration: Add new column
ALTER TABLE tables ADD COLUMN description TEXT DEFAULT NULL;

-- Add index
CREATE INDEX idx_tables_name ON tables(name);
```

## Testing

### Multi-VM Integration Testing

Cluster/mTLS and remote-terminal changes should be validated on real VMs, not
only with `ctest`. See [MULTI-VM-LAB.md](MULTI-VM-LAB.md) for the recommended
Proxmox/QEMU topology, `provision-dev-vms.sh` / `vm-bootstrap-dev-user.sh`
usage, node enrolment with `cluster.sh`, and the v0.5.1 smoke-test checklist.

### Manual Testing Checklist

```bash
# 1. Health check
curl http://localhost/api/v1/health   # /health requires no authentication

# 2. Login
curl -X POST http://localhost/api/v1/auth/login \
  -H "Content-Type: application/json" -d '{"user":"admin"}'

# 3. CRUD operations
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/tables
curl -X POST -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":1,"name":"test","family":"inet"}' \
  http://localhost/api/v1/tables

# 3. Apply
curl -X POST http://localhost/api/v1/apply \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"dry_run":true}'

# 4. Audit
curl -H "Authorization: Bearer <token>" http://localhost/api/v1/audit
```

### API Testing Script
```bash
#!/bin/bash
# test_api.sh

TOKEN=$(curl -s -X POST http://localhost/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"user":"admin"}' | jq -r .token)

echo "Token: $TOKEN"
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/health
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/tables
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/chains
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/rules
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/audit
curl -s -H "Authorization: Bearer $TOKEN" http://localhost/api/v1/backup
```

## Debugging

### GDB Debugging
```bash
# Build with debug symbols
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build

# Run under GDB
gdb --args ./build/nftmc-api

# In GDB:
# (gdb) break main
# (gdb) run
# (gdb) bt  # backtrace on crash
```

### Logging
```bash
# Service logs
journalctl -u nftmc-api -f

# Debug output (stderr from API)
# Add fprintf(stderr, "DEBUG: %s\n", message); in code
```

### Valgrind (Memory Leaks)
```bash
# Install valgrind
sudo apt-get install valgrind

# Run under valgrind
valgrind --leak-check=full --show-leak-kinds=all ./build/nftmc-api
```

## Code Quality

### Static Analysis
```bash
# cppcheck
cppcheck --enable=all --std=c17 --force src/

# clang-tidy
clang-tidy src/*.c -- -I/usr/include/mariadb -std=c17

# Compiler warnings (already enabled in CMakeLists.txt)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

### Code Coverage
```bash
# Build with coverage
cmake -S . -B build-coverage -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="--coverage" -DCMAKE_CXX_FLAGS="--coverage"
cmake --build build-coverage

# Run tests (if available)
./build-coverage/nftmc-api &

# Generate report
lcov --capture --directory build-coverage --output-file coverage.info
genhtml coverage.info --output-directory coverage-report
```

## Contributing

### Pull Request Process
1. Fork the repository
2. Create feature branch: `git checkout -b feature/amazing-feature`
3. Make changes with tests
4. Run static analysis: `cppcheck --enable=all src/`
4. Commit: `git commit -m 'Add amazing feature'`
5. Push: `git push origin feature/amazing-feature`
5. Open Pull Request

### Commit Message Format
```
type(scope): description

[optional body]

[optional footer]
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`

Example:
```
feat(api): add backup/restore endpoints

- Added GET /api/v1/backup endpoint
- Added POST /api/v1/restore endpoint
- Updated schema.sql with backup timestamp

Closes #123
```

### Code Review Checklist
- [ ] Compiles without warnings (`-Wall -Wextra -Wpedantic`)
- [ ] No memory leaks (valgrind clean)
- [ ] Prepared statements used for all SQL
- [ ] Input validation on all user inputs
- [ ] Proper error handling with meaningful messages
- [ ] Audit log entries for mutating operations
- [ ] Documentation updated (API.md, README.md)
- [ ] No hardcoded credentials or secrets

## Release Process

```bash
# 1. Update version
# Edit CMakeLists.txt or VERSION file

# 2. Update CHANGELOG.md

# 3. Create tag
git tag -a v0.1.0 -m "Release v0.1.0"

# 4. Build tarball
./deploy/make-tarball.sh 0.1.0

# 5. Push tag
git push origin v0.1.0

# 6. Create GitHub release with tarball
```

## Code Ownership

| Module | Primary Maintainer |
|--------|-------------------|
| `main.c`, `server.c` | Core team |
| `api.c` | Core team |
| `db.c`, `json.c` | Core team |
| `nft.c` | Core team |
| `web/` (frontend) | Frontend team |
| `deploy/` | DevOps team |
| `docs/` | All contributors |

## Getting Help

- **Issues**: GitHub Issues
- **Discussions**: GitHub Discussions
- **Security**: Email security@ (see SECURITY.md)
- **Documentation**: `docs/` directory