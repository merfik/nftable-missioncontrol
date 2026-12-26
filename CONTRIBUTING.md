# Contributing

Thanks for your interest in nftable-missioncontrol.

## Before you start

- **Security issues.** Do not open a public issue. Report them privately to
  the maintainers (see `docs/SECURITY.md`).
- **Licensing.** Contributions are accepted under the project's MIT License
  (see `LICENSE`); by submitting a contribution you agree it may be
  distributed under those terms.

## Development workflow

```bash
# Build and run the test suite
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure

# Shell and JS syntax checks (JS needs node)
bash -n deploy/*.sh
node --check web/js/app.js

# Multi-VM testing
# see docs/MULTI-VM-LAB.md and docs/HA-REPLICATION.md
# lab harness repo: https://github.com/merfik/dc3lab-mc
```

Guidelines:

- C17, no new external libraries without discussion, no external JS/CDN
  dependencies in the web UI.
- Keep the API Unix-socket-only and the node agentless.
- Every new table needs a `deploy/migrate_vN_*.sql` and a `deploy/schema.sql`
  update; every mutation is audited and tenant-scoped.
- Add or update tests (`services/nftmc-api/tests`) and run `deploy/verify.sh`
  on a lab host for deployment changes.
- Use the SPDX identifier `MIT` in new source files.

## Submitting

1. Fork the repository and create a branch.
2. Make focused commits with a clear message.
3. Open a pull request describing the change and how it was tested.
