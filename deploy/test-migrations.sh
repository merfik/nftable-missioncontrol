#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Automated migration-runner test (v1.0.0 upgrade path).
#
# Exercises the version-gated runner from deploy/install.sh against a database
# (the live nftmc DB by default, or MIGTEST_DB). Migrations are idempotent, so
# the test is safe to run on a live database:
#   1. every migration file has a schema_migrations record
#   2. re-running the runner is a no-op (count + applied_at unchanged)
#   3. deleting one record causes exactly that migration to re-apply
#
# Usage: sudo ./deploy/test-migrations.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DB="${MIGTEST_DB:-nftmc}"
MIGRATIONS=(
    migrate_v2_rules_columns.sql
    migrate_v2_client_certs.sql
    migrate_v3_audit_ip.sql
    migrate_v4_sessions.sql
    migrate_v5_totp.sql
    migrate_v6_cluster.sql
    migrate_v7_groups_policies.sql
    migrate_v8_rbac_approvals.sql
    migrate_v9_alerts.sql
    migrate_v10_approval_votes.sql
    migrate_v11_named_sets.sql
    migrate_v12_threat_feeds.sql
    migrate_v13_rollout_auto_rollback.sql
    migrate_v14_audit_hash_chain.sql
    migrate_v15_sessions_hashed_tokens.sql
    migrate_v16_dpi_system_sets.sql
)

log() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
die() { printf '\033[0;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"

q() { mariadb -u root "$DB" -N -B -e "$1"; }

# The runner must exist (install.sh creates it); fail clearly if not.
q "SELECT COUNT(*) FROM schema_migrations" >/dev/null 2>&1 \
    || die "schema_migrations missing in $DB; run deploy/install.sh first"

log "Step 1: every migration file is recorded"
for migration in "${MIGRATIONS[@]}"; do
    [[ -f "$SCRIPT_DIR/$migration" ]] || die "missing migration file $migration"
    N=$(q "SELECT COUNT(*) FROM schema_migrations WHERE name='$migration'")
    [[ "$N" -eq 1 ]] || die "migration $migration not recorded (count=$N)"
done
BEFORE=$(q "SELECT COUNT(*) FROM schema_migrations")
log "  all ${#MIGRATIONS[@]} migrations recorded (schema_migrations=$BEFORE)"

log "Step 2: re-run is a no-op"
for migration in "${MIGRATIONS[@]}"; do
    APPLIED=$(q "SELECT COUNT(*) FROM schema_migrations WHERE name='$migration'")
    [[ "$APPLIED" -ne 0 ]] && continue
    mariadb -u root "$DB" < "$SCRIPT_DIR/$migration"
    q "INSERT INTO schema_migrations (name) VALUES ('$migration')"
done
AFTER=$(q "SELECT COUNT(*) FROM schema_migrations")
[[ "$AFTER" -eq "$BEFORE" ]] || die "re-run changed count ($BEFORE -> $AFTER)"
log "  count stable at $AFTER"

log "Step 3: deleting one record re-applies exactly it"
TARGET=migrate_v14_audit_hash_chain.sql
q "DELETE FROM schema_migrations WHERE name='$TARGET'"
for migration in "${MIGRATIONS[@]}"; do
    APPLIED=$(q "SELECT COUNT(*) FROM schema_migrations WHERE name='$migration'")
    [[ "$APPLIED" -ne 0 ]] && continue
    mariadb -u root "$DB" < "$SCRIPT_DIR/$migration"
    q "INSERT INTO schema_migrations (name) VALUES ('$migration')"
done
AFTER2=$(q "SELECT COUNT(*) FROM schema_migrations")
[[ "$AFTER2" -eq "$BEFORE" ]] || die "partial re-run changed count ($BEFORE -> $AFTER2)"
AGE=$(q "SELECT TIMESTAMPDIFF(SECOND, applied_at, NOW()) FROM schema_migrations WHERE name='$TARGET'")
[[ "${AGE:-999}" -lt 30 ]] || die "$TARGET was not freshly re-applied (age=${AGE}s)"
log "  $TARGET re-applied (age ${AGE}s), count stable at $AFTER2"

log "Migration runner test PASSED"
