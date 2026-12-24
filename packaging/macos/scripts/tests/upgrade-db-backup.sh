#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
# shellcheck source=../lib/upgrade-db-backup.sh
source "$ROOT_DIR/packaging/macos/scripts/lib/upgrade-db-backup.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-upgrade-db-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT HUP INT TERM

STATE="$WORK/state"
BACKUP="$WORK/backup"
mkdir -p "$STATE"
printf 'main-database' >"$STATE/guard.db"
printf 'main-wal' >"$STATE/guard.db-wal"
printf 'analytics-database' >"$STATE/guard.db.analytics"

agenticguard_backup_upgrade_databases "$STATE" "$BACKUP"
[[ "$(<"$BACKUP/guard.db")" == main-database ]]
[[ "$(<"$BACKUP/guard.db-wal")" == main-wal ]]
[[ "$(<"$BACKUP/guard.db.analytics")" == analytics-database ]]

# Simulate a failed postinstall whose rollback uninstaller deletes live data.
rm -f "$STATE/guard.db" "$STATE/guard.db-wal" "$STATE/guard.db.analytics"
agenticguard_restore_upgrade_databases "$STATE" "$BACKUP"
[[ "$(<"$STATE/guard.db")" == main-database ]]
[[ "$(<"$STATE/guard.db-wal")" == main-wal ]]
[[ "$(<"$STATE/guard.db.analytics")" == analytics-database ]]

# A retry must not replace a retained main-database recovery snapshot when
# only the analytics database exists in the live state directory.
rm -f "$STATE/guard.db"
printf 'new-analytics' >"$STATE/guard.db.analytics"
agenticguard_backup_upgrade_databases "$STATE" "$BACKUP"
[[ "$(<"$BACKUP/guard.db")" == main-database ]]
[[ "$(<"$BACKUP/guard.db.analytics")" == analytics-database ]]

CONFIG="$WORK/install.env"
DEPLOYMENT="$WORK/deployment.env"
printf '%s\n' \
    "GUARD_GATEWAY=198.51.100.92:8443" \
    "GUARD_GATEWAY_SERVER_NAME=gateway" >"$DEPLOYMENT"
printf '%s\n' \
    "GUARD_GATEWAY='198.51.100.92:8443'" \
    "GUARD_GATEWAY_SERVER_NAME='gateway'" \
    "NEW_OLD_SETTING='old-default'" >"$CONFIG"
agenticguard_backup_upgrade_configuration "$CONFIG" "$BACKUP"
agenticguard_backup_upgrade_deployment_configuration "$DEPLOYMENT" "$BACKUP"
printf '%s\n' \
    "GUARD_GATEWAY='198.51.100.65:8443'" \
    "GUARD_GATEWAY_SERVER_NAME='new-default'" \
    "NEW_PACKAGE_SETTING='new-default'" >"$CONFIG"
printf '%s\n' \
    "GUARD_GATEWAY=198.51.100.65:8443" \
    "GUARD_GATEWAY_SERVER_NAME=gateway" >"$DEPLOYMENT"
agenticguard_restore_upgrade_configuration "$CONFIG" "$BACKUP"
agenticguard_restore_upgrade_deployment_configuration "$DEPLOYMENT" "$BACKUP"
[[ "$(<"$CONFIG")" == *"GUARD_GATEWAY='198.51.100.92:8443'"* ]]
[[ "$(<"$CONFIG")" == *"GUARD_GATEWAY_SERVER_NAME='gateway'"* ]]
[[ "$(<"$CONFIG")" == *"NEW_PACKAGE_SETTING='new-default'"* ]]
[[ "$(<"$DEPLOYMENT")" == *"GUARD_GATEWAY=198.51.100.92:8443"* ]]
[[ "$(<"$DEPLOYMENT")" == *"GUARD_GATEWAY_SERVER_NAME=gateway"* ]]

echo "upgrade database backup and rollback restore passed"
