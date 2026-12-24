#!/bin/bash
# Shared by the installer preinstall and postinstall scripts. The snapshot stays
# outside AgenticGuard's state directory so the rollback uninstaller cannot
# remove it while cleaning up a failed postinstall.

AGENTICGUARD_UPGRADE_DB_FILES=(
    guard.db
    guard.db-wal
    guard.db-shm
    guard.db.analytics
    guard.db.analytics-wal
    guard.db.analytics-shm
)

agenticguard_backup_upgrade_configuration() {
    local env_file="$1"
    local backup_dir="$2"
    local backup_file="$backup_dir/install.env"

    [[ -r "$env_file" ]] || return 0
    # A retry must not replace an earlier user-selected upstream with the
    # reset defaults copied out of a newer package.
    [[ ! -f "$backup_file" ]] || return 0
    /usr/bin/install -d -m 0700 "$backup_dir" || return 1
    cp -p "$env_file" "$backup_file" || return 1
    chmod 0600 "$backup_file"
}

agenticguard_restore_upgrade_configuration() {
    local env_file="$1"
    local backup_dir="$2"
    local backup_file="$backup_dir/install.env"
    local key line temporary

    [[ -r "$backup_file" ]] || return 0
    if [[ ! -f "$env_file" ]]; then
        /usr/bin/install -d -m 0755 "$(dirname "$env_file")" || return 1
        cp -p "$backup_file" "$env_file" || return 1
        chmod 0600 "$env_file"
        return 0
    fi
    for key in GUARD_GATEWAY GUARD_GATEWAY_SERVER_NAME; do
        line="$(/usr/bin/grep -m 1 "^${key}=" "$backup_file" 2>/dev/null || true)"
        [[ -n "$line" ]] || continue
        temporary="$(mktemp "$(dirname "$env_file")/.install.env.XXXXXX")" || return 1
        ENV_KEY="$key" ENV_LINE="$line" awk '
            BEGIN {
                key = ENVIRON["ENV_KEY"]
                replacement = ENVIRON["ENV_LINE"]
            }
            index($0, key "=") == 1 {
                if (!done) print replacement
                done = 1
                next
            }
            { print }
            END { if (!done) print replacement }
        ' "$env_file" >"$temporary" || {
            rm -f "$temporary"
            return 1
        }
        chmod 0600 "$temporary"
        mv "$temporary" "$env_file" || return 1
    done
}

agenticguard_backup_upgrade_deployment_configuration() {
    local deployment_file="$1"
    local backup_dir="$2"
    local backup_file="$backup_dir/deployment.env"

    [[ -r "$deployment_file" ]] || return 0
    [[ ! -f "$backup_file" ]] || return 0
    /usr/bin/install -d -m 0700 "$backup_dir" || return 1
    cp -p "$deployment_file" "$backup_file" || return 1
    chmod 0600 "$backup_file"
}

agenticguard_restore_upgrade_deployment_configuration() {
    local deployment_file="$1"
    local backup_dir="$2"
    local backup_file="$backup_dir/deployment.env"

    [[ -f "$backup_file" ]] || return 0
    /usr/bin/install -d -m 0755 "$(dirname "$deployment_file")" || return 1
    cp -p "$backup_file" "$deployment_file" || return 1
    chmod 0644 "$deployment_file"
}

agenticguard_backup_upgrade_databases() {
    local state_dir="$1"
    local backup_dir="$2"
    local name

    if [[ -f "$state_dir/guard.db" ]]; then
        /usr/bin/install -d -m 0700 "$backup_dir"
        for name in "${AGENTICGUARD_UPGRADE_DB_FILES[@]}"; do
            rm -f "$backup_dir/$name"
            if [[ -f "$state_dir/$name" ]]; then
                cp -p "$state_dir/$name" "$backup_dir/$name"
            fi
        done
        return 0
    fi
    # If a previous failed attempt already retained a recovery snapshot and
    # the live main database is missing, never overwrite that recovery copy.
    if [[ -f "$state_dir/guard.db.analytics" && ! -d "$backup_dir" ]]; then
        /usr/bin/install -d -m 0700 "$backup_dir"
        for name in "${AGENTICGUARD_UPGRADE_DB_FILES[@]}"; do
            if [[ -f "$state_dir/$name" ]]; then
                cp -p "$state_dir/$name" "$backup_dir/$name"
            fi
        done
    fi
}

agenticguard_restore_upgrade_databases() {
    local state_dir="$1"
    local backup_dir="$2"
    local name

    [[ -d "$backup_dir" ]] || return 0
    mkdir -p "$state_dir"
    for name in "${AGENTICGUARD_UPGRADE_DB_FILES[@]}"; do
        if [[ -f "$backup_dir/$name" ]]; then
            cp -p "$backup_dir/$name" "$state_dir/$name"
        fi
    done
}
