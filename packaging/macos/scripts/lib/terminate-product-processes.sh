#!/bin/bash
# shellcheck shell=bash

# Stop lifecycle helpers and Guard processes left by the version being
# upgraded. Bootout alone can race with a watchdog's already-running recovery
# child; leaving that old binary alive lets it keep scanning the user's home
# under the installer's TCC responsibility.
agenticguard_terminate_legacy_processes() {
    local pkill="${AGENTICGUARD_PKILL:-/usr/bin/pkill}"
    local pgrep="${AGENTICGUARD_PGREP:-/usr/bin/pgrep}"
    local sleep="${AGENTICGUARD_SLEEP:-/bin/sleep}"
    local control="${AGENTICGUARD_CONTROL_PATH:-/usr/local/agenticguard/bin/agenticguard-control}"
    local guard="${AGENTICGUARD_GUARD_PATH:-/usr/local/agenticguard/bin/guard}"
    local fence="${AGENTICGUARD_NETWORK_FENCE_PATH:-/usr/local/agenticguard/bin/agenticguard-network-fence}"
    local pattern attempt remaining

    for pattern in "$control" "$guard" "$fence"; do
        "$pkill" -TERM -f "$pattern" >/dev/null 2>&1 || true
    done

    for attempt in {1..20}; do
        remaining=false
        for pattern in "$control" "$guard" "$fence"; do
            if "$pgrep" -f "$pattern" >/dev/null 2>&1; then
                remaining=true
            fi
        done
        if [[ "$remaining" == "false" ]]; then
            return 0
        fi
        "$sleep" 0.05
    done

    for pattern in "$control" "$guard" "$fence"; do
        "$pkill" -KILL -f "$pattern" >/dev/null 2>&1 || true
    done
}
