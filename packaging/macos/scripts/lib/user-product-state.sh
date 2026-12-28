#!/bin/bash
# shellcheck shell=bash

# Remove only AgenticGuard-owned per-user application state. Source repositories,
# project files and unrelated caches are intentionally outside this allowlist.
agenticguard_cleanup_user_product_state() {
    local reset_tcc="${1:-true}"
    local dscl_bin="${AGENTICGUARD_DSCL_BIN:-/usr/bin/dscl}"
    local launchctl_bin="${AGENTICGUARD_LAUNCHCTL_BIN:-/bin/launchctl}"
    local tccutil_bin="${AGENTICGUARD_TCCUTIL_BIN:-/usr/bin/tccutil}"
    local node_ca_bundle="${AGENTICGUARD_NODE_CA_BUNDLE:-/usr/local/agenticguard/config/certs/node-extra-ca.pem}"
    local users_root="${AGENTICGUARD_USERS_ROOT:-/Users}"
    local users user uid home current relative path failures=0

    users="$("$dscl_bin" . -list /Users UniqueID 2>/dev/null || true)"
    while read -r user uid; do
        [[ -n "$user" && "$uid" =~ ^[0-9]+$ && "$uid" -ge 501 ]] || continue
        home="$(
            "$dscl_bin" . -read "/Users/$user" NFSHomeDirectory 2>/dev/null |
                /usr/bin/awk 'NR == 1 { print $2 }'
        )"
        [[ "$home" == "$users_root"/* && "$home" != "$users_root/" && -d "$home" ]] || continue

        current="$(
            "$launchctl_bin" asuser "$uid" "$launchctl_bin" getenv NODE_EXTRA_CA_CERTS \
                2>/dev/null || true
        )"
        current="${current%$'\n'}"
        if [[ "$current" == "$node_ca_bundle" ]]; then
            "$launchctl_bin" asuser "$uid" \
                "$launchctl_bin" unsetenv NODE_EXTRA_CA_CERTS >/dev/null 2>&1 ||
                failures=$((failures + 1))
        fi
        for relative in \
            com.agenticguard.node-extra-ca \
            com.agenticguard.guard \
            com.agenticguard.transparent; do
            "$launchctl_bin" bootout "gui/$uid/$relative" >/dev/null 2>&1 || true
        done

        for relative in \
            "Library/Caches/AgenticGuard" \
            "Library/Caches/com.agenticguard.desktop" \
            "Library/Caches/com.agenticguard.guard" \
            "Library/Application Support/AgenticGuard" \
            "Library/Application Support/com.agenticguard.desktop" \
            "Library/Preferences/com.agenticguard.desktop.plist" \
            "Library/Preferences/com.agenticguard.guard.plist" \
            "Library/WebKit/com.agenticguard.desktop" \
            "Library/HTTPStorages/com.agenticguard.desktop" \
            "Library/Containers/com.agenticguard.desktop" \
            "Library/Application Scripts/com.agenticguard.desktop" \
            "Library/Saved Application State/com.agenticguard.desktop.savedState" \
            "Library/Logs/AgenticGuard" \
            "Library/Logs/com.agenticguard.desktop" \
            "Library/LaunchAgents/com.agenticguard.guard.plist" \
            "Library/LaunchAgents/com.agenticguard.transparent.plist" \
            "Library/LaunchAgents/com.agenticguard.node-extra-ca.plist" \
            "Applications/AgenticGuard.app"; do
            path="$home/$relative"
            case "$path" in
                "$home"/Library/*|"$home"/Applications/AgenticGuard.app) ;;
                *) continue ;;
            esac
            if [[ -e "$path" || -L "$path" ]]; then
                /bin/rm -rf "$path" || failures=$((failures + 1))
            fi
            if [[ -e "$path" || -L "$path" ]]; then
                failures=$((failures + 1))
            fi
        done

        for path in \
            "$home/Library/Application Support/CrashReporter"/agenticguard-desktop_*.plist \
            "$home/Library/Logs/DiagnosticReports"/agenticguard-desktop_* \
            "$home/Library/Preferences/ByHost"/com.agenticguard.desktop.*.plist \
            "$home/Library/Preferences/ByHost"/com.agenticguard.guard.*.plist; do
            if [[ -e "$path" || -L "$path" ]]; then
                /bin/rm -rf -- "$path" || failures=$((failures + 1))
            fi
        done

        if [[ "$reset_tcc" == "true" ]]; then
            "$launchctl_bin" asuser "$uid" \
                "$tccutil_bin" reset SystemPolicyAllFiles com.agenticguard.desktop \
                >/dev/null 2>&1 || true
        fi
    done <<<"$users"

    [[ "$failures" -eq 0 ]]
}
