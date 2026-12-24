#!/bin/bash
# shellcheck shell=bash

# Remove only AgenticGuard-owned per-user application state. Source repositories,
# project files and unrelated caches are intentionally outside this allowlist.
agenticguard_cleanup_user_product_state() {
    local reset_tcc="${1:-true}"
    local user uid home current relative
    while read -r user uid; do
        [[ "$uid" =~ ^[0-9]+$ && "$uid" -ge 501 ]] || continue
        home="$(
            /usr/bin/dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null |
                /usr/bin/awk 'NR == 1 { print $2 }'
        )"
        [[ "$home" == /Users/* && "$home" != "/Users/" && -d "$home" ]] || continue
        current="$(
            /bin/launchctl asuser "$uid" /bin/launchctl getenv NODE_EXTRA_CA_CERTS 2>/dev/null || true
        )"
        if [[ "$current" == "/usr/local/agenticguard/config/certs/node-extra-ca.pem" ]]; then
            /bin/launchctl asuser "$uid" /bin/launchctl unsetenv NODE_EXTRA_CA_CERTS >/dev/null 2>&1 || true
        fi
        /bin/launchctl bootout "gui/$uid/com.agenticguard.node-extra-ca" >/dev/null 2>&1 || true
        for relative in \
            "Library/Caches/AgenticGuard" \
            "Library/Caches/com.agenticguard.desktop" \
            "Library/Application Support/AgenticGuard" \
            "Library/Application Support/com.agenticguard.desktop" \
            "Library/Preferences/com.agenticguard.desktop.plist" \
            "Library/WebKit/com.agenticguard.desktop" \
            "Library/HTTPStorages/com.agenticguard.desktop" \
            "Library/Saved Application State/com.agenticguard.desktop.savedState" \
            "Library/Logs/AgenticGuard" \
            "Library/LaunchAgents/com.agenticguard.guard.plist" \
            "Library/LaunchAgents/com.agenticguard.node-extra-ca.plist"; do
            case "$home/$relative" in
                "$home"/Library/*) /bin/rm -rf "$home/$relative" ;;
            esac
        done
        local product_path
        for product_path in \
            "$home/Library/Application Support/CrashReporter"/agenticguard-desktop_*.plist \
            "$home/Library/Logs/DiagnosticReports"/agenticguard-desktop_*; do
            if [[ -e "$product_path" || -L "$product_path" ]]; then
                /bin/rm -rf -- "$product_path"
            fi
        done
        if [[ "$reset_tcc" == "true" ]]; then
            /bin/launchctl asuser "$uid" \
                "${AGENTICGUARD_TCCUTIL_BIN:-/usr/bin/tccutil}" reset \
                SystemPolicyAllFiles com.agenticguard.desktop >/dev/null 2>&1 || true
        fi
    done < <(/usr/bin/dscl . -list /Users UniqueID 2>/dev/null)
}
