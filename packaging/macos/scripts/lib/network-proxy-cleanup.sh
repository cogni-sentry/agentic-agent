#!/bin/bash
# shellcheck shell=bash

# Remove only proxy fields owned by AgenticGuard. A disabled PAC URL is still
# persisted configuration, so turning the switch off is not sufficient for a
# clean uninstall. Other proxy servers, ports, bypass lists and third-party PAC
# URLs are deliberately left untouched.
AGENTICGUARD_NETWORK_PREFERENCES="${AGENTICGUARD_NETWORK_PREFERENCES:-/Library/Preferences/SystemConfiguration/preferences.plist}"
AGENTICGUARD_NETWORKSETUP_BIN="${AGENTICGUARD_NETWORKSETUP_BIN:-/usr/sbin/networksetup}"
AGENTICGUARD_PLUTIL_BIN="${AGENTICGUARD_PLUTIL_BIN:-/usr/bin/plutil}"
AGENTICGUARD_PLISTBUDDY_BIN="${AGENTICGUARD_PLISTBUDDY_BIN:-/usr/libexec/PlistBuddy}"
AGENTICGUARD_MANAGED_PAC_URL="file:///usr/local/agenticguard/config/agenticguard-codex.pac"

agenticguard_disable_managed_proxies() {
    local services service proxy
    services="$("$AGENTICGUARD_NETWORKSETUP_BIN" -listallnetworkservices 2>/dev/null | /usr/bin/tail -n +2 || true)"
    while IFS= read -r service; do
        [[ -z "$service" || "$service" == \** ]] && continue
        proxy="$("$AGENTICGUARD_NETWORKSETUP_BIN" -getsecurewebproxy "$service" 2>/dev/null || true)"
        if [[ "$proxy" == *"Enabled: Yes"* &&
            "$proxy" == *"Server: 127.0.0.1"* &&
            "$proxy" == *"Port: 18080"* ]]; then
            "$AGENTICGUARD_NETWORKSETUP_BIN" -setsecurewebproxystate "$service" off || return 1
        fi
        proxy="$("$AGENTICGUARD_NETWORKSETUP_BIN" -getautoproxyurl "$service" 2>/dev/null || true)"
        if [[ "$proxy" == *"$AGENTICGUARD_MANAGED_PAC_URL"* ]]; then
            "$AGENTICGUARD_NETWORKSETUP_BIN" -setautoproxystate "$service" off || return 1
        fi
    done <<<"$services"
}

agenticguard_clear_managed_pac_urls() {
    local preferences="$AGENTICGUARD_NETWORK_PREFERENCES"
    local ids id url service

    [[ -f "$preferences" ]] || return 0
    ids="$("$AGENTICGUARD_PLUTIL_BIN" -extract NetworkServices raw -o - "$preferences" 2>/dev/null || true)"
    while IFS= read -r id; do
        [[ -n "$id" ]] || continue
        url="$("$AGENTICGUARD_PLUTIL_BIN" \
            -extract "NetworkServices.$id.Proxies.ProxyAutoConfigURLString" raw \
            -o - "$preferences" 2>/dev/null || true)"
        [[ "$url" == "$AGENTICGUARD_MANAGED_PAC_URL" ]] || continue
        service="$("$AGENTICGUARD_PLUTIL_BIN" \
            -extract "NetworkServices.$id.UserDefinedName" raw \
            -o - "$preferences" 2>/dev/null || true)"
        "$AGENTICGUARD_PLISTBUDDY_BIN" \
            -c "Delete :NetworkServices:$id:Proxies:ProxyAutoConfigURLString" \
            "$preferences" >/dev/null || return 1
        # Re-apply the already-disabled state so configd reloads the edited
        # persistent service without disturbing any other proxy field.
        if [[ -n "$service" ]]; then
            "$AGENTICGUARD_NETWORKSETUP_BIN" -setautoproxystate "$service" off || return 1
        fi
    done <<<"$ids"
}

agenticguard_cleanup_network_proxy_state() {
    agenticguard_disable_managed_proxies &&
        agenticguard_clear_managed_pac_urls
}
