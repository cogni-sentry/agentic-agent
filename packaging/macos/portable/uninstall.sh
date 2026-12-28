#!/bin/bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UNINSTALLER="${AGENTICGUARD_UNINSTALLER:-}"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "AgenticGuard 卸载包仅支持 macOS" >&2
    exit 1
fi

if [[ -z "$UNINSTALLER" ]]; then
    packages=()
    for candidate in "$SCRIPT_DIR"/AgenticGuard-Uninstaller-*.pkg; do
        [[ -f "$candidate" ]] || continue
        packages+=("$candidate")
    done
    if [[ "${#packages[@]}" -ne 1 ]]; then
        echo "卸载目录中必须恰好有一个 AgenticGuard-Uninstaller-<version>.pkg" >&2
        exit 1
    fi
    UNINSTALLER="${packages[0]}"
fi

if [[ ! -f "$UNINSTALLER" ]]; then
    echo "找不到卸载包: $UNINSTALLER" >&2
    exit 1
fi

run_as_root() {
    if [[ "$(/usr/bin/id -u)" -eq 0 ]]; then
        "$@"
        return
    fi
    if [[ -t 0 ]]; then
        /usr/bin/sudo "$@"
        return
    fi

    local command
    printf -v command '%q ' "$@"
    /usr/bin/osascript - "$command" <<'APPLESCRIPT'
on run argv
    do shell script (item 1 of argv) with administrator privileges
end run
APPLESCRIPT
}

echo "卸载 AgenticGuard: $UNINSTALLER"
run_as_root /usr/sbin/installer -pkg "$UNINSTALLER" -target /

console_uid="$(/usr/bin/stat -f %u /dev/console 2>/dev/null || true)"
if [[ -n "$console_uid" && "$console_uid" != "0" ]]; then
    /bin/launchctl asuser "$console_uid" /usr/bin/pkill -x agenticguard-desktop >/dev/null 2>&1 || true
fi
rm -f "$HOME/Library/LaunchAgents/com.agenticguard.guard.plist"
rm -rf "$HOME/Library/Application Support/AgenticGuard"

product_processes_running() {
    pgrep -f '^/usr/local/agenticguard/bin/(guard|agenticguard-control|agenticguard-network-fence)( |$)' \
        >/dev/null 2>&1 ||
        pgrep -x agenticguard-desktop >/dev/null 2>&1
}

for _ in {1..40}; do
    product_processes_running || break
    sleep 0.25
done
if product_processes_running; then
    echo "卸载后仍检测到 AgenticGuard 进程" >&2
    exit 1
fi
for label in \
    com.agenticguard.auto-uninstall \
    com.agenticguard.network-safety \
    com.agenticguard.network-fence \
    com.agenticguard.guard \
    com.agenticguard.transparent; do
    if launchctl print "system/$label" >/dev/null 2>&1; then
        echo "卸载后仍加载 AgenticGuard 系统服务: $label" >&2
        exit 1
    fi
done
temporary_leftovers="$(
    /usr/bin/find /private/tmp /var/tmp /var/log -maxdepth 1 \
        -name 'agenticguard-*' -print 2>/dev/null || true
)"
if [[ -n "$temporary_leftovers" ]]; then
    echo "卸载后仍存在 AgenticGuard 临时文件:" >&2
    printf '%s\n' "$temporary_leftovers" >&2
    exit 1
fi
for path in \
    /Applications/AgenticGuard.app \
    /usr/local/agenticguard \
    "/Library/Application Support/AgenticGuard" \
    "/Library/Application Support/AgenticGuard-upgrade-db-backup" \
    "/Library/Application Support/com.agenticguard.desktop" \
    "/Library/Caches/com.agenticguard.desktop" \
    "/Library/Preferences/com.agenticguard.desktop.plist" \
    "/Library/Preferences/com.agenticguard.guard.plist" \
    "/Library/WebKit/com.agenticguard.desktop" \
    /var/backups/agenticguard \
    /Library/Logs/AgenticGuard \
    /Library/LaunchDaemons/com.agenticguard.guard.plist \
    /Library/LaunchDaemons/com.agenticguard.transparent.plist \
    /Library/LaunchDaemons/com.agenticguard.network-safety.plist \
    /Library/LaunchDaemons/com.agenticguard.network-fence.plist \
    /Library/LaunchAgents/com.agenticguard.install-user-trust.plist \
    "$HOME/Library/LaunchAgents/com.agenticguard.guard.plist" \
    "$HOME/Library/LaunchAgents/com.agenticguard.transparent.plist" \
    "$HOME/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist" \
    "$HOME/Applications/AgenticGuard.app" \
    "$HOME/Library/Caches/AgenticGuard" \
    "$HOME/Library/Caches/com.agenticguard.desktop" \
    "$HOME/Library/Caches/com.agenticguard.guard" \
    "$HOME/Library/Application Support/AgenticGuard" \
    "$HOME/Library/Application Support/com.agenticguard.desktop" \
    "$HOME/Library/Preferences/com.agenticguard.desktop.plist" \
    "$HOME/Library/Preferences/com.agenticguard.guard.plist" \
    "$HOME/Library/WebKit/com.agenticguard.desktop" \
    "$HOME/Library/HTTPStorages/com.agenticguard.desktop" \
    "$HOME/Library/Containers/com.agenticguard.desktop" \
    "$HOME/Library/Application Scripts/com.agenticguard.desktop" \
    "$HOME/Library/Saved Application State/com.agenticguard.desktop.savedState" \
    "$HOME/Library/Logs/AgenticGuard" \
    "$HOME/Library/Logs/com.agenticguard.desktop" \
    /etc/sudoers.d/agenticguard; do
    if [[ -e "$path" ]]; then
        echo "卸载后仍存在: $path" >&2
        exit 1
    fi
done
for keychain in \
    /Library/Keychains/System.keychain \
    "$HOME/Library/Keychains/login.keychain-db"; do
    if security find-certificate -a -c 'AgenticGuard' -Z "$keychain" 2>/dev/null |
        grep -q '^SHA-1 hash:'; then
        echo "卸载后钥匙串仍存在 AgenticGuard 证书: $keychain" >&2
        exit 1
    fi
done
if grep -Fq '# BEGIN AgenticGuard managed CA bundle' /etc/ssl/cert.pem 2>/dev/null; then
    echo "卸载后系统 curl CA bundle 仍存在 AgenticGuard 区段" >&2
    exit 1
fi
if [[ -n "$(launchctl getenv NODE_EXTRA_CA_CERTS 2>/dev/null || true)" &&
    "$(launchctl getenv NODE_EXTRA_CA_CERTS 2>/dev/null || true)" == \
        "/usr/local/agenticguard/config/certs/node-extra-ca.pem" ]]; then
    echo "卸载后当前登录会话仍保留 AgenticGuard NODE_EXTRA_CA_CERTS" >&2
    exit 1
fi
if pkgutil --pkgs | grep -q '^com\.agenticguard\.'; then
    echo "卸载后仍存在 AgenticGuard 安装回执" >&2
    exit 1
fi
echo "AgenticGuard 已卸载"
