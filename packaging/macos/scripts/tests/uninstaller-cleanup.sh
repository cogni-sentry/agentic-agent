#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
PREINSTALL="$ROOT_DIR/packaging/macos/scripts/uninstaller/preinstall"

if [[ "$(/usr/bin/uname -s)" != "Darwin" ]]; then
    echo "uninstaller cleanup test requires macOS"
    exit 0
fi

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

WORK="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/agenticguard-uninstaller-test.XXXXXX")"
trap '/bin/rm -rf "$WORK"' EXIT

ROOTFS="$WORK/root"
MOCKS="$WORK/mocks"
STATE="$WORK/state"
STAGE="$WORK/stage"
TEST_UID=501
USER_HOME="$ROOTFS/Users/tester"
USER_KEYCHAIN="$USER_HOME/Library/Keychains/login.keychain-db"
SYSTEM_KEYCHAIN="$ROOTFS/Library/Keychains/System.keychain"

/bin/mkdir -p \
    "$MOCKS" \
    "$STATE/certs" \
    "$STATE/launchd" \
    "$STATE/launch-env" \
    "$STATE/processes" \
    "$STATE/receipts" \
    "$STAGE" \
    "$ROOTFS/Applications/AgenticGuard.app/Contents" \
    "$ROOTFS/usr/local/agenticguard/bin" \
    "$ROOTFS/usr/local/agenticguard/config/certs/local-mitm" \
    "$ROOTFS/Library/Application Support/AgenticGuard/runtime" \
    "$ROOTFS/Library/Application Support/AgenticGuard-upgrade-db-backup" \
    "$ROOTFS/var/backups/agenticguard" \
    "$ROOTFS/Library/Logs/AgenticGuard" \
    "$ROOTFS/Library/Logs/DiagnosticReports" \
    "$ROOTFS/Library/Application Support/CrashReporter" \
    "$ROOTFS/Library/LaunchDaemons" \
    "$ROOTFS/Library/LaunchAgents" \
    "$ROOTFS/Library/Keychains" \
    "$ROOTFS/Library/Application Support/com.agenticguard.desktop" \
    "$ROOTFS/Library/Caches/com.agenticguard.desktop" \
    "$ROOTFS/Library/Preferences/SystemConfiguration" \
    "$ROOTFS/Library/WebKit/com.agenticguard.desktop" \
    "$ROOTFS/private/tmp" \
    "$ROOTFS/var/tmp" \
    "$ROOTFS/var/log" \
    "$ROOTFS/etc/ssl" \
    "$ROOTFS/etc/sudoers.d" \
    "$USER_HOME/Applications/AgenticGuard.app" \
    "$USER_HOME/Library/Application Support/AgenticGuard" \
    "$USER_HOME/Library/Application Support/com.agenticguard.desktop" \
    "$USER_HOME/Library/Caches/AgenticGuard" \
    "$USER_HOME/Library/Caches/com.agenticguard.desktop/WebKit" \
    "$USER_HOME/Library/Caches/com.agenticguard.guard" \
    "$USER_HOME/Library/Caches/unrelated-keep" \
    "$USER_HOME/Library/WebKit/com.agenticguard.desktop/WebsiteData" \
    "$USER_HOME/Library/HTTPStorages/com.agenticguard.desktop" \
    "$USER_HOME/Library/Containers/com.agenticguard.desktop" \
    "$USER_HOME/Library/Application Scripts/com.agenticguard.desktop" \
    "$USER_HOME/Library/Logs/AgenticGuard" \
    "$USER_HOME/Library/Logs/com.agenticguard.desktop" \
    "$USER_HOME/Library/Preferences" \
    "$USER_HOME/Library/Preferences/ByHost" \
    "$USER_HOME/Library/Saved Application State/com.agenticguard.desktop.savedState" \
    "$USER_HOME/Library/LaunchAgents" \
    "$USER_HOME/Library/Keychains"

cat >"$MOCKS/logger" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/logger.log"
EOF
cat >"$MOCKS/dscl" <<'EOF'
#!/bin/bash
if [[ "${2:-}" == "-list" ]]; then
    printf 'tester %s\n' "$MOCK_TEST_UID"
elif [[ "${2:-}" == "-read" ]]; then
    if [[ "${3:-}" == "/Users/tester" ]]; then
        printf 'NFSHomeDirectory: %s\n' "$MOCK_CONSOLE_HOME"
    else
        exit 1
    fi
fi
EOF
cat >"$MOCKS/networksetup" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/networksetup.log"
case "${1:-}" in
    -listallnetworkservices)
        printf 'An asterisk (*) denotes that a network service is disabled.\n'
        printf 'Wi-Fi\nBusiness VPN\n'
        ;;
    -getsecurewebproxy)
        if [[ "${2:-}" == "Wi-Fi" ]]; then
            printf 'Enabled: Yes\nServer: 127.0.0.1\nPort: 18080\nAuthenticated Proxy Enabled: 0\n'
        else
            printf 'Enabled: Yes\nServer: 10.0.0.9\nPort: 8443\nAuthenticated Proxy Enabled: 0\n'
        fi
        ;;
    -getautoproxyurl)
        if [[ "${2:-}" == "Wi-Fi" ]]; then
            printf 'URL: file:///usr/local/agenticguard/config/agenticguard-codex.pac\nEnabled: No\n'
        else
            printf 'URL: https://business.example/proxy.pac\nEnabled: Yes\n'
        fi
        ;;
    -setsecurewebproxystate|-setautoproxystate)
        ;;
    *)
        exit 64
        ;;
esac
EOF
cat >"$MOCKS/pfctl" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/pfctl.log"
if [[ " $* " == *" -sr "* ]]; then
    exit 0
fi
if [[ " $* " == *" -F all "* ]]; then
    /bin/rm -f "$MOCK_STATE/pf-active"
fi
EOF
cat >"$MOCKS/ifconfig" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/ifconfig.log"
EOF
cat >"$MOCKS/tccutil" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/tccutil.log"
EOF
cat >"$MOCKS/pkgutil" <<'EOF'
#!/bin/bash
case "${1:-}" in
    --pkgs)
        for receipt in "$MOCK_STATE"/receipts/*; do
            [[ -f "$receipt" ]] && /usr/bin/basename "$receipt"
        done
        ;;
    --forget)
        /bin/rm -f "$MOCK_STATE/receipts/${2:-}"
        ;;
    --pkg-info)
        [[ -f "$MOCK_STATE/receipts/${2:-}" ]]
        ;;
    *)
        exit 2
        ;;
esac
EOF
cat >"$MOCKS/launchctl" <<'EOF'
#!/bin/bash
set -u
service_file() {
    printf '%s/%s\n' "$MOCK_STATE/launchd" "$(printf '%s' "$1" | /usr/bin/tr '/' '_')"
}
case "${1:-}" in
    asuser)
        shift 2
        exec "$@"
        ;;
    bootout)
        /bin/rm -f "$(service_file "${2:-}")"
        ;;
    print)
        [[ -f "$(service_file "${2:-}")" ]]
        ;;
    getenv)
        [[ -f "$MOCK_STATE/launch-env/${2:-}" ]] || exit 1
        /bin/cat "$MOCK_STATE/launch-env/${2:-}"
        ;;
    setenv)
        printf '%s' "${3:-}" >"$MOCK_STATE/launch-env/${2:-}"
        ;;
    unsetenv)
        /bin/rm -f "$MOCK_STATE/launch-env/${2:-}"
        ;;
    bootstrap|kickstart)
        ;;
    *)
        exit 2
        ;;
esac
EOF
cat >"$MOCKS/pgrep" <<'EOF'
#!/bin/bash
args=" $* "
case "$args" in
    *"-x agenticguard-desktop "*) key=desktop ;;
    *"agenticguard-network-fence"*) key=network-fence ;;
    *"agenticguard-control"*) key=control ;;
    *"guard"*) key=guard ;;
    *) exit 1 ;;
esac
[[ -f "$MOCK_STATE/processes/$key" ]]
EOF
cat >"$MOCKS/pkill" <<'EOF'
#!/bin/bash
args=" $* "
case "$args" in
    *"agenticguard-desktop"*) key=desktop ;;
    *"agenticguard-network-fence"*) key=network-fence ;;
    *"agenticguard-control"*) key=control ;;
    *"guard"*) key=guard ;;
    *) exit 0 ;;
esac
/bin/rm -f "$MOCK_STATE/processes/$key"
EOF
cat >"$MOCKS/security" <<'EOF'
#!/bin/bash
set -u
action="${1:-}"
printf '%s\n' "$*" >>"$MOCK_STATE/security.log"
shift || true
name=""
fingerprint=""
keychain=""
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        -a) shift ;;
        -c) name="${2:-}"; shift 2 ;;
        -Z)
            if [[ "$action" == "delete-certificate" ]]; then
                fingerprint="${2:-}"
                shift 2
            else
                shift
            fi
            ;;
        *) keychain="$1"; shift ;;
    esac
done
[[ -n "$keychain" ]] || exit 2
state="$MOCK_STATE/certs/$(/usr/bin/basename "$keychain")"
[[ -f "$state" ]] || exit 44
case "$action" in
    find-certificate)
        /usr/bin/awk -F'|' -v name="$name" '
            name == "" || index($1, name) > 0 {
                count++
                print "SHA-256 hash: " $3
                print "SHA-1 hash: " $2
                print "    \"alis\"<blob>=\"" $1 "\""
            }
            END { if (count == 0) exit 44 }
        ' "$state"
        ;;
    delete-certificate)
        temporary="$state.tmp"
        /usr/bin/awk -F'|' -v fp="$fingerprint" '
            $2 == fp { found=1; next }
            { print }
            END { exit found ? 0 : 44 }
        ' "$state" >"$temporary" || {
            status=$?
            /bin/rm -f "$temporary"
            exit "$status"
        }
        /bin/mv "$temporary" "$state"
        ;;
    *)
        exit 2
        ;;
esac
EOF
chmod 0755 "$MOCKS"/*

printf '%s\n' \
    'AgenticGuard MITM Root CA|1111111111111111111111111111111111111111|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' \
    'AgenticGuard Local MITM CA terminal|2222222222222222222222222222222222222222|BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' \
    'Legacy Product Root|3333333333333333333333333333333333333333|CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' \
    'Unrelated Root CA|4444444444444444444444444444444444444444|DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' \
    >"$STATE/certs/System.keychain"
printf '%s\n' \
    'AgenticGuard MITM Root CA|1111111111111111111111111111111111111111|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' \
    'Legacy Product Root|3333333333333333333333333333333333333333|CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC' \
    'Unrelated Root CA|4444444444444444444444444444444444444444|DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' \
    >"$STATE/certs/login.keychain-db"
: >"$USER_KEYCHAIN"

for label in \
    com.agenticguard.network-safety \
    com.agenticguard.network-fence \
    com.agenticguard.guard \
    com.agenticguard.transparent; do
    : >"$STATE/launchd/system_$label"
done
: >"$STATE/launchd/gui_${TEST_UID}_com.agenticguard.node-extra-ca"
for process in desktop guard control network-fence; do
    : >"$STATE/processes/$process"
done

printf 'enterprise CA placeholder' >"$WORK/enterprise-ca.pem"
printf '%s' "$ROOTFS/usr/local/agenticguard/config/certs/node-extra-ca.pem" \
    >"$STATE/launch-env/NODE_EXTRA_CA_CERTS"
for receipt in \
    com.agenticguard.guard \
    com.agenticguard.guard.current \
    com.agenticguard.guard.legacy \
    com.agenticguard.guard.uninstaller \
    com.example.unrelated; do
    : >"$STATE/receipts/$receipt"
done

cat >"$ROOTFS/usr/local/agenticguard/bin/guard" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/guard.log"
EOF
cat >"$ROOTFS/usr/local/agenticguard/bin/agenticguard-control" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$MOCK_STATE/control.log"
EOF
chmod 0755 \
    "$ROOTFS/usr/local/agenticguard/bin/guard" \
    "$ROOTFS/usr/local/agenticguard/bin/agenticguard-control"

printf 'GUARD_GATEWAY=test\n' >"$ROOTFS/usr/local/agenticguard/config/install.env"
printf '%s\n' \
    1111111111111111111111111111111111111111 \
    3333333333333333333333333333333333333333 \
    >"$ROOTFS/usr/local/agenticguard/config/ca-fingerprints"
printf 'database' >"$ROOTFS/Library/Application Support/AgenticGuard/guard.db"
printf 'analytics' >"$ROOTFS/Library/Application Support/AgenticGuard/guard.db.analytics"
printf 'state' >"$ROOTFS/Library/Application Support/AgenticGuard/guard-state.json"
printf 'node-state' >"$ROOTFS/Library/Application Support/AgenticGuard/node-extra-ca.env"
printf 'com.apple/agenticguard-0123456789abcdef' \
    >"$ROOTFS/Library/Application Support/AgenticGuard/runtime/pf-anchor"
: >"$STATE/pf-active"
printf 'backup' >"$ROOTFS/Library/Application Support/AgenticGuard-upgrade-db-backup/guard.db"
printf 'backup' >"$ROOTFS/var/backups/agenticguard/curl-ca-bundle.original.pem"
printf 'cache' >"$USER_HOME/Library/Caches/com.agenticguard.desktop/WebKit/cache.db"
printf 'guard-cache' >"$USER_HOME/Library/Caches/com.agenticguard.guard/cache.db"
printf 'sqlite' \
    >"$USER_HOME/Library/WebKit/com.agenticguard.desktop/WebsiteData/localstorage.sqlite3"
printf 'prefs' >"$USER_HOME/Library/Preferences/com.agenticguard.desktop.plist"
printf 'keep' >"$USER_HOME/Library/Caches/unrelated-keep/user.db"
printf 'keep' >"$ROOTFS/Library/LaunchDaemons/com.example.unrelated.plist"
printf 'keep' >"$USER_HOME/Library/LaunchAgents/com.example.unrelated.plist"
printf 'keep' >"$ROOTFS/Library/Keychains/unrelated.keychain-db"
for label in \
    com.agenticguard.network-safety \
    com.agenticguard.network-fence \
    com.agenticguard.guard \
    com.agenticguard.transparent; do
    printf 'plist' >"$ROOTFS/Library/LaunchDaemons/$label.plist"
done
printf 'old' >"$ROOTFS/Library/LaunchDaemons/com.agenticguard.guard.plist.before-upgrade"
printf 'plist' >"$ROOTFS/Library/LaunchAgents/com.agenticguard.install-user-trust.plist"
printf 'agent' >"$ROOTFS/Applications/AgenticGuard.app/Contents/Info.plist"
printf 'sudo' >"$ROOTFS/etc/sudoers.d/agenticguard"
for path in \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist" \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.guard.plist" \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.transparent.plist" \
    "$USER_HOME/Library/Preferences/ByHost/com.agenticguard.desktop.1234.plist" \
    "$ROOTFS/private/tmp/agenticguard-leftover" \
    "$ROOTFS/private/tmp/com_agenticguard_desktop_test.sock" \
    "$ROOTFS/Library/Logs/DiagnosticReports/agenticguard-desktop_test.ips" \
    "$ROOTFS/Library/Application Support/CrashReporter/agenticguard-desktop_test.plist"; do
    printf 'product' >"$path"
done

printf '%s\n' \
    "NODE_EXTRA_CA_CERTS_ORIGINAL=$WORK/enterprise-ca.pem" \
    "NODE_EXTRA_CA_CERTS_MANAGED=$ROOTFS/usr/local/agenticguard/config/certs/node-extra-ca.pem" \
    "NODE_EXTRA_CA_CERTS_UID=$TEST_UID" \
    >"$ROOTFS/Library/Application Support/AgenticGuard/node-extra-ca.env"

/bin/cp /etc/ssl/cert.pem "$ROOTFS/etc/ssl/cert.pem"
/usr/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$WORK/product.key" -out "$WORK/product.pem" \
    -days 1 -subj '/O=AgenticGuard Test/CN=AgenticGuard Test Root' >/dev/null 2>&1

PREFERENCES="$ROOTFS/Library/Preferences/SystemConfiguration/preferences.plist"
/usr/bin/plutil -create xml1 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.UserDefinedName -string "Wi-Fi" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigEnable -integer 0 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigURLString \
    -string "file:///usr/local/agenticguard/config/agenticguard-codex.pac" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.UserDefinedName -string "Business VPN" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigEnable -integer 1 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigURLString \
    -string "https://business.example/proxy.pac" "$PREFERENCES"

export AGENTICGUARD_CURL_CA_BUNDLE="$ROOTFS/etc/ssl/cert.pem"
export AGENTICGUARD_CA_BACKUP_DIR="$ROOTFS/var/backups/agenticguard"
# shellcheck source=../lib/curl-ca-bundle.sh
source "$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh"
agenticguard_install_curl_ca_bundle "$WORK/product.pem"

/bin/cp "$PREINSTALL" "$STAGE/preinstall"
for library in \
    node-extra-ca.sh \
    root-ca-trust.sh \
    curl-ca-bundle.sh \
    user-root-ca-trust.sh \
    user-product-state.sh \
    network-proxy-cleanup.sh \
    terminate-product-processes.sh; do
    /bin/cp "$ROOT_DIR/packaging/macos/scripts/lib/$library" "$STAGE/"
done
chmod 0755 "$STAGE/preinstall"

PREINSTALL_ARGS=()
if [[ "${AGENTICGUARD_TEST_AUTOMATIC:-false}" == "true" ]]; then
    PREINSTALL_ARGS+=(--automatic)
fi

if ! env \
    MOCK_STATE="$STATE" \
    MOCK_TEST_UID="$TEST_UID" \
    MOCK_CONSOLE_HOME="$USER_HOME" \
    AGENTICGUARD_UNINSTALL_TEST_ROOT="$ROOTFS" \
    AGENTICGUARD_USERS_ROOT="$ROOTFS/Users" \
    AGENTICGUARD_CONSOLE_UID="$TEST_UID" \
    AGENTICGUARD_CONSOLE_USER="tester" \
    AGENTICGUARD_CONSOLE_HOME="$USER_HOME" \
    AGENTICGUARD_DSCL_BIN="$MOCKS/dscl" \
    AGENTICGUARD_LAUNCHCTL_BIN="$MOCKS/launchctl" \
    AGENTICGUARD_PKGUTIL_BIN="$MOCKS/pkgutil" \
    AGENTICGUARD_PFCTL_BIN="$MOCKS/pfctl" \
    AGENTICGUARD_IFCONFIG_BIN="$MOCKS/ifconfig" \
    AGENTICGUARD_PGREP_BIN="$MOCKS/pgrep" \
    AGENTICGUARD_PKILL_BIN="$MOCKS/pkill" \
    AGENTICGUARD_NETWORKSETUP_BIN="$MOCKS/networksetup" \
    AGENTICGUARD_TCCUTIL_BIN="$MOCKS/tccutil" \
    AGENTICGUARD_LOGGER_BIN="$MOCKS/logger" \
    AGENTICGUARD_SECURITY_BIN="$MOCKS/security" \
    AGENTICGUARD_CURL_CA_BUNDLE="$ROOTFS/etc/ssl/cert.pem" \
    AGENTICGUARD_CA_BACKUP_DIR="$ROOTFS/var/backups/agenticguard" \
    AGENTICGUARD_NETWORK_PREFERENCES="$PREFERENCES" \
    "$STAGE/preinstall" ${PREINSTALL_ARGS[@]+"${PREINSTALL_ARGS[@]}"}; then
    /bin/cat "$STATE/logger.log" 2>/dev/null || true
    fail "uninstaller cleanup returned an error"
fi

for _ in {1..30}; do
    /usr/bin/find "$STATE/launchd" -type f -name '*agenticguard*' | /usr/bin/grep -q . || break
    /bin/sleep 0.1
done

for path in \
    "$ROOTFS/Applications/AgenticGuard.app" \
    "$ROOTFS/usr/local/agenticguard" \
    "$ROOTFS/Library/Application Support/AgenticGuard" \
    "$ROOTFS/Library/Application Support/AgenticGuard-upgrade-db-backup" \
    "$ROOTFS/var/backups/agenticguard" \
    "$ROOTFS/Library/Logs/AgenticGuard" \
    "$ROOTFS/Library/Logs/DiagnosticReports/agenticguard-desktop_test.ips" \
    "$ROOTFS/Library/Application Support/CrashReporter/agenticguard-desktop_test.plist" \
    "$ROOTFS/etc/sudoers.d/agenticguard" \
    "$ROOTFS/Library/Application Support/com.agenticguard.desktop" \
    "$ROOTFS/Library/Caches/com.agenticguard.desktop" \
    "$ROOTFS/Library/Preferences/com.agenticguard.desktop.plist" \
    "$ROOTFS/Library/WebKit/com.agenticguard.desktop" \
    "$ROOTFS/Library/LaunchAgents/com.agenticguard.install-user-trust.plist" \
    "$ROOTFS/Library/LaunchDaemons/com.agenticguard.guard.plist.before-upgrade" \
    "$ROOTFS/Library/LaunchDaemons/com.agenticguard.guard.plist" \
    "$ROOTFS/Library/LaunchDaemons/com.agenticguard.transparent.plist" \
    "$ROOTFS/Library/LaunchDaemons/com.agenticguard.network-fence.plist" \
    "$ROOTFS/Library/LaunchDaemons/com.agenticguard.network-safety.plist" \
    "$ROOTFS/private/tmp/agenticguard-leftover" \
    "$ROOTFS/private/tmp/com_agenticguard_desktop_test.sock" \
    "$USER_HOME/Applications/AgenticGuard.app" \
    "$USER_HOME/Library/Caches/AgenticGuard" \
    "$USER_HOME/Library/Caches/com.agenticguard.desktop" \
    "$USER_HOME/Library/Caches/com.agenticguard.guard" \
    "$USER_HOME/Library/Application Support/AgenticGuard" \
    "$USER_HOME/Library/Application Support/com.agenticguard.desktop" \
    "$USER_HOME/Library/Preferences/com.agenticguard.desktop.plist" \
    "$USER_HOME/Library/Preferences/ByHost/com.agenticguard.desktop.1234.plist" \
    "$USER_HOME/Library/WebKit/com.agenticguard.desktop" \
    "$USER_HOME/Library/HTTPStorages/com.agenticguard.desktop" \
    "$USER_HOME/Library/Containers/com.agenticguard.desktop" \
    "$USER_HOME/Library/Application Scripts/com.agenticguard.desktop" \
    "$USER_HOME/Library/Logs/AgenticGuard" \
    "$USER_HOME/Library/Logs/com.agenticguard.desktop" \
    "$USER_HOME/Library/Saved Application State/com.agenticguard.desktop.savedState" \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist" \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.guard.plist" \
    "$USER_HOME/Library/LaunchAgents/com.agenticguard.transparent.plist"; do
    [[ ! -e "$path" ]] || fail "residual path after uninstall: $path"
done

[[ -f "$USER_HOME/Library/Caches/unrelated-keep/user.db" ]] ||
    fail "unrelated user cache was removed"
[[ -f "$ROOTFS/Library/LaunchDaemons/com.example.unrelated.plist" ]] ||
    fail "unrelated LaunchDaemon was removed"
[[ -f "$USER_HOME/Library/LaunchAgents/com.example.unrelated.plist" ]] ||
    fail "unrelated LaunchAgent was removed"
[[ -f "$ROOTFS/Library/Keychains/unrelated.keychain-db" ]] ||
    fail "unrelated keychain was removed"
[[ -f "$STATE/receipts/com.example.unrelated" ]] ||
    fail "unrelated package receipt was removed"
[[ "$(/bin/cat "$STATE/launch-env/NODE_EXTRA_CA_CERTS")" == "$WORK/enterprise-ca.pem" ]] ||
    fail "original NODE_EXTRA_CA_CERTS was not restored"

for keychain in System.keychain login.keychain-db; do
    remaining="$STATE/certs/$keychain"
    /usr/bin/grep -Fq 'Unrelated Root CA|4444444444444444444444444444444444444444' "$remaining" ||
        fail "unrelated certificate was removed from $keychain"
    for fingerprint in \
        1111111111111111111111111111111111111111 \
        2222222222222222222222222222222222222222 \
        3333333333333333333333333333333333333333; do
        if /usr/bin/grep -Fq "|$fingerprint|" "$remaining"; then
            fail "product certificate $fingerprint remained in $keychain"
        fi
    done
done

for process in "$STATE"/processes/*; do
    [[ ! -e "$process" ]] || fail "mock process was not terminated: $process"
done
for receipt in \
    com.agenticguard.guard \
    com.agenticguard.guard.current \
    com.agenticguard.guard.legacy \
    com.agenticguard.guard.uninstaller; do
    [[ ! -e "$STATE/receipts/$receipt" ]] || fail "receipt remained: $receipt"
done
if /usr/bin/find "$STATE/launchd" -type f -name '*agenticguard*' | /usr/bin/grep -q .; then
    fail "an AgenticGuard launchd service remained loaded"
fi
[[ -s "$STATE/guard.log" ]] || fail "guard --uninstall was not invoked"
[[ -s "$STATE/control.log" ]] || fail "agenticguard-control stop was not invoked"
/usr/bin/grep -Fq -- '-a com.apple/agenticguard-0123456789abcdef -F all' "$STATE/pfctl.log" ||
    fail "leased PF anchor was not flushed"
[[ ! -e "$STATE/pf-active" ]] || fail "PF anchor still existed after flush"
/usr/bin/grep -Fq 'SystemPolicyAllFiles com.agenticguard.desktop' "$STATE/tccutil.log" ||
    fail "Full Disk Access authorization was not reset"
if /usr/bin/grep -Fq '# BEGIN AgenticGuard managed CA bundle' "$AGENTICGUARD_CURL_CA_BUNDLE"; then
    fail "managed curl CA section remained"
fi
/usr/bin/openssl crl2pkcs7 -nocrl -certfile "$AGENTICGUARD_CURL_CA_BUNDLE" 2>/dev/null |
    /usr/bin/openssl pkcs7 -print_certs -noout >/dev/null 2>&1 ||
    fail "curl CA bundle is invalid after uninstall"
/usr/bin/grep -Fxq -- '-setsecurewebproxystate Wi-Fi off' "$STATE/networksetup.log" ||
    fail "managed proxy was not disabled"
/usr/bin/grep -Fxq -- '-setautoproxystate Wi-Fi off' "$STATE/networksetup.log" ||
    fail "managed PAC proxy was not disabled"
if /usr/bin/grep -Fq 'Business VPN off' "$STATE/networksetup.log"; then
    fail "unrelated business proxy was modified"
fi
if /usr/bin/plutil -extract NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigURLString \
    raw -o - "$PREFERENCES" >/dev/null 2>&1; then
    fail "managed PAC URL remained"
fi
[[ "$(/usr/bin/plutil -extract NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigURLString \
    raw -o - "$PREFERENCES")" == "https://business.example/proxy.pac" ]] ||
    fail "unrelated PAC URL was modified"
/usr/bin/grep -Fq 'Complete uninstall verified' "$STATE/logger.log" ||
    fail "uninstaller did not reach verified completion"

echo "macOS uninstaller cleanup test passed"
