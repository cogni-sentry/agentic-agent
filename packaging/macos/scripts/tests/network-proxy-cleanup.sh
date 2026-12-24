#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-proxy-cleanup-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PREFERENCES="$WORK/preferences.plist"
LOG="$WORK/networksetup.log"
FAKE_NETWORKSETUP="$WORK/networksetup"

/usr/bin/plutil -create xml1 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.UserDefinedName -string "Wi-Fi" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigEnable -integer 0 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigURLString \
    -string "file:///usr/local/agenticguard/config/agenticguard-codex.pac" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.HTTPSEnable -integer 0 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.HTTPSProxy -string "127.0.0.1" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.HTTPSPort -integer 18080 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.HTTPProxy -string "10.0.0.8" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.WIFI-SERVICE.Proxies.HTTPPort -integer 8080 "$PREFERENCES"

/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.UserDefinedName -string "Business VPN" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies -dictionary "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigEnable -integer 1 "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigURLString \
    -string "https://business.example/proxy.pac" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.HTTPSProxy -string "10.0.0.9" "$PREFERENCES"
/usr/bin/plutil -insert NetworkServices.BUSINESS-SERVICE.Proxies.HTTPSPort -integer 8443 "$PREFERENCES"

cat >"$FAKE_NETWORKSETUP" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >>"$LOG"
case "\${1:-}" in
    -listallnetworkservices)
        printf 'An asterisk (*) denotes that a network service is disabled.\n'
        printf 'Wi-Fi\nBusiness VPN\n'
        ;;
    -getsecurewebproxy)
        if [[ "\${2:-}" == "Wi-Fi" ]]; then
            printf 'Enabled: Yes\nServer: 127.0.0.1\nPort: 18080\nAuthenticated Proxy Enabled: 0\n'
        else
            printf 'Enabled: Yes\nServer: 10.0.0.9\nPort: 8443\nAuthenticated Proxy Enabled: 0\n'
        fi
        ;;
    -getautoproxyurl)
        if [[ "\${2:-}" == "Wi-Fi" ]]; then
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
chmod 0755 "$FAKE_NETWORKSETUP"

AGENTICGUARD_NETWORK_PREFERENCES="$PREFERENCES"
AGENTICGUARD_NETWORKSETUP_BIN="$FAKE_NETWORKSETUP"
export AGENTICGUARD_NETWORK_PREFERENCES AGENTICGUARD_NETWORKSETUP_BIN
# shellcheck source=../lib/network-proxy-cleanup.sh
source "$ROOT_DIR/packaging/macos/scripts/lib/network-proxy-cleanup.sh"

agenticguard_cleanup_network_proxy_state

grep -Fxq -- "-setsecurewebproxystate Wi-Fi off" "$LOG"
grep -Fxq -- "-setautoproxystate Wi-Fi off" "$LOG"
if grep -Eq -- "-(setsecurewebproxystate|setautoproxystate) Business VPN" "$LOG"; then
    echo "uninstaller changed an unrelated business proxy service" >&2
    exit 1
fi

if /usr/bin/plutil -extract NetworkServices.WIFI-SERVICE.Proxies.ProxyAutoConfigURLString raw \
    -o - "$PREFERENCES" >/dev/null 2>&1; then
    echo "managed PAC URL remained after cleanup" >&2
    exit 1
fi
[[ "$(/usr/bin/plutil -extract NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigURLString raw -o - "$PREFERENCES")" == \
    "https://business.example/proxy.pac" ]]
[[ "$(/usr/bin/plutil -extract NetworkServices.BUSINESS-SERVICE.Proxies.ProxyAutoConfigEnable raw -o - "$PREFERENCES")" == "1" ]]
[[ "$(/usr/bin/plutil -extract NetworkServices.WIFI-SERVICE.Proxies.HTTPProxy raw -o - "$PREFERENCES")" == "10.0.0.8" ]]
[[ "$(/usr/bin/plutil -extract NetworkServices.WIFI-SERVICE.Proxies.HTTPPort raw -o - "$PREFERENCES")" == "8080" ]]

echo "network proxy cleanup tests passed"
