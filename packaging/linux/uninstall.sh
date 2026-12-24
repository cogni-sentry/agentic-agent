#!/bin/sh
set -eu

BASE="/usr/local/agenticguard"
CONTROL="$BASE/bin/agenticguard-control"
WATCH_UNIT="/etc/systemd/system/agenticguard-network-watch.service"
GUARD_UNIT="/etc/systemd/system/agenticguard-guard.service"
GUARD_SLICE="/etc/systemd/system/agenticguard-guard.slice"
PRODUCT_SLICE="/etc/systemd/system/agenticguard-product.slice"
PRODUCT_CPU_SERVICE="/etc/systemd/system/agenticguard-product-cpu.service"
PRODUCT_CPU_TIMER="/etc/systemd/system/agenticguard-product-cpu.timer"
PURGE=false
ASSUME_YES=false

usage() {
    echo "usage: uninstall.sh [--yes] [--purge]" >&2
    exit 64
}

for argument in "$@"; do
    case "$argument" in
        --yes|-y) ASSUME_YES=true ;;
        --purge) PURGE=true ;;
        *) usage ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi
if [ "$ASSUME_YES" != "true" ]; then
    if [ ! -t 0 ]; then
        echo "non-interactive uninstall requires --yes" >&2
        exit 64
    fi
    printf 'Remove AgenticGuard from this machine? [y/N] '
    read -r answer
    case "$answer" in y|Y|yes|YES) ;; *) echo "uninstall cancelled"; exit 1 ;; esac
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop agenticguard-product-cpu.timer >/dev/null 2>&1 || true
    systemctl disable agenticguard-product-cpu.timer >/dev/null 2>&1 || true
    systemctl stop agenticguard-product-cpu.service >/dev/null 2>&1 || true
fi
if [ -x "$CONTROL" ]; then
    "$CONTROL" stop >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable agenticguard-guard.service >/dev/null 2>&1 || true
    systemctl stop agenticguard-network-watch.service >/dev/null 2>&1 || true
    systemctl disable agenticguard-network-watch.service >/dev/null 2>&1 || true
fi

rm -f /etc/sudoers.d/agenticguard
rm -f "$GUARD_UNIT" "$GUARD_SLICE" "$PRODUCT_SLICE"
rm -f "$WATCH_UNIT"
rm -f "$PRODUCT_CPU_SERVICE" "$PRODUCT_CPU_TIMER"
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
rm -f /usr/local/share/ca-certificates/agenticguard-mitm-ca.crt
rm -f /usr/local/share/ca-certificates/agenticguard-ca-bundle.crt
rm -f /etc/pki/ca-trust/source/anchors/agenticguard-mitm-ca.crt
rm -f /etc/pki/ca-trust/source/anchors/agenticguard-ca-bundle.crt
if command -v update-ca-certificates >/dev/null 2>&1; then
    update-ca-certificates --fresh >/dev/null 2>&1 || true
elif command -v update-ca-trust >/dev/null 2>&1; then
    update-ca-trust >/dev/null 2>&1 || true
fi

rm -rf "$BASE"
rm -rf /opt/agenticguard
rm -f /usr/local/bin/agenticguard-desktop
rm -f /usr/local/share/applications/agenticguard.desktop
rm -f /usr/local/share/icons/hicolor/128x128/apps/agenticguard.png
if [ "$PURGE" = "true" ]; then
    rm -rf /var/lib/agenticguard /var/log/agenticguard
    echo "AgenticGuard removed with local state and logs"
else
    echo "AgenticGuard removed; local state remains in /var/lib/agenticguard"
fi
