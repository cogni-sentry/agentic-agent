#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
ARTIFACTS="$SCRIPT_DIR/artifacts"
BASE="/usr/local/agenticguard"
CONTROL="$BASE/bin/agenticguard-control"
GUARD_UNIT="/etc/systemd/system/agenticguard-guard.service"
GUARD_SLICE="/etc/systemd/system/agenticguard-guard.slice"
PRODUCT_SLICE="/etc/systemd/system/agenticguard-product.slice"
LEGACY_WATCH_UNIT="/etc/systemd/system/agenticguard-network-watch.service"
LEGACY_PRODUCT_CPU_SERVICE="/etc/systemd/system/agenticguard-product-cpu.service"
LEGACY_PRODUCT_CPU_TIMER="/etc/systemd/system/agenticguard-product-cpu.timer"
TARGET_USER="${AGENTICGUARD_DESKTOP_USER:-${SUDO_USER:-}}"
INSTALL_DESKTOP_MODE="${AGENTICGUARD_INSTALL_DESKTOP:-auto}"
ASSUME_YES=false
CHECK_ONLY=false
CA_SOURCE=""
MTLS_SOURCE=""

usage() {
    echo "usage: install.sh [--yes] [--check] [--with-desktop|--without-desktop] [--ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem]" >&2
    exit 64
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes|-y)
            ASSUME_YES=true
            shift
            ;;
        --with-desktop)
            INSTALL_DESKTOP_MODE=true
            shift
            ;;
        --without-desktop)
            INSTALL_DESKTOP_MODE=false
            shift
            ;;
        --check)
            CHECK_ONLY=true
            shift
            ;;
        --ca)
            [ "$#" -ge 2 ] || usage
            CA_SOURCE="$2"
            shift 2
            ;;
        --mtls)
            [ "$#" -ge 2 ] || usage
            MTLS_SOURCE="$2"
            shift 2
            ;;
        *) usage ;;
    esac
done

case "$INSTALL_DESKTOP_MODE" in
    auto|true|false) ;;
    *)
        echo "AGENTICGUARD_INSTALL_DESKTOP must be auto, true, or false" >&2
        exit 64
        ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
    echo "this installer requires Linux" >&2
    exit 1
fi

missing=""
for command in install sed curl sha256sum tar gzip visudo ps mktemp ln awk tail \
    getent loginctl pgrep runuser; do
    if ! command -v "$command" >/dev/null 2>&1; then
        missing="$missing $command"
    fi
done
if [ -n "$CA_SOURCE" ]; then
    for command in openssl readlink wc; do
        if ! command -v "$command" >/dev/null 2>&1; then
            missing="$missing $command"
        fi
    done
    if ! command -v update-ca-certificates >/dev/null 2>&1 &&
        ! command -v update-ca-trust >/dev/null 2>&1; then
        missing="$missing update-ca-certificates/update-ca-trust"
    fi
fi
if [ -n "$missing" ]; then
    echo "missing required system runtime commands:$missing" >&2
    echo "the installer does not modify apt/dnf/yum; install these runtime prerequisites separately" >&2
    exit 1
fi
for artifact in guard agenticguard-control agenticguard-network-watch agenticguard-cgroup-release AgenticGuard; do
    if [ ! -r "$ARTIFACTS/$artifact" ]; then
        echo "installer payload is incomplete: $ARTIFACTS/$artifact" >&2
        exit 1
    fi
done
for unit in \
    agenticguard-service \
    agenticguard-guard.service \
    agenticguard-guard.slice \
    agenticguard-product.slice; do
    if [ ! -r "$SCRIPT_DIR/$unit" ]; then
        echo "installer payload is incomplete: $SCRIPT_DIR/$unit" >&2
        exit 1
    fi
done
if [ "$INSTALL_DESKTOP_MODE" = "auto" ]; then
    # Desktop is part of the terminal service payload. Whether its GUI process
    # runs is decided by the service from the active graphical session, not
    # from whether a display happened to be attached during installation.
    INSTALL_DESKTOP=true
else
    INSTALL_DESKTOP="$INSTALL_DESKTOP_MODE"
fi

if [ "$INSTALL_DESKTOP" = "true" ] && command -v ldd >/dev/null 2>&1; then
    desktop_missing="$(ldd "$ARTIFACTS/AgenticGuard" 2>&1 | sed -n 's/.*not found.*/&/p' || true)"
    if [ -n "$desktop_missing" ]; then
        echo "Desktop native libraries are unavailable:" >&2
        printf '%s\n' "$desktop_missing" >&2
        echo "the installer does not change system packages; install the Desktop WebKitGTK/GTK runtime separately" >&2
        exit 1
    fi
fi
if [ "$CHECK_ONLY" = "true" ]; then
    echo "AGENTICGUARD_PAYLOAD_CHECK_OK"
    echo "Guard, Desktop, and lifecycle control are present"
    exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "administrator authorization is required to install AgenticGuard on Linux; rerun with sudo" >&2
    exit 77
fi
echo "[installer] phase=deploy platform=linux"

case "$TARGET_USER" in
    ''|root) ;;
    *[!A-Za-z0-9._-]*)
        echo "unsupported desktop user: $TARGET_USER" >&2
        exit 1
        ;;
esac
if [ "$ASSUME_YES" != "true" ]; then
    if [ ! -t 0 ]; then
        echo "non-interactive install requires --yes" >&2
        exit 64
    fi
    if [ "$INSTALL_DESKTOP" = "true" ]; then
        printf 'Install AgenticGuard Guard, Desktop, and native network interception into /usr/local? [y/N] '
    else
        printf 'Install AgenticGuard Guard and native network interception into /usr/local (headless; Desktop excluded)? [y/N] '
    fi
    read -r answer
    case "$answer" in y|Y|yes|YES) ;; *) echo "installation cancelled"; exit 1 ;; esac
fi

if { [ -n "$CA_SOURCE" ] && [ -z "$MTLS_SOURCE" ]; } ||
    { [ -z "$CA_SOURCE" ] && [ -n "$MTLS_SOURCE" ]; }; then
    echo "--ca and --mtls must be supplied together" >&2
    exit 64
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop agenticguard-network-watch.service >/dev/null 2>&1 || true
    systemctl disable agenticguard-network-watch.service >/dev/null 2>&1 || true
    systemctl stop agenticguard-product-cpu.timer >/dev/null 2>&1 || true
    systemctl disable agenticguard-product-cpu.timer >/dev/null 2>&1 || true
    systemctl stop agenticguard-product-cpu.service >/dev/null 2>&1 || true
fi
if [ -x "$CONTROL" ]; then
    "$CONTROL" stop >/dev/null 2>&1 || true
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop agenticguard-guard-runtime.service >/dev/null 2>&1 || true
    systemctl stop agenticguard-guard.service >/dev/null 2>&1 || true
fi
# Upgrade from an older one-click/developer install that used a different
# binary path. Only exact Guard entrypoints are eligible.
OLD_PIDS="$(ps -eo pid=,args= |
    awk '$2 == "/usr/local/agenticguard/bin/guard" && $3 == "run" {print $1}
         $2 == "/usr/local/lib/agenticguard/guard" && $3 == "run" {print $1}')"
if [ -n "$OLD_PIDS" ]; then
    for pid in $OLD_PIDS; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    attempt=0
    while [ "$attempt" -lt 80 ]; do
        still_running=false
        for pid in $OLD_PIDS; do
            if kill -0 "$pid" 2>/dev/null; then
                still_running=true
                break
            fi
        done
        [ "$still_running" = "false" ] && break
        attempt=$((attempt + 1))
        sleep 0.25
    done
    if [ "$still_running" = "true" ]; then
        for pid in $OLD_PIDS; do
            kill -KILL "$pid" 2>/dev/null || true
        done
    fi
fi
rm -f /var/lib/agenticguard/guard.pid /var/lib/agenticguard/guard.sock

install -d -m 0755 \
    "$BASE/bin" \
    "$BASE/config/certs" \
    "$BASE/lib" \
    /usr/local/lib/agenticguard \
    /usr/local/share/ca-certificates
if [ "$INSTALL_DESKTOP" = "true" ]; then
    install -d -m 0755 \
        /opt/agenticguard/desktop \
        /usr/local/share/applications \
        /usr/local/share/icons/hicolor/128x128/apps
fi
install -d -m 0700 /var/lib/agenticguard
install -d -m 0750 /var/log/agenticguard

install -m 0755 "$ARTIFACTS/guard" "$BASE/bin/guard"
install -m 0755 "$ARTIFACTS/agenticguard-control" "$BASE/bin/agenticguard-control"
install -m 0755 "$ARTIFACTS/agenticguard-network-watch" "$BASE/bin/agenticguard-network-watch"
install -m 0755 "$SCRIPT_DIR/agenticguard-service" "$BASE/bin/agenticguard-service"
install -m 0755 "$ARTIFACTS/agenticguard-cgroup-release" "$BASE/bin/agenticguard-cgroup-release"
# Runtime collectors are distributed separately by the management platform.
# Remove copies left by older all-in-one terminal packages.
rm -f "$BASE/bin/adr" "$BASE/config/adr.yaml"
install -m 0755 "$SCRIPT_DIR/import-credentials.sh" \
    /usr/local/lib/agenticguard/import-credentials.sh
if [ "$INSTALL_DESKTOP" = "true" ]; then
    install -m 0755 "$ARTIFACTS/AgenticGuard" /opt/agenticguard/desktop/AgenticGuard
    ln -sfn /opt/agenticguard/desktop/AgenticGuard /usr/local/bin/agenticguard-desktop
else
    rm -f /opt/agenticguard/desktop/AgenticGuard \
        /usr/local/bin/agenticguard-desktop \
        /usr/local/share/applications/agenticguard.desktop \
        /usr/local/share/icons/hicolor/128x128/apps/agenticguard.png
    rmdir /opt/agenticguard/desktop 2>/dev/null || true
fi
# Preserve deployment-specific Gateway, application identity, credential paths,
# and proxy policy during an in-place upgrade. Fresh installs use the package
# defaults; only the headless/Desktop mode is reconciled below.
if [ ! -r "$BASE/config/install.env" ]; then
    install -m 0644 "$ARTIFACTS/install.env" "$BASE/config/install.env"
fi
desktop_env_file="$(mktemp)"
{
    grep -v \
        -e '^GUARD_DESKTOP_ENABLED=' \
        -e '^GUARD_DESKTOP_USER=' \
        -e '^GUARD_NETWORK_INTERCEPT_CGROUP=' \
        -e '^GUARD_ADR_ENABLED=' \
        -e '^GUARD_ADR_BINARY=' \
        -e '^GUARD_ADR_CONFIG=' \
        -e '^GUARD_ADR_BATCH_DURATION=' \
        "$BASE/config/install.env" || true
    printf "GUARD_DESKTOP_ENABLED='%s'\n" "$INSTALL_DESKTOP"
    if [ "$INSTALL_DESKTOP" = "true" ] && [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
        printf "GUARD_DESKTOP_USER='%s'\n" "$TARGET_USER"
    else
        printf "GUARD_DESKTOP_USER=''\n"
    fi
    printf "GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup'\n"
    printf "GUARD_ADR_ENABLED='false'\n"
} >"$desktop_env_file"
chmod 0600 "$desktop_env_file"
mv "$desktop_env_file" "$BASE/config/install.env"
chmod 0600 "$BASE/config/install.env"
install -m 0644 "$SCRIPT_DIR/agenticguard-guard.service" "$GUARD_UNIT"
install -m 0644 "$SCRIPT_DIR/agenticguard-guard.slice" "$GUARD_SLICE"
install -m 0644 "$SCRIPT_DIR/agenticguard-product.slice" "$PRODUCT_SLICE"
rm -f "$LEGACY_WATCH_UNIT" "$LEGACY_PRODUCT_CPU_SERVICE" "$LEGACY_PRODUCT_CPU_TIMER"
install -m 0755 "$SCRIPT_DIR/uninstall.sh" "$BASE/uninstall.sh"
if [ "$INSTALL_DESKTOP" = "true" ]; then
    install -m 0644 "$ARTIFACTS/agenticguard.desktop" /usr/local/share/applications/agenticguard.desktop
    install -m 0644 "$ARTIFACTS/agenticguard.png" /usr/local/share/icons/hicolor/128x128/apps/agenticguard.png
fi

AGENTICGUARD_DESKTOP_USER="$TARGET_USER" \
AGENTICGUARD_CONTROL_SOURCE="$CONTROL" \
    sh "$SCRIPT_DIR/install-lifecycle-control.sh"
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable agenticguard-guard.service >/dev/null
fi
if [ -z "$CA_SOURCE" ] &&
    [ ! -r "$BASE/config/certs/ca.pem" -o ! -r "$BASE/config/certs/mtls.pem" ]; then
    LOCAL_MITM_DIR="$BASE/config/certs/local-mitm"
    LOCAL_MITM_CA="$LOCAL_MITM_DIR/local-mitm-ca.crt"
    install -d -m 0700 -o root -g root "$LOCAL_MITM_DIR"
    "$BASE/bin/guard" local-mitm init \
        --dir "$LOCAL_MITM_DIR" \
        --terminal-id "$(hostname)" >/dev/null
    chmod 0644 "$LOCAL_MITM_CA"
    chmod 0600 "$LOCAL_MITM_DIR/local-mitm-ca.key"
    if command -v update-ca-certificates >/dev/null 2>&1; then
        install -m 0644 "$LOCAL_MITM_CA" \
            /usr/local/share/ca-certificates/agenticguard-mitm-ca.crt
        update-ca-certificates >/dev/null
    elif command -v update-ca-trust >/dev/null 2>&1; then
        install -d -m 0755 /etc/pki/ca-trust/source/anchors
        install -m 0644 "$LOCAL_MITM_CA" \
            /etc/pki/ca-trust/source/anchors/agenticguard-mitm-ca.crt
        update-ca-trust
    else
        echo "No supported Linux CA trust updater is available; Guard will remain in direct mode" >&2
        touch "$BASE/config/credentials.pending"
        chmod 0644 "$BASE/config/credentials.pending"
        exit 0
    fi
    touch "$BASE/config/credentials.pending"
    chmod 0644 "$BASE/config/credentials.pending"
    "$CONTROL" start
    echo "AgenticGuard installed in standalone mode"
    echo "[installer] post-install-authorization=none platform=linux"
    if [ "$INSTALL_DESKTOP" = "true" ]; then
        echo "Management credentials are optional; import them later from AgenticGuard Desktop"
    else
        echo "Management credentials are optional; import them later through agenticguard-control"
    fi
    exit 0
fi

if [ -n "$CA_SOURCE" ]; then
    /usr/local/lib/agenticguard/import-credentials.sh \
        --ca "$CA_SOURCE" --mtls "$MTLS_SOURCE"
fi
"$CONTROL" start
echo "AgenticGuard installed"
echo "[installer] post-install-authorization=none platform=linux"
if [ "$INSTALL_DESKTOP" = "true" ]; then
    echo "Desktop: /opt/agenticguard/desktop/AgenticGuard"
else
    echo "Desktop: not installed (headless)"
fi
echo "Guard UI: http://127.0.0.1:18081/"
echo "Uninstall: sudo $BASE/uninstall.sh"
