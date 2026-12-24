#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${AGENTICGUARD_VERSION:-$(cat "$ROOT_DIR/packaging/macos/VERSION")}"
OUTPUT_DIR="${AGENTICGUARD_OUTPUT_DIR:-$ROOT_DIR/dist}"
APP_ID="${AGENTICGUARD_APP_ID:-com.agenticguard.linux}"
TEAM_ID="${AGENTICGUARD_TEAM_ID:-}"
TERMINAL_ID="${AGENTICGUARD_TERMINAL_ID:-}"
GATEWAY="${AGENTICGUARD_GATEWAY:-gateway.example:8443}"
GATEWAY_SERVER_NAME="${AGENTICGUARD_GATEWAY_SERVER_NAME:-gateway}"
DESKTOP_BINARY="${AGENTICGUARD_DESKTOP_BINARY:-}"
NETWORK_INTERCEPT="${AGENTICGUARD_NETWORK_INTERCEPT:-true}"
ORIGIN_RELAY_ENABLED="${AGENTICGUARD_ORIGIN_RELAY_ENABLED:-false}"
ORIGIN_RELAY_DOMAINS="${AGENTICGUARD_ORIGIN_RELAY_DOMAINS:-disabled}"
ORIGIN_RELAY_ALL_PORTS="${AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS:-false}"
ORIGIN_RELAY_EGRESS_PROXY="${AGENTICGUARD_ORIGIN_RELAY_EGRESS_PROXY:-auto}"
ORIGIN_RELAY_PROXY_AUTO="${AGENTICGUARD_ORIGIN_RELAY_PROXY_AUTO:-true}"
DB_MAX_BYTES="${AGENTICGUARD_DB_MAX_BYTES:-1073741824}"
DB_RETENTION="${AGENTICGUARD_DB_RETENTION:-168h}"
DB_RETAIN_SESSIONS="${AGENTICGUARD_DB_RETAIN_SESSIONS:-0}"
TARGET_CHECK="${AGENTICGUARD_PACKAGE_TARGET_CHECK:-false}"
ARCH="$(uname -m)"

die() {
    echo "package error: $*" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

validate_single_line() {
    case "$2" in
        ''|*'
'*) die "$1 must be a non-empty single-line value" ;;
    esac
}

shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

[[ "$(uname -s)" == "Linux" ]] || die "Linux packages must be built on Linux"
for command in go npm make install sed sha256sum tar gzip file; do
    need "$command"
done
case "$ARCH" in
    x86_64) GOARCH=amd64 ;;
    aarch64|arm64)
        ARCH=aarch64
        GOARCH=arm64
        ;;
    *) die "unsupported Linux architecture: $ARCH" ;;
esac
if ! command -v bpftool >/dev/null 2>&1; then
    while IFS= read -r candidate; do
        if [[ -x "$candidate" ]]; then
            BPFTOOL="$candidate"
            export BPFTOOL
            break
        fi
    done < <(find /usr/lib/linux-tools -type f -name bpftool -perm -111 2>/dev/null | sort -r)
fi
validate_single_line "AGENTICGUARD_VERSION" "$VERSION"
validate_single_line "AGENTICGUARD_APP_ID" "$APP_ID"
if [ -n "$TERMINAL_ID" ]; then
    validate_single_line "AGENTICGUARD_TERMINAL_ID" "$TERMINAL_ID"
fi
validate_single_line "AGENTICGUARD_GATEWAY" "$GATEWAY"
validate_single_line "AGENTICGUARD_GATEWAY_SERVER_NAME" "$GATEWAY_SERVER_NAME"
case "$NETWORK_INTERCEPT" in
    true|false) ;;
    *) die "AGENTICGUARD_NETWORK_INTERCEPT must be true or false" ;;
esac
case "$ORIGIN_RELAY_ENABLED" in
    true|false) ;;
    *) die "AGENTICGUARD_ORIGIN_RELAY_ENABLED must be true or false" ;;
esac
case "$ORIGIN_RELAY_ALL_PORTS" in
    true|false) ;;
    *) die "AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS must be true or false" ;;
esac
case "$ORIGIN_RELAY_PROXY_AUTO" in
    true|false) ;;
    *) die "AGENTICGUARD_ORIGIN_RELAY_PROXY_AUTO must be true or false" ;;
esac
case "$TARGET_CHECK" in
    true|false) ;;
    *) die "AGENTICGUARD_PACKAGE_TARGET_CHECK must be true or false" ;;
esac
if [[ "$ORIGIN_RELAY_ENABLED" == "true" ]]; then
    validate_single_line "AGENTICGUARD_ORIGIN_RELAY_DOMAINS" "$ORIGIN_RELAY_DOMAINS"
    validate_single_line "AGENTICGUARD_ORIGIN_RELAY_EGRESS_PROXY" "$ORIGIN_RELAY_EGRESS_PROXY"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-run.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PAYLOAD="$WORK/payload"
ARTIFACTS="$PAYLOAD/artifacts"
install -d "$ARTIFACTS" "$OUTPUT_DIR"

echo "[package] Building shared Desktop/Guard web console"
if [[ ! -d "$ROOT_DIR/desktop/node_modules" ]]; then
    npm --prefix "$ROOT_DIR/desktop" ci --no-audit --no-fund
fi
npm --prefix "$ROOT_DIR/desktop" run build
node "$ROOT_DIR/scripts/sync-desktop-web.mjs"

echo "[package] Building Guard"
(
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build \
        -trimpath -ldflags="-s -w -X main.Version=$VERSION" \
        -o "$ARTIFACTS/guard" ./guard
)

if [[ -z "$DESKTOP_BINARY" ]]; then
    echo "[package] Building Desktop"
    if [[ ! -d "$ROOT_DIR/desktop/node_modules" ]]; then
        npm --prefix "$ROOT_DIR/desktop" ci --no-audit --no-fund
    fi
    npm --prefix "$ROOT_DIR/desktop" run tauri:build
    for candidate in \
        "$ROOT_DIR/desktop/src-tauri/target/release/AgenticGuard" \
        "$ROOT_DIR/desktop/src-tauri/target/release/agenticguard-desktop"; do
        if [[ -x "$candidate" ]]; then
            DESKTOP_BINARY="$candidate"
            break
        fi
    done
fi
[[ -n "$DESKTOP_BINARY" && -x "$DESKTOP_BINARY" ]] ||
    die "Desktop executable not found; set AGENTICGUARD_DESKTOP_BINARY"
install -m 0755 "$DESKTOP_BINARY" "$ARTIFACTS/AgenticGuard"
install -m 0755 "$ROOT_DIR/packaging/linux/agenticguard-control" \
    "$ARTIFACTS/agenticguard-control"
install -m 0755 "$ROOT_DIR/packaging/linux/agenticguard-network-watch" \
    "$ARTIFACTS/agenticguard-network-watch"
install -m 0755 "$ROOT_DIR/packaging/linux/agenticguard-cgroup-release" \
    "$ARTIFACTS/agenticguard-cgroup-release"

install -m 0644 "$ROOT_DIR/desktop/src-tauri/icons/128x128.png" \
    "$ARTIFACTS/agenticguard.png"
cat >"$ARTIFACTS/agenticguard.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=AgenticGuard
Comment=Manage AI assets and audited network traffic on this machine
Exec=/usr/local/bin/agenticguard-desktop
Icon=agenticguard
Terminal=false
Categories=Utility;Security;
StartupNotify=true
EOF

{
    printf 'GUARD_LISTEN=%s\n' "$(shell_quote "127.0.0.1:18080")"
    printf 'GUARD_UI_LISTEN=%s\n' "$(shell_quote "127.0.0.1:18081")"
    printf 'GUARD_BRIDGE_SOCKET=%s\n' "$(shell_quote "/var/lib/agenticguard/guard.sock")"
    printf 'GUARD_GATEWAY=%s\n' "$(shell_quote "$GATEWAY")"
    printf 'GUARD_GATEWAY_SERVER_NAME=%s\n' "$(shell_quote "$GATEWAY_SERVER_NAME")"
    printf 'GUARD_TRANSPORT_CA=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/ca.pem")"
    printf 'GUARD_CLIENT_CERT=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/mtls.pem")"
    printf 'GUARD_CLIENT_KEY=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/mtls.pem")"
    printf 'GUARD_MITM_CA=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/local-mitm/local-mitm-ca.crt")"
    printf 'GUARD_LOCAL_MITM_DIR=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/local-mitm")"
    printf 'GUARD_APP_ID=%s\n' "$(shell_quote "$APP_ID")"
    printf 'GUARD_TEAM_ID=%s\n' "$(shell_quote "$TEAM_ID")"
    printf 'GUARD_TERMINAL_ID=%s\n' "$(shell_quote "$TERMINAL_ID")"
    printf 'GUARD_PROCESS_PATH=%s\n' "$(shell_quote "")"
    printf 'GUARD_STATE_FILE=%s\n' "$(shell_quote "/var/lib/agenticguard/guard-state.json")"
    printf 'GUARD_STATE_DB=%s\n' "$(shell_quote "/var/lib/agenticguard/guard.db")"
    printf "GUARD_DB_MAX_BYTES=%s\n" "$(shell_quote "$DB_MAX_BYTES")"
    printf "GUARD_DB_RETENTION=%s\n" "$(shell_quote "$DB_RETENTION")"
    printf "GUARD_DB_RETAIN_SESSIONS=%s\n" "$(shell_quote "$DB_RETAIN_SESSIONS")"
    printf 'GUARD_HEARTBEAT_INTERVAL=%s\n' "$(shell_quote "5s")"
    printf 'GUARD_HEARTBEAT_TIMEOUT=%s\n' "$(shell_quote "10s")"
    printf 'GUARD_HEARTBEAT_FAILURES=%s\n' "$(shell_quote "3")"
    printf 'GUARD_GATEWAY_CONNECT_RETRIES=%s\n' "$(shell_quote "2")"
    printf 'GUARD_PASS_THROUGH_TCP_PORTS=%s\n' "$(shell_quote "22,3389")"
    printf 'GUARD_ORIGIN_RELAY_ENABLED=%s\n' "$(shell_quote "$ORIGIN_RELAY_ENABLED")"
    printf 'GUARD_ORIGIN_RELAY_DOMAINS=%s\n' "$(shell_quote "$ORIGIN_RELAY_DOMAINS")"
    printf 'GUARD_ORIGIN_RELAY_ALL_PORTS=%s\n' "$(shell_quote "$ORIGIN_RELAY_ALL_PORTS")"
    printf 'GUARD_ORIGIN_RELAY_EGRESS_PROXY=%s\n' "$(shell_quote "$ORIGIN_RELAY_EGRESS_PROXY")"
    printf 'GUARD_ORIGIN_RELAY_PROXY_AUTO=%s\n' "$(shell_quote "$ORIGIN_RELAY_PROXY_AUTO")"
    printf 'GUARD_ASSET_DISCOVERY=%s\n' "$(shell_quote "true")"
    printf 'GUARD_ASSET_INTERVAL=%s\n' "$(shell_quote "30s")"
    printf 'GUARD_ASSET_FULL_INTERVAL=%s\n' "$(shell_quote "15m")"
    printf 'GUARD_ASSET_TIMEOUT=%s\n' "$(shell_quote "2h")"
    printf 'GUARD_ASSET_CPU_BUDGET=%s\n' "$(shell_quote "3")"
    printf 'GUARD_ASSET_INCLUDE_DEFAULT_HOMES=%s\n' "$(shell_quote "true")"
    printf 'GUARD_DESKTOP_ENABLED=%s\n' "$(shell_quote "true")"
    printf 'GUARD_NETWORK_INTERCEPT=%s\n' "$(shell_quote "$NETWORK_INTERCEPT")"
    printf 'GUARD_NETWORK_INTERCEPT_MODE=%s\n' "$(shell_quote "auto")"
    printf 'GUARD_NETWORK_INTERCEPT_CGROUP=%s\n' "$(shell_quote "/sys/fs/cgroup")"
    printf 'GUARD_ADR_ENABLED=false\n'
} >"$ARTIFACTS/install.env"
chmod 0600 "$ARTIFACTS/install.env"

install -m 0755 "$ROOT_DIR/packaging/linux/install.sh" "$PAYLOAD/install.sh"
install -m 0755 "$ROOT_DIR/packaging/linux/uninstall.sh" "$PAYLOAD/uninstall.sh"
install -m 0755 "$ROOT_DIR/packaging/linux/install-lifecycle-control.sh" \
    "$PAYLOAD/install-lifecycle-control.sh"
install -m 0755 "$ROOT_DIR/packaging/linux/agenticguard-service" \
    "$PAYLOAD/agenticguard-service"
install -m 0644 "$ROOT_DIR/packaging/linux/agenticguard-guard.service" \
    "$PAYLOAD/agenticguard-guard.service"
install -m 0644 "$ROOT_DIR/packaging/linux/agenticguard-guard.slice" \
    "$PAYLOAD/agenticguard-guard.slice"
install -m 0644 "$ROOT_DIR/packaging/linux/agenticguard-product.slice" \
    "$PAYLOAD/agenticguard-product.slice"
install -m 0755 "$ROOT_DIR/packaging/linux/import-credentials.sh" \
    "$PAYLOAD/import-credentials.sh"
(
    cd "$PAYLOAD"
    find . -type f ! -name MANIFEST.sha256 -print0 |
        sort -z | xargs -0 sha256sum >MANIFEST.sha256
    sha256sum -c MANIFEST.sha256 >/dev/null
)

ARCHIVE="$WORK/payload.tar.gz"
tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 \
    -czf "$ARCHIVE" -C "$PAYLOAD" .
PAYLOAD_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}-linux-${ARCH}.run"
{
    sed \
        -e "s/@VERSION@/$VERSION/g" \
        -e "s/@ARCH@/$ARCH/g" \
        -e "s/@PAYLOAD_SHA256@/$PAYLOAD_SHA256/g" \
        "$ROOT_DIR/packaging/linux/self-extract-header.sh"
    cat "$ARCHIVE"
} >"$OUTPUT"
chmod 0755 "$OUTPUT"
(
    cd "$OUTPUT_DIR"
    sha256sum "$(basename "$OUTPUT")" >"$(basename "$OUTPUT").sha256"
)

# Validate the final file, including the executable header and appended
# archive. Do not run the target installer preflight by default: building a
# package must not require target-machine commands such as sudo, systemd, or
# runuser. Deployment hosts still run this check before installation; set
# AGENTICGUARD_PACKAGE_TARGET_CHECK=true to also exercise it here.
ARCHIVE_LINE="$(awk '/^__AGENTICGUARD_ARCHIVE_BELOW__$/ { print NR + 1; exit }' "$OUTPUT")"
[[ -n "$ARCHIVE_LINE" ]] || die "generated installer is missing its archive marker"
VERIFY_DIR="$WORK/verified"
mkdir -p "$VERIFY_DIR"
tail -n +"$ARCHIVE_LINE" "$OUTPUT" | tar -xzf - -C "$VERIFY_DIR"
(
    cd "$VERIFY_DIR"
    sha256sum -c MANIFEST.sha256 >/dev/null
)
if [[ "$TARGET_CHECK" == "true" ]]; then
    "$OUTPUT" --check >/dev/null
fi
trap - EXIT
rm -rf "$WORK"

echo "Installer: $OUTPUT"
echo "SHA256: $(sha256sum "$OUTPUT" | awk '{print $1}')"
echo "Components: single terminal service (Guard, conditional Desktop, internal network watchdog)"
