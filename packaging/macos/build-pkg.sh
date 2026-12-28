#!/bin/bash
set -euo pipefail
export COPYFILE_DISABLE=1

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION_FILE="$ROOT_DIR/packaging/macos/VERSION"
VERSION="${AGENTICGUARD_VERSION:-$(/bin/cat "$VERSION_FILE")}"
OUTPUT_DIR="${AGENTICGUARD_OUTPUT_DIR:-$ROOT_DIR/dist}"
APP_ID="${AGENTICGUARD_APP_ID:-com.openai.codex}"
TEAM_ID="${AGENTICGUARD_TEAM_ID:-}"
PROCESS_PATH="${AGENTICGUARD_PROCESS_PATH:-}"
INSTALL_CA="${AGENTICGUARD_INSTALL_CA:-true}"
GATEWAY="${AGENTICGUARD_GATEWAY:-gateway.example:8443}"
GATEWAY_SERVER_NAME="${AGENTICGUARD_GATEWAY_SERVER_NAME:-gateway}"
LISTEN="${AGENTICGUARD_LISTEN:-127.0.0.1:18080}"
UI_LISTEN="${AGENTICGUARD_UI_LISTEN:-127.0.0.1:18081}"
BRIDGE_SOCKET="${AGENTICGUARD_BRIDGE_SOCKET:-/Library/Application Support/AgenticGuard/guard.sock}"
HEARTBEAT_INTERVAL="${AGENTICGUARD_HEARTBEAT_INTERVAL:-5s}"
HEARTBEAT_TIMEOUT="${AGENTICGUARD_HEARTBEAT_TIMEOUT:-10s}"
HEARTBEAT_FAILURES="${AGENTICGUARD_HEARTBEAT_FAILURES:-3}"
GATEWAY_CONNECT_RETRIES="${AGENTICGUARD_GATEWAY_CONNECT_RETRIES:-2}"
PASS_THROUGH_TCP_PORTS="${AGENTICGUARD_PASS_THROUGH_TCP_PORTS:-22,3389}"
NETWORK_INTERCEPT="${AGENTICGUARD_NETWORK_INTERCEPT:-true}"
MANAGE_SYSTEM_PROXY="${AGENTICGUARD_MANAGE_SYSTEM_PROXY:-false}"
RUNTIME_CAPTURE="${AGENTICGUARD_RUNTIME_CAPTURE:-false}"
ASSET_DISCOVERY="${AGENTICGUARD_ASSET_DISCOVERY:-true}"
ASSET_INTERVAL="${AGENTICGUARD_ASSET_INTERVAL:-30s}"
ASSET_FULL_INTERVAL="${AGENTICGUARD_ASSET_FULL_INTERVAL:-15m}"
ASSET_TIMEOUT="${AGENTICGUARD_ASSET_TIMEOUT:-2h}"
ASSET_CPU_BUDGET="${AGENTICGUARD_ASSET_CPU_BUDGET:-3}"
ORIGIN_RELAY_ENABLED="${AGENTICGUARD_ORIGIN_RELAY_ENABLED:-false}"
ORIGIN_RELAY_DOMAINS="${AGENTICGUARD_ORIGIN_RELAY_DOMAINS:-*}"
ORIGIN_RELAY_PORTS="${AGENTICGUARD_ORIGIN_RELAY_PORTS:-}"
ORIGIN_RELAY_ALL_PORTS="${AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS:-false}"
ORIGIN_RELAY_CIDRS="${AGENTICGUARD_ORIGIN_RELAY_CIDRS:-}"
ORIGIN_RELAY_EGRESS_PROXY="${AGENTICGUARD_ORIGIN_RELAY_EGRESS_PROXY:-}"
ORIGIN_RELAY_PROXY_AUTO="${AGENTICGUARD_ORIGIN_RELAY_PROXY_AUTO:-true}"
DATA_PATH_PROBE_URL="${AGENTICGUARD_DATA_PATH_PROBE_URL:-https://www.apple.com}"
PROMOTION_BACKOFF_SECONDS="${AGENTICGUARD_PROMOTION_BACKOFF_SECONDS:-60}"
STATE_DB="${AGENTICGUARD_STATE_DB:-/Library/Application Support/AgenticGuard/guard.db}"
DB_MAX_BYTES="${AGENTICGUARD_DB_MAX_BYTES:-1073741824}"
DB_RETENTION="${AGENTICGUARD_DB_RETENTION:-168h}"
DB_RETAIN_SESSIONS="${AGENTICGUARD_DB_RETAIN_SESSIONS:-0}"
DESKTOP_APP="${AGENTICGUARD_DESKTOP_APP:-$ROOT_DIR/desktop/src-tauri/target/universal-apple-darwin/release/bundle/macos/AgenticGuard.app}"
BUILD_DESKTOP="${AGENTICGUARD_BUILD_DESKTOP:-true}"
RUSTUP_BIN="${AGENTICGUARD_RUSTUP_BIN:-$(command -v rustup || true)}"
AUTO_INSTALL_BUILD_DEPS="${AGENTICGUARD_AUTO_INSTALL_BUILD_DEPS:-true}"
APP_SIGNING_IDENTITY="${AGENTICGUARD_APP_IDENTITY:--}"
INSTALLER_IDENTITY="${AGENTICGUARD_INSTALLER_IDENTITY:-}"
NOTARY_PROFILE="${AGENTICGUARD_NOTARY_PROFILE:-}"
CREDENTIALS_DIR="${AGENTICGUARD_CREDENTIALS_DIR:-}"
PORTABLE_DIR="${AGENTICGUARD_PORTABLE_DIR:-$OUTPUT_DIR/AgenticGuard-${VERSION}-macos}"
PORTABLE_ARCHIVE="${AGENTICGUARD_PORTABLE_ARCHIVE:-$OUTPUT_DIR/AgenticGuard-${VERSION}-macos.zip}"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "macOS pkg build must run on Darwin" >&2
    exit 1
fi
if [[ -z "$APP_ID" || "$APP_ID" == *$'\n'* ]]; then
    echo "AGENTICGUARD_APP_ID must be a non-empty single-line value" >&2
    exit 1
fi
if [[ "$INSTALL_CA" != "true" ]]; then
    echo "macOS packages require product CA trust installation; AGENTICGUARD_INSTALL_CA must be true" >&2
    exit 1
fi
if [[ -z "$VERSION" || "$VERSION" == *$'\n'* ]]; then
    echo "AGENTICGUARD_VERSION must be a non-empty single-line value" >&2
    exit 1
fi
if [[ -n "$CREDENTIALS_DIR" ]]; then
    for credential_file in ca.pem mtls.pem; do
        if [[ ! -r "$CREDENTIALS_DIR/$credential_file" ]]; then
            echo "missing embedded deployment credential: $CREDENTIALS_DIR/$credential_file" >&2
            exit 1
        fi
    done
    if /usr/bin/grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$CREDENTIALS_DIR/ca.pem"; then
        echo "embedded ca.pem must not contain a private key" >&2
        exit 1
    fi
    if ! /usr/bin/grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$CREDENTIALS_DIR/mtls.pem"; then
        echo "embedded mtls.pem must contain a client private key" >&2
        exit 1
    fi
fi

for required_command in go lipo pkgbuild productbuild pkgutil codesign ditto shasum; do
    if ! command -v "$required_command" >/dev/null 2>&1; then
        echo "missing required macOS build command: $required_command" >&2
        exit 1
    fi
done

if [[ "$BUILD_DESKTOP" == "true" ]]; then
    for required_command in node npm; do
        if ! command -v "$required_command" >/dev/null 2>&1; then
            echo "missing required Desktop build command: $required_command" >&2
            exit 1
        fi
    done
    if [[ -z "$RUSTUP_BIN" || ! -x "$RUSTUP_BIN" ]]; then
        echo "rustup is required to build the universal Desktop app" >&2
        exit 1
    fi
    CARGO_BIN="$("$RUSTUP_BIN" which cargo)"
    RUST_TOOLCHAIN_BIN="$(/usr/bin/dirname "$CARGO_BIN")"
    installed_targets="$("$RUSTUP_BIN" target list --installed)"
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
        if [[ $'\n'"$installed_targets"$'\n' != *$'\n'"$target"$'\n'* ]]; then
            if [[ "$AUTO_INSTALL_BUILD_DEPS" != "true" ]]; then
                echo "missing Rust target: $target" >&2
                echo "run: rustup target add $target" >&2
                exit 1
            fi
            echo "Installing Rust target: $target" >&2
            "$RUSTUP_BIN" target add "$target"
        fi
    done
    if [[ "$AUTO_INSTALL_BUILD_DEPS" == "true" && ! -x "$ROOT_DIR/desktop/node_modules/.bin/tauri" ]]; then
        echo "Installing Desktop npm dependencies" >&2
        (
            cd "$ROOT_DIR/desktop"
            npm ci
        )
    fi
    (
        cd "$ROOT_DIR/desktop"
        PATH="$RUST_TOOLCHAIN_BIN:$PATH" npm run tauri -- \
            build \
            --target universal-apple-darwin \
            --bundles app \
            --config "{\"version\":\"$VERSION\"}" \
            --no-sign
    )
fi
if [[ ! -d "$DESKTOP_APP/Contents/MacOS" ]]; then
    echo "desktop app bundle not found: $DESKTOP_APP" >&2
    exit 1
fi
node "$ROOT_DIR/scripts/sync-desktop-web.mjs"

require_universal_macho() {
    local label="$1"
    local binary="$2"
    local architectures

    if [[ ! -f "$binary" ]]; then
        echo "$label binary not found: $binary" >&2
        exit 1
    fi
    architectures="$(/usr/bin/lipo -archs "$binary")"
    for required_arch in arm64 x86_64; do
        if [[ " $architectures " != *" $required_arch "* ]]; then
            echo "$label must contain arm64 and x86_64; found: $architectures" >&2
            exit 1
        fi
    done
}

sign_code() {
    local target="$1"
    local identifier="$2"
    local args=(--force --sign "$APP_SIGNING_IDENTITY" --identifier "$identifier")
    if [[ "$APP_SIGNING_IDENTITY" != "-" ]]; then
        args+=(--options runtime --timestamp)
    fi
    /usr/bin/codesign "${args[@]}" "$target"
}

DESKTOP_BINARY="$DESKTOP_APP/Contents/MacOS/agenticguard-desktop"
require_universal_macho "AgenticGuard.app" "$DESKTOP_BINARY"
DESKTOP_VERSION="$(
    /usr/bin/plutil -extract CFBundleShortVersionString raw -o - \
        "$DESKTOP_APP/Contents/Info.plist"
)"
if [[ "$DESKTOP_VERSION" != "$VERSION" ]]; then
    echo "desktop app version $DESKTOP_VERSION does not match package version $VERSION" >&2
    exit 1
fi

for value in "$TEAM_ID" "$PROCESS_PATH" "$INSTALL_CA" "$PASS_THROUGH_TCP_PORTS" "$ASSET_DISCOVERY" "$ASSET_INTERVAL" "$ASSET_FULL_INTERVAL" "$ASSET_TIMEOUT" "$ASSET_CPU_BUDGET" "$ORIGIN_RELAY_ENABLED" "$ORIGIN_RELAY_DOMAINS" "$ORIGIN_RELAY_PORTS" "$ORIGIN_RELAY_ALL_PORTS" "$ORIGIN_RELAY_CIDRS" "$ORIGIN_RELAY_EGRESS_PROXY" "$GATEWAY" "$GATEWAY_SERVER_NAME" "$LISTEN" "$UI_LISTEN" "$BRIDGE_SOCKET" "$STATE_DB"; do
    if [[ "$value" == *$'\n'* ]]; then
        echo "package configuration values must not contain newlines" >&2
        exit 1
    fi
done
case "$MANAGE_SYSTEM_PROXY" in
    true|false) ;;
    *)
        echo "AGENTICGUARD_MANAGE_SYSTEM_PROXY must be true or false" >&2
        exit 1
        ;;
esac
if [[ ! "$DATA_PATH_PROBE_URL" =~ ^https?://[^[:space:]]+$ ]]; then
    echo "AGENTICGUARD_DATA_PATH_PROBE_URL must be an HTTP(S) URL" >&2
    exit 1
fi
if [[ ! "$PROMOTION_BACKOFF_SECONDS" =~ ^[0-9]+$ ]] ||
    [[ "$PROMOTION_BACKOFF_SECONDS" -lt 10 ]]; then
    echo "AGENTICGUARD_PROMOTION_BACKOFF_SECONDS must be an integer of at least 10" >&2
    exit 1
fi
if [[ "$NETWORK_INTERCEPT" != "true" && "$NETWORK_INTERCEPT" != "false" ]]; then
    echo "AGENTICGUARD_NETWORK_INTERCEPT must be true or false" >&2
    exit 1
fi
if [[ "$RUNTIME_CAPTURE" != "true" && "$RUNTIME_CAPTURE" != "false" ]]; then
    echo "AGENTICGUARD_RUNTIME_CAPTURE must be true or false" >&2
    exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PAYLOAD="$WORK/payload"
COMPONENTS="$WORK/components"
INSTALLER_SCRIPTS="$WORK/installer-scripts"
UNINSTALLER_SCRIPTS="$WORK/uninstaller-scripts"
INSTALLER_RESOURCES="$WORK/installer-resources"
UNINSTALLER_RESOURCES="$WORK/uninstaller-resources"
mkdir -p \
    "$PAYLOAD/usr/local/agenticguard/bin" \
    "$PAYLOAD/usr/local/agenticguard/config/certs" \
    "$PAYLOAD/Applications" \
    "$COMPONENTS" \
    "$INSTALLER_SCRIPTS" \
    "$UNINSTALLER_SCRIPTS" \
    "$INSTALLER_RESOURCES" \
    "$UNINSTALLER_RESOURCES" \
    "$OUTPUT_DIR"

(
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
        go build -trimpath -ldflags="-s -w -X main.Version=$VERSION" -o "$WORK/guard-arm64" ./guard
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
        go build -trimpath -ldflags="-s -w -X main.Version=$VERSION" -o "$WORK/guard-amd64" ./guard
)
/usr/bin/lipo -create \
    "$WORK/guard-arm64" \
    "$WORK/guard-amd64" \
    -output "$PAYLOAD/usr/local/agenticguard/bin/guard"
require_universal_macho "guard" "$PAYLOAD/usr/local/agenticguard/bin/guard"

rm -f "$DESKTOP_APP/Contents/MacOS/agenticguard-asset-scan"
sign_code "$DESKTOP_APP" "com.agenticguard.desktop"
if ! /usr/bin/codesign --verify --deep --strict "$DESKTOP_APP" >/dev/null 2>&1; then
    echo "AgenticGuard.app signature verification failed after packaging" >&2
    exit 1
fi

cp "$ROOT_DIR/packaging/macos/bin/agenticguard-control" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-control"
cp "$ROOT_DIR/packaging/macos/bin/agenticguard-network-fence" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-network-fence"
cp "$ROOT_DIR/packaging/macos/bin/import-credentials.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/import-credentials.sh"
cp "$ROOT_DIR/packaging/macos/bin/install-user-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/install-user-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/uninstaller/preinstall" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-uninstall"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-root-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/user-root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/root-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/node-extra-ca.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/node-extra-ca.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/curl-ca-bundle.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/network-proxy-cleanup.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/network-proxy-cleanup.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/terminate-product-processes.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/terminate-product-processes.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-product-state.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/user-product-state.sh"
if [[ -n "$CREDENTIALS_DIR" ]]; then
    /usr/bin/install -m 0644 "$CREDENTIALS_DIR/ca.pem" \
        "$PAYLOAD/usr/local/agenticguard/config/certs/ca.pem"
    /usr/bin/install -m 0600 "$CREDENTIALS_DIR/mtls.pem" \
        "$PAYLOAD/usr/local/agenticguard/config/certs/mtls.pem"
fi
/usr/bin/ditto "$DESKTOP_APP" "$PAYLOAD/Applications/AgenticGuard.app"
chmod 0755 \
    "$PAYLOAD/usr/local/agenticguard/bin/guard" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-control" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-network-fence" \
    "$PAYLOAD/usr/local/agenticguard/bin/import-credentials.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/install-user-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/agenticguard-uninstall" \
    "$PAYLOAD/usr/local/agenticguard/bin/user-root-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/root-ca-trust.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/node-extra-ca.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/curl-ca-bundle.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/network-proxy-cleanup.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/terminate-product-processes.sh" \
    "$PAYLOAD/usr/local/agenticguard/bin/user-product-state.sh"

shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

write_install_env() {
    {
        printf 'GUARD_LISTEN=%s\n' "$(shell_quote "$LISTEN")"
        printf 'GUARD_UI_LISTEN=%s\n' "$(shell_quote "$UI_LISTEN")"
        printf 'GUARD_BRIDGE_SOCKET=%s\n' "$(shell_quote "$BRIDGE_SOCKET")"
        printf 'GUARD_GATEWAY=%s\n' "$(shell_quote "$GATEWAY")"
        printf 'GUARD_GATEWAY_SERVER_NAME=%s\n' "$(shell_quote "$GATEWAY_SERVER_NAME")"
        printf 'GUARD_TRANSPORT_CA=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/ca.pem")"
        printf 'GUARD_CLIENT_CERT=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/mtls.pem")"
        printf 'GUARD_CLIENT_KEY=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/mtls.pem")"
        printf 'GUARD_MITM_CA=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/local-mitm/local-mitm-ca.crt")"
        printf 'GUARD_LOCAL_MITM_DIR=%s\n' "$(shell_quote "/usr/local/agenticguard/config/certs/local-mitm")"
        printf 'GUARD_APP_ID=%s\n' "$(shell_quote "$APP_ID")"
        printf 'GUARD_TEAM_ID=%s\n' "$(shell_quote "$TEAM_ID")"
        printf 'GUARD_PROCESS_PATH=%s\n' "$(shell_quote "$PROCESS_PATH")"
        printf 'GUARD_INSTALL_CA=%s\n' "$(shell_quote "$INSTALL_CA")"
        printf 'GUARD_HEARTBEAT_INTERVAL=%s\n' "$(shell_quote "$HEARTBEAT_INTERVAL")"
        printf 'GUARD_HEARTBEAT_TIMEOUT=%s\n' "$(shell_quote "$HEARTBEAT_TIMEOUT")"
        printf 'GUARD_HEARTBEAT_FAILURES=%s\n' "$(shell_quote "$HEARTBEAT_FAILURES")"
        printf 'GUARD_GATEWAY_CONNECT_RETRIES=%s\n' "$(shell_quote "$GATEWAY_CONNECT_RETRIES")"
        printf 'GUARD_PASS_THROUGH_TCP_PORTS=%s\n' "$(shell_quote "$PASS_THROUGH_TCP_PORTS")"
        printf 'GUARD_NETWORK_INTERCEPT=%s\n' "$(shell_quote "$NETWORK_INTERCEPT")"
        printf 'GUARD_MANAGE_SYSTEM_PROXY=%s\n' "$(shell_quote "$MANAGE_SYSTEM_PROXY")"
        printf 'GUARD_RUNTIME_CAPTURE=%s\n' "$(shell_quote "$RUNTIME_CAPTURE")"
        printf 'GUARD_ASSET_DISCOVERY=%s\n' "$(shell_quote "$ASSET_DISCOVERY")"
        # macOS filesystem discovery runs in the signed-in app process so TCC
        # applies the desktop app's Full Disk Access grant. The root Guard stays
        # responsible for process discovery and the network data plane.
        printf 'GUARD_ASSET_FULL_SCAN=%s\n' "$(shell_quote "false")"
        printf 'GUARD_ASSET_INTERVAL=%s\n' "$(shell_quote "$ASSET_INTERVAL")"
        printf 'GUARD_ASSET_FULL_INTERVAL=%s\n' "$(shell_quote "$ASSET_FULL_INTERVAL")"
        printf 'GUARD_ASSET_TIMEOUT=%s\n' "$(shell_quote "$ASSET_TIMEOUT")"
        printf 'GUARD_ASSET_CPU_BUDGET=%s\n' "$(shell_quote "$ASSET_CPU_BUDGET")"
        printf 'GUARD_ORIGIN_RELAY_ENABLED=%s\n' "$(shell_quote "$ORIGIN_RELAY_ENABLED")"
        printf 'GUARD_ORIGIN_RELAY_DOMAINS=%s\n' "$(shell_quote "$ORIGIN_RELAY_DOMAINS")"
        printf 'GUARD_ORIGIN_RELAY_PORTS=%s\n' "$(shell_quote "$ORIGIN_RELAY_PORTS")"
        printf 'GUARD_ORIGIN_RELAY_ALL_PORTS=%s\n' "$(shell_quote "$ORIGIN_RELAY_ALL_PORTS")"
        printf 'GUARD_ORIGIN_RELAY_CIDRS=%s\n' "$(shell_quote "$ORIGIN_RELAY_CIDRS")"
        printf 'GUARD_ORIGIN_RELAY_EGRESS_PROXY=%s\n' "$(shell_quote "$ORIGIN_RELAY_EGRESS_PROXY")"
        printf 'GUARD_ORIGIN_RELAY_PROXY_AUTO=%s\n' "$(shell_quote "$ORIGIN_RELAY_PROXY_AUTO")"
        printf 'GUARD_DATA_PATH_PROBE_URL=%s\n' "$(shell_quote "$DATA_PATH_PROBE_URL")"
        printf 'AGENTICGUARD_PROMOTION_BACKOFF_SECONDS=%s\n' "$(shell_quote "$PROMOTION_BACKOFF_SECONDS")"
        printf 'GUARD_STATE_FILE=%s\n' "$(shell_quote "/Library/Application Support/AgenticGuard/guard-state.json")"
        printf 'GUARD_STATE_DB=%s\n' "$(shell_quote "$STATE_DB")"
        printf 'GUARD_DB_MAX_BYTES=%s\n' "$(shell_quote "$DB_MAX_BYTES")"
        printf 'GUARD_DB_RETENTION=%s\n' "$(shell_quote "$DB_RETENTION")"
        printf 'GUARD_DB_RETAIN_SESSIONS=%s\n' "$(shell_quote "$DB_RETAIN_SESSIONS")"
    } > "$PAYLOAD/usr/local/agenticguard/config/install.env"
}

write_install_env
chmod 0600 "$PAYLOAD/usr/local/agenticguard/config/install.env"
{
    printf 'GUARD_GATEWAY=%s\n' "$GATEWAY"
    printf 'GUARD_GATEWAY_SERVER_NAME=%s\n' "$GATEWAY_SERVER_NAME"
} >"$PAYLOAD/usr/local/agenticguard/config/deployment.env"
chmod 0644 "$PAYLOAD/usr/local/agenticguard/config/deployment.env"
/usr/bin/xattr -cr "$PAYLOAD" 2>/dev/null || true

cp "$ROOT_DIR/packaging/macos/scripts/installer/preinstall" "$INSTALLER_SCRIPTS/preinstall"
cp "$ROOT_DIR/packaging/macos/scripts/installer/postinstall" "$INSTALLER_SCRIPTS/postinstall"
cp "$ROOT_DIR/packaging/macos/scripts/uninstaller/preinstall" "$UNINSTALLER_SCRIPTS/preinstall"
cp "$ROOT_DIR/packaging/macos/scripts/uninstaller/postinstall" "$UNINSTALLER_SCRIPTS/postinstall"
cp "$ROOT_DIR/packaging/macos/scripts/lib/node-extra-ca.sh" "$INSTALLER_SCRIPTS/node-extra-ca.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/node-extra-ca.sh" "$UNINSTALLER_SCRIPTS/node-extra-ca.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-product-state.sh" "$INSTALLER_SCRIPTS/user-product-state.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-product-state.sh" "$UNINSTALLER_SCRIPTS/user-product-state.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/upgrade-db-backup.sh" "$INSTALLER_SCRIPTS/upgrade-db-backup.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/terminate-product-processes.sh" "$INSTALLER_SCRIPTS/terminate-product-processes.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/terminate-product-processes.sh" "$UNINSTALLER_SCRIPTS/terminate-product-processes.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-root-ca-trust.sh" "$INSTALLER_SCRIPTS/user-root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-root-ca-trust.sh" "$UNINSTALLER_SCRIPTS/user-root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/root-ca-trust.sh" "$INSTALLER_SCRIPTS/root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh" "$INSTALLER_SCRIPTS/curl-ca-bundle.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/root-ca-trust.sh" "$UNINSTALLER_SCRIPTS/root-ca-trust.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh" "$UNINSTALLER_SCRIPTS/curl-ca-bundle.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/network-proxy-cleanup.sh" "$UNINSTALLER_SCRIPTS/network-proxy-cleanup.sh"
chmod 0755 "$INSTALLER_SCRIPTS/preinstall" "$INSTALLER_SCRIPTS/postinstall"
chmod 0755 "$UNINSTALLER_SCRIPTS/preinstall" "$UNINSTALLER_SCRIPTS/postinstall"
chmod 0644 \
    "$INSTALLER_SCRIPTS/node-extra-ca.sh" \
    "$UNINSTALLER_SCRIPTS/node-extra-ca.sh" \
    "$INSTALLER_SCRIPTS/user-root-ca-trust.sh" \
    "$UNINSTALLER_SCRIPTS/user-root-ca-trust.sh" \
    "$INSTALLER_SCRIPTS/root-ca-trust.sh" \
    "$UNINSTALLER_SCRIPTS/root-ca-trust.sh" \
    "$INSTALLER_SCRIPTS/curl-ca-bundle.sh" \
    "$INSTALLER_SCRIPTS/upgrade-db-backup.sh" \
    "$INSTALLER_SCRIPTS/terminate-product-processes.sh" \
    "$UNINSTALLER_SCRIPTS/terminate-product-processes.sh" \
    "$UNINSTALLER_SCRIPTS/curl-ca-bundle.sh" \
    "$UNINSTALLER_SCRIPTS/network-proxy-cleanup.sh"
/usr/bin/xattr -cr "$INSTALLER_SCRIPTS" "$UNINSTALLER_SCRIPTS" 2>/dev/null || true

cp "$ROOT_DIR/packaging/macos/installer/"*.html "$ROOT_DIR/packaging/macos/installer/license.txt" "$INSTALLER_RESOURCES/"
cp "$ROOT_DIR/packaging/macos/installer/components.plist" "$INSTALLER_RESOURCES/components.plist"
cp "$ROOT_DIR/packaging/macos/uninstaller/"*.html "$UNINSTALLER_RESOURCES/"
sed "s/@VERSION@/$VERSION/g" \
    "$ROOT_DIR/packaging/macos/installer/Distribution.xml.template" > "$INSTALLER_RESOURCES/Distribution.xml"
sed "s/@VERSION@/$VERSION/g" \
    "$ROOT_DIR/packaging/macos/uninstaller/Distribution.xml.template" > "$UNINSTALLER_RESOURCES/Distribution.xml"

/usr/bin/pkgbuild \
    --root "$PAYLOAD" \
    --scripts "$INSTALLER_SCRIPTS" \
    --component-plist "$INSTALLER_RESOURCES/components.plist" \
    --identifier "com.agenticguard.guard" \
    --version "$VERSION" \
    --ownership recommended \
    "$COMPONENTS/com.agenticguard.guard.pkg"

/usr/bin/pkgbuild \
    --nopayload \
    --scripts "$UNINSTALLER_SCRIPTS" \
    --identifier "com.agenticguard.guard.uninstaller" \
    --version "$VERSION" \
    --ownership recommended \
    "$COMPONENTS/com.agenticguard.guard.uninstaller.pkg"

INSTALLER_OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}.pkg"
UNINSTALLER_OUTPUT="$OUTPUT_DIR/AgenticGuard-Uninstaller-${VERSION}.pkg"

PRODUCTBUILD_ARGS=(
    --distribution "$INSTALLER_RESOURCES/Distribution.xml"
    --package-path "$COMPONENTS"
    --resources "$INSTALLER_RESOURCES"
)
UNINSTALLER_PRODUCTBUILD_ARGS=(
    --distribution "$UNINSTALLER_RESOURCES/Distribution.xml"
    --package-path "$COMPONENTS"
    --resources "$UNINSTALLER_RESOURCES"
)
if [[ -n "$INSTALLER_IDENTITY" ]]; then
    PRODUCTBUILD_ARGS+=(--sign "$INSTALLER_IDENTITY")
    UNINSTALLER_PRODUCTBUILD_ARGS+=(--sign "$INSTALLER_IDENTITY")
fi

/usr/bin/productbuild "${PRODUCTBUILD_ARGS[@]}" "$INSTALLER_OUTPUT"
/usr/bin/productbuild "${UNINSTALLER_PRODUCTBUILD_ARGS[@]}" "$UNINSTALLER_OUTPUT"

if [[ -n "$NOTARY_PROFILE" ]]; then
    if [[ -z "$INSTALLER_IDENTITY" ]]; then
        echo "notarization requires AGENTICGUARD_INSTALLER_IDENTITY" >&2
        exit 1
    fi
    xcrun notarytool submit "$INSTALLER_OUTPUT" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun notarytool submit "$UNINSTALLER_OUTPUT" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$INSTALLER_OUTPUT"
    xcrun stapler staple "$UNINSTALLER_OUTPUT"
fi

case "$PORTABLE_DIR" in
    "$OUTPUT_DIR"/AgenticGuard-*-macos) ;;
    *)
        echo "refusing unexpected portable output directory: $PORTABLE_DIR" >&2
        exit 1
        ;;
esac
case "$PORTABLE_ARCHIVE" in
    "$OUTPUT_DIR"/AgenticGuard-*-macos.zip) ;;
    *)
        echo "refusing unexpected portable archive path: $PORTABLE_ARCHIVE" >&2
        exit 1
        ;;
esac

/bin/rm -rf "$PORTABLE_DIR"
/bin/mkdir -p "$PORTABLE_DIR"
/bin/cp "$INSTALLER_OUTPUT" "$UNINSTALLER_OUTPUT" "$PORTABLE_DIR/"
/bin/cp "$ROOT_DIR/packaging/macos/portable/install.sh" "$PORTABLE_DIR/"
/bin/cp "$ROOT_DIR/packaging/macos/portable/uninstall.sh" "$PORTABLE_DIR/"
/usr/bin/sed "s/@VERSION@/$VERSION/g" \
    "$ROOT_DIR/packaging/macos/portable/README.md" >"$PORTABLE_DIR/README.md"
/bin/chmod 0755 "$PORTABLE_DIR/install.sh" "$PORTABLE_DIR/uninstall.sh"
(
    cd "$PORTABLE_DIR"
    /usr/bin/shasum -a 256 \
        "AgenticGuard-${VERSION}.pkg" \
        "AgenticGuard-Uninstaller-${VERSION}.pkg" \
        install.sh \
        uninstall.sh \
        README.md > SHA256SUMS
)

/bin/rm -f "$PORTABLE_ARCHIVE"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent \
    "$PORTABLE_DIR" "$PORTABLE_ARCHIVE"

echo "Installer: $INSTALLER_OUTPUT"
echo "Uninstaller: $UNINSTALLER_OUTPUT"
echo "Portable directory: $PORTABLE_DIR"
echo "Portable archive: $PORTABLE_ARCHIVE"
shasum -a 256 "$INSTALLER_OUTPUT" "$UNINSTALLER_OUTPUT"
shasum -a 256 "$PORTABLE_ARCHIVE"
