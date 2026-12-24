#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE_OVERRIDE="${AGENTICGUARD_PACKAGE:-}"
PACKAGE_VERSION="${AGENTICGUARD_VERSION:-$(/bin/cat "$ROOT_DIR/packaging/macos/VERSION")}"
PACKAGE="${PACKAGE_OVERRIDE:-$ROOT_DIR/dist/AgenticGuard-$PACKAGE_VERSION.pkg}"
BUILD_PACKAGE="${AGENTICGUARD_BUILD:-true}"
GATEWAY="${AGENTICGUARD_GATEWAY:-gateway.example:8443}"
GATEWAY_SERVER_NAME="${AGENTICGUARD_GATEWAY_SERVER_NAME:-gateway}"
APP_ID="${AGENTICGUARD_APP_ID:-com.openai.codex}"
PASS_THROUGH_TCP_PORTS="${AGENTICGUARD_PASS_THROUGH_TCP_PORTS:-22,3389}"
ORIGIN_RELAY_ENABLED="${AGENTICGUARD_ORIGIN_RELAY_ENABLED:-false}"
ORIGIN_RELAY_DOMAINS="${AGENTICGUARD_ORIGIN_RELAY_DOMAINS:-}"
ORIGIN_RELAY_PORTS="${AGENTICGUARD_ORIGIN_RELAY_PORTS:-}"
ORIGIN_RELAY_ALL_PORTS="${AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS:-false}"
ORIGIN_RELAY_CIDRS="${AGENTICGUARD_ORIGIN_RELAY_CIDRS:-}"
ORIGIN_RELAY_EGRESS_PROXY="${AGENTICGUARD_ORIGIN_RELAY_EGRESS_PROXY:-}"
CA_SOURCE=""
MTLS_SOURCE=""

usage() {
    echo "usage: ./install.sh [--ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem]" >&2
    exit 64
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --ca)
            [[ "$#" -ge 2 ]] || usage
            CA_SOURCE="$2"
            shift 2
            ;;
        --mtls)
            [[ "$#" -ge 2 ]] || usage
            MTLS_SOURCE="$2"
            shift 2
            ;;
        *) usage ;;
    esac
done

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

stop_user_installations() {
    local manifest manifest_dir state_file executable launch_agent launch_dir runner
    local found=false

    manifest_dir="$HOME/Library/Application Support/AgenticGuard"
    if [[ -d "$manifest_dir" ]]; then
        while IFS= read -r manifest; do
            state_file="$(/usr/bin/plutil -extract state_file raw -o - "$manifest" 2>/dev/null || true)"
            launch_agent="$(/usr/bin/plutil -extract launch_agent_path raw -o - "$manifest" 2>/dev/null || true)"
            executable="$(/usr/bin/plutil -extract executable raw -o - "$manifest" 2>/dev/null || true)"
            [[ -n "$state_file" ]] || continue
            launch_dir="${launch_agent:-$HOME/Library/LaunchAgents}"
            launch_dir="$(dirname "$launch_dir")"
            runner="$executable"
            if [[ ! -x "$runner" ]]; then
                runner="$ROOT_DIR/bin/guard"
            fi
            if [[ ! -x "$runner" ]]; then
                echo "cannot migrate user-level guard: no runnable guard binary (${state_file})" >&2
                exit 1
            fi
            echo "停止用户级 guard，切换到系统 PF 网络透明模式：$state_file"
            "$runner" --uninstall \
                --yes \
                --load \
                --remove-ca=false \
                --state-file "$state_file" \
                --launch-agent-dir "$launch_dir"
            found=true
        done < <(/usr/bin/find "$manifest_dir" -name install-manifest.json -type f -print 2>/dev/null)
    fi

    if [[ "$found" != "true" ]] &&
        /bin/launchctl print "gui/$(/usr/bin/id -u)/com.agenticguard.guard" >/dev/null 2>&1; then
        echo "停止遗留用户级 guard LaunchAgent"
        /bin/launchctl bootout "gui/$(/usr/bin/id -u)/com.agenticguard.guard" >/dev/null 2>&1 || true
    fi
    /bin/rm -f "$HOME/Library/LaunchAgents/com.agenticguard.guard.plist"
}

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "this installer requires macOS" >&2
    exit 1
fi

if [[ -n "$CA_SOURCE" || -n "$MTLS_SOURCE" ]]; then
    [[ -n "$CA_SOURCE" && -n "$MTLS_SOURCE" ]] ||
        { echo "--ca and --mtls must be supplied together" >&2; exit 64; }
    CA_SOURCE="$(cd "$(dirname "$CA_SOURCE")" && pwd -P)/$(basename "$CA_SOURCE")"
    MTLS_SOURCE="$(cd "$(dirname "$MTLS_SOURCE")" && pwd -P)/$(basename "$MTLS_SOURCE")"
    [[ -f "$CA_SOURCE" && -r "$CA_SOURCE" ]] ||
        { echo "CA bundle not readable: $CA_SOURCE" >&2; exit 1; }
    [[ -f "$MTLS_SOURCE" && -r "$MTLS_SOURCE" ]] ||
        { echo "mTLS bundle not readable: $MTLS_SOURCE" >&2; exit 1; }
fi

if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
    stop_user_installations
fi

cd "$ROOT_DIR"
if [[ -z "$PACKAGE_OVERRIDE" && "$BUILD_PACKAGE" == "true" ]]; then
    echo "从当前源码构建 AgenticGuard PF 网络透明安装包"
    AGENTICGUARD_VERSION="$PACKAGE_VERSION" \
        AGENTICGUARD_APP_ID="$APP_ID" \
        AGENTICGUARD_PASS_THROUGH_TCP_PORTS="$PASS_THROUGH_TCP_PORTS" \
        AGENTICGUARD_GATEWAY="$GATEWAY" \
        AGENTICGUARD_GATEWAY_SERVER_NAME="$GATEWAY_SERVER_NAME" \
        AGENTICGUARD_ORIGIN_RELAY_ENABLED="$ORIGIN_RELAY_ENABLED" \
        AGENTICGUARD_ORIGIN_RELAY_DOMAINS="$ORIGIN_RELAY_DOMAINS" \
        AGENTICGUARD_ORIGIN_RELAY_PORTS="$ORIGIN_RELAY_PORTS" \
        AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS="$ORIGIN_RELAY_ALL_PORTS" \
        AGENTICGUARD_ORIGIN_RELAY_CIDRS="$ORIGIN_RELAY_CIDRS" \
        AGENTICGUARD_ORIGIN_RELAY_EGRESS_PROXY="$ORIGIN_RELAY_EGRESS_PROXY" \
        make package-macos
fi
if [[ ! -f "$PACKAGE" ]]; then
    echo "installer package not found: $PACKAGE" >&2
    exit 1
fi

if [[ -n "$CA_SOURCE" ]]; then
    defer_desktop="/var/tmp/agenticguard-defer-desktop"
    /bin/rm -f "$defer_desktop"
    /usr/bin/touch "$defer_desktop"
    trap '/bin/rm -f "$defer_desktop"' EXIT
    printf -v install_command \
        '/usr/sbin/installer -pkg %q -target / && %q import-credentials --ca %q --mtls %q' \
        "$PACKAGE" \
        "/usr/local/agenticguard/bin/agenticguard-control" \
        "$CA_SOURCE" \
        "$MTLS_SOURCE"
    run_as_root /bin/bash -c "$install_command"
    /bin/rm -f "$defer_desktop"
    trap - EXIT
else
    run_as_root /usr/sbin/installer -pkg "$PACKAGE" -target /
fi

if [[ -f /usr/local/agenticguard/config/credentials.pending ]]; then
    echo "AgenticGuard 已安装；CA 与 mTLS 凭据待导入"
    echo "打开 /Applications/AgenticGuard.app，在断开恢复页或“诊断 → CA 与 mTLS 凭据”中导入"
    exit 0
fi

/usr/bin/pgrep -f '^/usr/local/agenticguard/bin/guard run ' >/dev/null
CONSOLE_UID_FOR_APP="$(/usr/bin/stat -f %u /dev/console 2>/dev/null || true)"
if [[ "$CONSOLE_UID_FOR_APP" =~ ^[0-9]+$ && "$CONSOLE_UID_FOR_APP" -ne 0 ]] &&
    /bin/launchctl print "gui/$CONSOLE_UID_FOR_APP" >/dev/null 2>&1; then
    /bin/launchctl asuser "$CONSOLE_UID_FOR_APP" \
        /usr/bin/open -a /Applications/AgenticGuard.app || true
fi

INSTALL_ENV="/usr/local/agenticguard/config/deployment.env"
INSTALLED_GATEWAY="$(
    /usr/bin/sed -n 's/^GUARD_GATEWAY=//p' "$INSTALL_ENV" |
        /usr/bin/head -n 1
)"
INSTALLED_GATEWAY_SERVER_NAME="$(
    /usr/bin/sed -n 's/^GUARD_GATEWAY_SERVER_NAME=//p' "$INSTALL_ENV" |
        /usr/bin/head -n 1
)"
if [[ -z "$INSTALLED_GATEWAY" || -z "$INSTALLED_GATEWAY_SERVER_NAME" ]]; then
    echo "installed deployment configuration is missing its Gateway settings" >&2
    exit 1
fi
HEALTH_URL="http://127.0.0.1:18080/livez"
healthy=false
for _ in {1..30}; do
    if /usr/bin/curl --noproxy '*' --silent --fail \
        --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
        healthy=true
        break
    fi
    sleep 1
done
if [[ "$healthy" != "true" ]]; then
    echo "guard did not become healthy after installation: $HEALTH_URL" >&2
    /bin/launchctl print system/com.agenticguard.guard >&2 2>/dev/null || true
    exit 1
fi

# Current releases keep the local MITM material in the root-only
# config/certs/local-mitm directory and publish trust through the system
# keychain. Verify the user-visible trust outcome instead of the retired
# config/certs/mitm-ca.crt path.
if ! /usr/bin/security find-certificate -a -c "AgenticGuard" \
    /Library/Keychains/System.keychain >/dev/null 2>&1; then
    echo "AgenticGuard MITM trust certificate not found in System.keychain" >&2
    exit 1
fi

echo "AgenticGuard 安装完成"
echo "Gateway: $INSTALLED_GATEWAY (server name: $INSTALLED_GATEWAY_SERVER_NAME)"
echo "Guard UI: http://127.0.0.1:18081/"
echo "Guard 生命周期: 随 AgenticGuard App 启动和退出"
echo "CA 信任: 已写入当前登录用户的证书信任设置"
echo "后续打开 App 无需再次输入管理员密码"
