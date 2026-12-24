#!/bin/bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PACKAGE="${AGENTICGUARD_PACKAGE:-}"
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

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "AgenticGuard 安装包仅支持 macOS" >&2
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

if [[ -z "$PACKAGE" ]]; then
    packages=()
    for candidate in "$SCRIPT_DIR"/AgenticGuard-*.pkg; do
        [[ -f "$candidate" ]] || continue
        [[ "$(basename "$candidate")" == AgenticGuard-Uninstaller-* ]] && continue
        packages+=("$candidate")
    done
    if [[ "${#packages[@]}" -ne 1 ]]; then
        echo "安装目录中必须恰好有一个 AgenticGuard-<version>.pkg" >&2
        exit 1
    fi
    PACKAGE="${packages[0]}"
fi

if [[ ! -f "$PACKAGE" ]]; then
    echo "找不到安装包: $PACKAGE" >&2
    exit 1
fi

if [[ -f "$SCRIPT_DIR/SHA256SUMS" && -z "${AGENTICGUARD_SKIP_CHECKSUM:-}" ]]; then
    (
        cd "$SCRIPT_DIR"
        /usr/bin/shasum -a 256 -c SHA256SUMS
    )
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

echo "安装 AgenticGuard: $PACKAGE"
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

resolve_user_tmpdir() {
    local target_uid="$1"
    local current_uid candidate="" owner_uid=""
    current_uid="$(/usr/bin/id -u)"
    if [[ "$current_uid" -eq 0 ]]; then
        candidate="$(/usr/bin/sudo -n -u "#$target_uid" /usr/bin/env -u TMPDIR /usr/bin/getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)"
    else
        candidate="$(/usr/bin/env -u TMPDIR /usr/bin/getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)"
    fi
    if [[ -z "$candidate" || "$candidate" != /* || "$candidate" == *PKInstallSandbox* || ! -d "$candidate" ]]; then
        return 1
    fi
    owner_uid="$(/usr/bin/stat -f %u "$candidate" 2>/dev/null || true)"
    if [[ "$owner_uid" != "$target_uid" ]]; then
        return 1
    fi
    if [[ "$current_uid" -ne 0 && ! -w "$candidate" ]]; then
        return 1
    fi
    printf '%s\n' "$candidate"
}

launch_desktop_app() {
    local current_uid console_uid user_tmpdir="" tmp_owner=""
    if [[ ! -d /Applications/AgenticGuard.app ]]; then
        return 0
    fi
    # Package postinstall already launched the replacement app when the
    # transaction is driven by ./install.sh. Opening it a second time races the
    # Tauri single-instance/restart handoff; when Desktop is already running,
    # let postinstall own that launch and leave it in place.
    if /usr/bin/pgrep -x agenticguard-desktop >/dev/null 2>&1; then
        return 0
    fi
    current_uid="$(/usr/bin/id -u)"
    if [[ "$current_uid" -eq 0 ]]; then
        console_uid="$(/usr/bin/stat -f %u /dev/console 2>/dev/null || true)"
        if [[ -z "$console_uid" || "$console_uid" == "0" ]] ||
            ! /bin/launchctl print "gui/$console_uid" >/dev/null 2>&1; then
            return 0
        fi
        user_tmpdir="$(resolve_user_tmpdir "$console_uid" || true)"
        if [[ -n "$user_tmpdir" ]]; then
            /usr/bin/env TMPDIR="$user_tmpdir" /bin/launchctl asuser "$console_uid" \
                /usr/bin/open -a /Applications/AgenticGuard.app || true
        else
            /usr/bin/env -u TMPDIR /bin/launchctl asuser "$console_uid" \
                /usr/bin/open -a /Applications/AgenticGuard.app || true
        fi
        return 0
    fi

    if ! /bin/launchctl print "gui/$current_uid" >/dev/null 2>&1; then
        return 0
    fi

    if [[ -n "${TMPDIR:-}" ]]; then
        tmp_owner="$(/usr/bin/stat -f %u "$TMPDIR" 2>/dev/null || true)"
        if [[ "$TMPDIR" == *PKInstallSandbox* || ! -d "$TMPDIR" || ! -w "$TMPDIR" || "$tmp_owner" != "$current_uid" ]]; then
            user_tmpdir="$(resolve_user_tmpdir "$current_uid" || true)"
            if [[ -n "$user_tmpdir" ]]; then
                /usr/bin/env TMPDIR="$user_tmpdir" /usr/bin/open -a /Applications/AgenticGuard.app || true
            else
                /usr/bin/env -u TMPDIR /usr/bin/open -a /Applications/AgenticGuard.app || true
            fi
            return 0
        fi
    fi
    /usr/bin/open -a /Applications/AgenticGuard.app || true
}

if [[ -f /usr/local/agenticguard/config/credentials.pending ]]; then
    launch_desktop_app
    echo "AgenticGuard 安装完成；管理平台 CA 与 mTLS 凭据尚未导入"
    echo "请在 Desktop 断开恢复页或“诊断 → CA 与 mTLS 凭据”中完成导入"
    exit 0
fi

launch_desktop_app

health_url="http://127.0.0.1:18080/livez"
healthy=false
for _ in {1..60}; do
    if /usr/bin/curl --noproxy '*' --silent --fail --max-time 2 "$health_url" >/dev/null 2>&1; then
        healthy=true
        break
    fi
    sleep 1
done
if [[ "$healthy" != "true" ]]; then
    echo "安装完成，但 Guard 未通过健康检查: $health_url" >&2
    echo "请检查 /Library/Logs/AgenticGuard 后重新打开 AgenticGuard App" >&2
    exit 1
fi

gateway="unknown"
env_file="/usr/local/agenticguard/config/deployment.env"
if [[ -r "$env_file" ]]; then
    gateway="$(/usr/bin/sed -n 's/^GUARD_GATEWAY=//p' "$env_file" | /usr/bin/head -n 1)"
fi

echo "AgenticGuard 安装完成"
echo "Gateway: ${gateway:-unknown}"
echo "控制台: http://127.0.0.1:18081/"
echo "应用: /Applications/AgenticGuard.app"
echo "完整资产清点: 首次启动后在“系统设置 → 隐私与安全性 → 完全磁盘访问”中启用 AgenticGuard"
echo "后台运行: 关闭主窗口后从菜单栏图标重新打开；菜单栏“退出并停止保护”会完整退出"
echo "卸载: ./uninstall.sh 或双击 AgenticGuard-Uninstaller-*.pkg"
