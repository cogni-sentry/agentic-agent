#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PLATFORM="${PLATFORM:-}"

usage() {
    cat <<'EOF'
Usage: ./scripts/package.sh [--platform linux|windows|macos]

Build a complete AgenticGuard terminal installer. The package contains Guard,
Desktop, the platform-native traffic entry, and lifecycle control. Platform CA
and mTLS credentials are issued separately and can be supplied during
installation or imported from Desktop.

Platform aliases: darwin=macos, win=windows
Environment:
  PLATFORM               Platform selected by the unified command
  AGENTICGUARD_VERSION   Package version; defaults to packaging/macos/VERSION
  AGENTICGUARD_OUTPUT_DIR
                         Installer output directory; defaults to ./dist
  AGENTICGUARD_GATEWAY   Gateway endpoint embedded in install.env
  AGENTICGUARD_ORIGIN_RELAY_ENABLED
                         Enable the legacy origin relay (default: false)
  AGENTICGUARD_ORIGIN_RELAY_ALL_PORTS
                         Relay every TCP port (default: false)
  AGENTICGUARD_CREDENTIAL_PACKAGE
                         Optional Windows .agcred embedded in the setup executable
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --platform)
            [[ $# -ge 2 ]] || {
                echo "--platform requires a value" >&2
                exit 64
            }
            PLATFORM="$2"
            shift 2
            ;;
        --platform=*)
            PLATFORM="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 64
            ;;
    esac
done

normalize_platform() {
    case "$1" in
        1|[Ll][Ii][Nn][Uu][Xx]) echo linux ;;
        2|[Ww][Ii][Nn][Dd][Oo][Ww][Ss]|[Ww][Ii][Nn]) echo windows ;;
        3|[Mm][Aa][Cc][Oo][Ss]|[Mm][Aa][Cc]|[Dd][Aa][Rr][Ww][Ii][Nn]) echo macos ;;
        *) return 1 ;;
    esac
}

if [[ -z "$PLATFORM" ]]; then
    if [[ -t 0 && -t 1 ]]; then
        cat <<'EOF'
请选择要打包的终端平台：
  1) Linux   (self-extracting .run)
  2) Windows (.exe)
  3) macOS   (.pkg)
EOF
        read -r -p "平台 [1-3]: " choice
        PLATFORM="$choice"
    else
        case "$(uname -s)" in
            Linux) PLATFORM=linux ;;
            Darwin) PLATFORM=macos ;;
            MINGW*|MSYS*|CYGWIN*) PLATFORM=windows ;;
            *)
                echo "cannot infer a packaging platform; pass --platform" >&2
                exit 64
                ;;
        esac
    fi
fi

if ! PLATFORM="$(normalize_platform "$PLATFORM")"; then
    echo "unsupported platform: $PLATFORM (expected linux, windows, or macos)" >&2
    exit 64
fi

case "$PLATFORM" in
    linux)
        if [[ "$(uname -s)" != "Linux" ]]; then
            echo "Linux packages must be built on Linux because Desktop is a native Tauri build" >&2
            exit 1
        fi
        exec "$ROOT_DIR/packaging/linux/build-run.sh"
        ;;
    macos)
        if [[ "$(uname -s)" != "Darwin" ]]; then
            echo "macOS packages must be built on macOS because Desktop, signing, and pkgbuild are native" >&2
            exit 1
        fi
        exec "$ROOT_DIR/packaging/macos/build-pkg.sh"
        ;;
    windows)
        if [[ "$(uname -s)" != MINGW* && "$(uname -s)" != MSYS* && "$(uname -s)" != CYGWIN* ]]; then
            echo "Windows packages must be built on Windows because Desktop and NSIS are native" >&2
            exit 1
        fi
        powershell_exe="$(command -v pwsh || command -v powershell || true)"
        if [[ -z "$powershell_exe" ]]; then
            echo "PowerShell 7 (pwsh) or Windows PowerShell is required" >&2
            exit 1
        fi
        windows_script="$ROOT_DIR/packaging/windows/build-installer.ps1"
        if command -v cygpath >/dev/null 2>&1; then
            windows_script="$(cygpath -w "$windows_script")"
        fi
        windows_args=(
            -NoProfile
            -ExecutionPolicy Bypass
            -File "$windows_script"
        )
        add_windows_arg() {
            local name="$1"
            local value="$2"
            if [[ -n "$value" ]]; then
                windows_args+=("-$name" "$value")
            fi
        }
        add_windows_arg Version "${AGENTICGUARD_VERSION:-}"
        add_windows_arg Gateway "${AGENTICGUARD_GATEWAY:-}"
        add_windows_arg GatewayServerName "${AGENTICGUARD_GATEWAY_SERVER_NAME:-}"
        add_windows_arg AppID "${AGENTICGUARD_APP_ID:-}"
        add_windows_arg TeamID "${AGENTICGUARD_TEAM_ID:-}"
        add_windows_arg WinDivertDirectory "${AGENTICGUARD_WINDIVERT_DIR:-}"
        add_windows_arg DesktopExecutable "${AGENTICGUARD_DESKTOP_BINARY:-}"
        add_windows_arg CredentialPackage "${AGENTICGUARD_CREDENTIAL_PACKAGE:-}"
        add_windows_arg NetworkIntercept "${AGENTICGUARD_NETWORK_INTERCEPT:-}"
        add_windows_arg OutputDirectory "${AGENTICGUARD_OUTPUT_DIR:-}"
        add_windows_arg MakeNsisExecutable "${AGENTICGUARD_MAKENSIS:-}"
        exec "$powershell_exe" "${windows_args[@]}"
        ;;
esac
