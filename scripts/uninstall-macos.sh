#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE_VERSION="${AGENTICGUARD_VERSION:-$(/bin/cat "$ROOT_DIR/packaging/macos/VERSION")}"
UNINSTALLER="${AGENTICGUARD_UNINSTALLER:-$ROOT_DIR/dist/AgenticGuard-Uninstaller-${PACKAGE_VERSION}.pkg}"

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

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "this uninstaller requires macOS" >&2
    exit 1
fi
if [[ ! -f "$UNINSTALLER" ]]; then
    echo "uninstaller package not found: $UNINSTALLER" >&2
    exit 1
fi

run_as_root /usr/sbin/installer -pkg "$UNINSTALLER" -target /

echo "AgenticGuard 已卸载"
