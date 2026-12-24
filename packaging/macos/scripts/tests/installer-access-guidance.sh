#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
POSTINSTALL="$ROOT/packaging/macos/scripts/installer/postinstall"

fail() {
    echo "fail: $*" >&2
    exit 1
}

grep -Fq -- \
    'x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles' \
    "$POSTINSTALL" ||
    fail "postinstall does not open the current Full Disk Access settings pane"
if grep -Fq -- 'com.apple.preference.security?Privacy_AllFiles' "$POSTINSTALL"; then
    fail "postinstall still uses the retired macOS settings URL"
fi
grep -Fq -- 'AGENTICGUARD_DEFER_USER_SCAN=1' "$POSTINSTALL" ||
    fail "installer-launched Desktop no longer defers the user-home scan"
grep -Fq -- '--asset-full-scan=false' "$POSTINSTALL" ||
    fail "the installer no longer disables root Guard's user-home scan"

echo "installer-access-guidance: ok"
