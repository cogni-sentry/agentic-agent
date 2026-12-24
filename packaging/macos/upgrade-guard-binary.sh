#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SOURCE="${1:-$ROOT_DIR/bin/guard}"
TARGET="/usr/local/agenticguard/bin/guard"
CONTROL="/usr/local/agenticguard/bin/agenticguard-control"
HEALTH_URL="http://127.0.0.1:18080/livez"
BACKUP="/usr/local/agenticguard/bin/guard.previous"
ROLLED_BACK=false

if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
    echo "run this script with sudo" >&2
    exit 1
fi
if [[ ! -x "$SOURCE" || ! -x "$CONTROL" ]]; then
    echo "upgrade requires the new source binary and installed lifecycle controller" >&2
    exit 1
fi

restore_previous() {
    if [[ "$ROLLED_BACK" == "true" || ! -x "$BACKUP" ]]; then
        return
    fi
    ROLLED_BACK=true
    "$CONTROL" quit >/dev/null 2>&1 || true
    /usr/bin/install -o root -g wheel -m 0755 "$BACKUP" "$TARGET"
    "$CONTROL" start >/dev/null 2>&1 || true
}

"$CONTROL" quit
if [[ -x "$TARGET" ]]; then
    /usr/bin/install -o root -g wheel -m 0755 "$TARGET" "$BACKUP"
fi
/usr/bin/install -o root -g wheel -m 0755 "$SOURCE" "$TARGET"

if ! "$CONTROL" start; then
    echo "guard lifecycle start failed; restoring the previous binary" >&2
    restore_previous
    exit 1
fi

ready=false
for _ in $(/usr/bin/seq 1 40); do
    if /usr/bin/curl --noproxy '*' --silent --fail \
        --max-time 1 "$HEALTH_URL" >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 0.25
done
if [[ "$ready" != "true" ]]; then
    echo "guard did not become live after upgrade" >&2
    restore_previous
    exit 1
fi

echo "GUARD_BINARY_UPGRADE_PASS=1"
echo "guard_sha256=$(
    /usr/bin/shasum -a 256 "$TARGET" | /usr/bin/awk '{print $1}'
)"
echo "backup=$BACKUP"
