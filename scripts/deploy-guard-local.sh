#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE_BIN="$ROOT_DIR/bin/guard"
INSTALL_DIR="/usr/local/agenticguard/bin"
INSTALL_BIN="$INSTALL_DIR/guard"
INSTALL_GROUP="${AGENTICGUARD_INSTALL_GROUP:-root}"
CONTROL="$INSTALL_DIR/agenticguard-control"
RUNTIME_UNIT="agenticguard-guard-runtime.service"
BACKUP_DIR="$INSTALL_DIR/backups"
STAMP="$(/bin/date +%Y%m%d%H%M%S)"
EXPECTED_SHA256="${AGENTICGUARD_GUARD_SHA256:-}"

if [[ "$(/usr/bin/id -u)" -ne 0 ]]; then
    echo "this deploy script requires root" >&2
    exit 1
fi
if [[ ! -x "$SOURCE_BIN" || ! -x "$CONTROL" ]]; then
    echo "guard binary or lifecycle controller is unavailable" >&2
    exit 1
fi
if [[ -n "$EXPECTED_SHA256" ]]; then
    ACTUAL_SHA256="$(/usr/bin/shasum -a 256 "$SOURCE_BIN" | /usr/bin/awk '{print $1}')"
    if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
        echo "guard binary hash mismatch: $ACTUAL_SHA256" >&2
        exit 1
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$RUNTIME_UNIT" >/dev/null 2>&1 || true
fi
"$CONTROL" quit || true
/bin/mkdir -p "$BACKUP_DIR"
if [[ -f "$INSTALL_BIN" ]]; then
    /bin/cp -p "$INSTALL_BIN" "$BACKUP_DIR/guard-$STAMP"
fi
/usr/bin/install -o root -g "$INSTALL_GROUP" -m 0755 "$SOURCE_BIN" "$INSTALL_BIN"
if command -v systemctl >/dev/null 2>&1 && systemctl cat "$RUNTIME_UNIT" >/dev/null 2>&1; then
    systemctl start "$RUNTIME_UNIT"
elif command -v systemd-run >/dev/null 2>&1; then
    systemd-run --unit="$RUNTIME_UNIT" \
        --property=RemainAfterExit=yes \
        --property=KillMode=control-group \
        "$CONTROL" start
else
    "$CONTROL" start
fi

for _ in {1..30}; do
    if /usr/bin/curl --noproxy '*' -fsS http://127.0.0.1:18080/livez >/dev/null 2>&1; then
        echo "guard deployed: $INSTALL_BIN"
        echo "backup: $BACKUP_DIR/guard-$STAMP"
        /usr/bin/shasum -a 256 "$INSTALL_BIN"
        exit 0
    fi
    /bin/sleep 0.5
done

echo "deployed guard did not become live" >&2
exit 1
