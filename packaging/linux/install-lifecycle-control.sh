#!/bin/sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
CONTROL="/usr/local/agenticguard/bin/agenticguard-control"
CONTROL_SOURCE="${AGENTICGUARD_CONTROL_SOURCE:-$ROOT_DIR/packaging/linux/agenticguard-control}"
SUDOERS_FILE="/etc/sudoers.d/agenticguard"
TARGET_USER="${AGENTICGUARD_DESKTOP_USER:-${SUDO_USER:-${USER:-}}}"

if [ "$(id -u)" -ne 0 ]; then
    echo "run this installer as root"
    exit 1
fi
if [ ! -x /usr/local/agenticguard/bin/guard ] ||
    [ ! -r /usr/local/agenticguard/config/install.env ]; then
    echo "install the Guard payload and install.env before the lifecycle controller"
    exit 1
fi

case "$TARGET_USER" in
    ''|root)
        echo "AgenticGuard system CA installed; desktop lifecycle permissions will be configured on first user launch setup"
        exit 0
        ;;
    *[!A-Za-z0-9._-]*)
        echo "cannot determine a valid desktop user"
        exit 1
        ;;
esac

install -d -m 0755 /usr/local/agenticguard/bin
if [ "$CONTROL_SOURCE" != "$CONTROL" ]; then
    install -m 0755 "$CONTROL_SOURCE" "$CONTROL"
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
printf '%s ALL=(root) NOPASSWD: %s start, %s stop, %s status, %s configure --gateway *, %s import-credentials --ca * --mtls *\n' \
    "$TARGET_USER" "$CONTROL" "$CONTROL" "$CONTROL" "$CONTROL" "$CONTROL" >"$tmp"
chmod 0440 "$tmp"
visudo -cf "$tmp" >/dev/null
install -m 0440 -o root -g root "$tmp" "$SUDOERS_FILE"

echo "AgenticGuard lifecycle controller installed for $TARGET_USER"
