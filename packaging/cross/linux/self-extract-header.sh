#!/bin/sh
set -eu

VERSION='@VERSION@'
ARCH='@ARCH@'
PAYLOAD_SHA256='@PAYLOAD_SHA256@'
MARKER='__AGENTICGUARD_CROSS_ARCHIVE_BELOW__'

if [ "${1:-}" = "--check" ]; then
    set -- --check
fi
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-installer.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM
PAYLOAD="$TMP_DIR/payload.tar.gz"
ARCHIVE_LINE="$(awk -v marker="$MARKER" '$0 == marker { print NR + 1; exit }' "$0")"
[ -n "$ARCHIVE_LINE" ] || { echo "installer payload marker is missing" >&2; exit 1; }
tail -n +"$ARCHIVE_LINE" "$0" >"$PAYLOAD"
ACTUAL_SHA256="$(sha256sum "$PAYLOAD" | awk '{print $1}')"
[ "$ACTUAL_SHA256" = "$PAYLOAD_SHA256" ] || {
    echo "installer payload checksum mismatch" >&2
    exit 1
}
mkdir "$TMP_DIR/root"
tar -xzf "$PAYLOAD" -C "$TMP_DIR/root"
chmod 0755 "$TMP_DIR/root/install.sh" "$TMP_DIR/root/uninstall.sh" "$TMP_DIR/root/guard"
if [ "${1:-}" = "--check" ]; then
    echo "AgenticGuard $VERSION Linux $ARCH installer payload is valid"
    exit 0
fi
if [ "${1:-}" = "--uninstall" ]; then
    shift
    "$TMP_DIR/root/uninstall.sh" "$@"
    status=$?
    exit "$status"
fi
"$TMP_DIR/root/install.sh" "$@"
status=$?
exit "$status"
__AGENTICGUARD_CROSS_ARCHIVE_BELOW__
