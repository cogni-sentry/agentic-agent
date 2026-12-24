#!/bin/sh
set -eu

VERSION='@VERSION@'
ARCH='@ARCH@'
PAYLOAD_SHA256='@PAYLOAD_SHA256@'
MARKER='__AGENTICGUARD_ARCHIVE_BELOW__'

usage() {
    cat <<EOF
AgenticGuard $VERSION Linux self-extracting installer

Usage:
  sudo ./AgenticGuard-$VERSION-linux-$ARCH.run [--yes]
  sudo ./AgenticGuard-$VERSION-linux-$ARCH.run --yes \
       --ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem
  sudo ./AgenticGuard-$VERSION-linux-$ARCH.run --uninstall [--purge]
  ./AgenticGuard-$VERSION-linux-$ARCH.run --check

The installer extracts Guard, Desktop, and lifecycle control. CA
and client certificates are not embedded; provide them with --ca/--mtls or
import them later from AgenticGuard Desktop.
EOF
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    usage
    exit 0
fi

if [ "${1:-}" = "--uninstall" ]; then
    shift
    if [ ! -x /usr/local/agenticguard/uninstall.sh ]; then
        echo "AgenticGuard is not installed" >&2
        exit 1
    fi
    exec /usr/local/agenticguard/uninstall.sh "$@"
fi

echo "[installer] phase=preflight platform=linux authorization=none"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-installer.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM
PAYLOAD="$TMP_DIR/payload.tar.gz"
ARCHIVE_LINE="$(awk -v marker="$MARKER" '$0 == marker { print NR + 1; exit }' "$0")"
if [ -z "$ARCHIVE_LINE" ]; then
    echo "installer payload marker is missing" >&2
    exit 1
fi
tail -n +"$ARCHIVE_LINE" "$0" >"$PAYLOAD"
ACTUAL_SHA256="$(sha256sum "$PAYLOAD" | awk '{print $1}')"
if [ "$ACTUAL_SHA256" != "$PAYLOAD_SHA256" ]; then
    echo "installer payload checksum mismatch" >&2
    echo "expected: $PAYLOAD_SHA256" >&2
    echo "actual:   $ACTUAL_SHA256" >&2
    exit 1
fi
mkdir "$TMP_DIR/root"
tar -xzf "$PAYLOAD" -C "$TMP_DIR/root"
chmod 0755 "$TMP_DIR/root/install.sh" "$TMP_DIR/root/uninstall.sh"

if [ "${1:-}" = "--check" ]; then
    shift
    "$TMP_DIR/root/install.sh" --check "$@"
    exit 0
fi

# Validate the signed package and local prerequisites before asking for the
# privileged password. The mutation phase alone needs Linux root/sudo access.
"$TMP_DIR/root/install.sh" --check "$@" >/dev/null
if [ "$(id -u)" -ne 0 ]; then
    echo "[installer] phase=authorize-install platform=linux mechanism=sudo-root"
    if sudo env AGENTICGUARD_DESKTOP_USER="$(id -un)" "$TMP_DIR/root/install.sh" "$@"; then
        STATUS=0
    else
        STATUS=$?
    fi
else
    echo "[installer] phase=authorize-install platform=linux mechanism=root-session"
    if "$TMP_DIR/root/install.sh" "$@"; then
        STATUS=0
    else
        STATUS=$?
    fi
fi
if [ "$STATUS" -eq 0 ]; then
    echo "[installer] phase=complete platform=linux"
fi
rm -rf "$TMP_DIR"
trap - EXIT HUP INT TERM
exit "$STATUS"
__AGENTICGUARD_ARCHIVE_BELOW__
