#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
PACKAGE_FILE=""
PASSWORD_FILE=""
CA_SOURCE=""
MTLS_SOURCE=""
GATEWAY="${AGENTICGUARD_GATEWAY:-gateway.example:8443}"
GATEWAY_SERVER_NAME="${AGENTICGUARD_GATEWAY_SERVER_NAME:-gateway}"
TERMINAL_ID="${AGENTICGUARD_TERMINAL_ID:-com.agenticguard.macos}"

usage() {
    echo "usage: sudo ./install.sh --package FILE.agcred [--password-file FILE]" >&2
    echo "   or: sudo ./install.sh --ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem" >&2
    echo "          [--gateway HOST:PORT] [--gateway-server-name NAME] [--terminal-id ID]" >&2
    exit 64
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --package) PACKAGE_FILE="${2:-}"; shift 2 ;;
        --password-file) PASSWORD_FILE="${2:-}"; shift 2 ;;
        --ca) CA_SOURCE="${2:-}"; shift 2 ;;
        --mtls) MTLS_SOURCE="${2:-}"; shift 2 ;;
        --gateway) GATEWAY="${2:-}"; shift 2 ;;
        --gateway-server-name) GATEWAY_SERVER_NAME="${2:-}"; shift 2 ;;
        --terminal-id) TERMINAL_ID="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done

[[ "$(/usr/bin/id -u)" -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
if [[ -n "$CA_SOURCE" || -n "$MTLS_SOURCE" ]]; then
    [[ -n "$CA_SOURCE" && -n "$MTLS_SOURCE" ]] ||
        { echo "--ca and --mtls must be supplied together" >&2; exit 64; }
    [[ -z "$PACKAGE_FILE" ]] ||
        { echo "--package cannot be combined with --ca/--mtls" >&2; exit 64; }

    case "$(/usr/bin/uname -m)" in
        arm64) GUARD="$ROOT_DIR/guard-arm64" ;;
        x86_64) GUARD="$ROOT_DIR/guard-amd64" ;;
        *) echo "unsupported macOS architecture" >&2; exit 1 ;;
    esac
    [[ -f "$CA_SOURCE" && -r "$CA_SOURCE" ]] || { echo "CA bundle not readable: $CA_SOURCE" >&2; exit 1; }
    [[ -f "$MTLS_SOURCE" && -r "$MTLS_SOURCE" ]] || { echo "mTLS bundle not readable: $MTLS_SOURCE" >&2; exit 1; }

    "$GUARD" install --system --yes --force \
        --executable "$GUARD" \
        --gateway "$GATEWAY" \
        --gateway-server-name "$GATEWAY_SERVER_NAME" \
        --gateway-ca "$CA_SOURCE" \
        --client-cert "$MTLS_SOURCE" \
        --client-key "$MTLS_SOURCE" \
        --mitm-ca "$CA_SOURCE" \
        --ca-scope system \
        --app-id com.agenticguard.macos \
        --terminal-id "$TERMINAL_ID"

    echo "AgenticGuard terminal installed."
    echo "Local proxy: 127.0.0.1:18080"
    echo "Local console: http://127.0.0.1:18081/"
    exit 0
fi
if [[ -z "$PACKAGE_FILE" ]]; then
    read -r -p "AgenticGuard 加密接入文件路径: " PACKAGE_FILE
fi
[[ -f "$PACKAGE_FILE" ]] || { echo "credential package not found: $PACKAGE_FILE" >&2; exit 1; }

case "$(/usr/bin/uname -m)" in
    arm64) GUARD="$ROOT_DIR/guard-arm64" ;;
    x86_64) GUARD="$ROOT_DIR/guard-amd64" ;;
    *) echo "unsupported macOS architecture" >&2; exit 1 ;;
esac

WORK="$(/usr/bin/mktemp -d /tmp/agenticguard-install.XXXXXX)"
trap '/bin/rm -rf "$WORK"' EXIT HUP INT TERM
if [[ -z "$PASSWORD_FILE" ]]; then
    [[ -r /dev/tty ]] || { echo "an interactive terminal is required for the password" >&2; exit 1; }
    stty_state="$(/bin/stty -g </dev/tty)"
    printf 'AgenticGuard distribution password: ' >/dev/tty
    trap '/bin/stty "$stty_state" </dev/tty 2>/dev/null || true; /bin/rm -rf "$WORK"' EXIT HUP INT TERM
    /bin/stty -echo </dev/tty
    IFS= read -r PASSWORD </dev/tty
    /bin/stty "$stty_state" </dev/tty
    printf '\n' >/dev/tty
    [[ -n "$PASSWORD" ]] || { echo "credential package password is empty" >&2; exit 1; }
    PASSWORD_FILE="$WORK/package-password"
    printf '%s\n' "$PASSWORD" >"$PASSWORD_FILE"
    /bin/chmod 0600 "$PASSWORD_FILE"
    unset PASSWORD
    trap '/bin/rm -rf "$WORK"' EXIT HUP INT TERM
fi
UNPACKED="$WORK/credentials"
"$GUARD" credentials unpack --package "$PACKAGE_FILE" \
    --password-file "$PASSWORD_FILE" --output-dir "$UNPACKED" >/dev/null

terminal_id="$(/usr/bin/sed -n 's/.*"terminal_id": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | /usr/bin/head -1)"
gateway="$(/usr/bin/sed -n 's/.*"gateway_address": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | /usr/bin/head -1)"
server_name="$(/usr/bin/sed -n 's/.*"gateway_server_name": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | /usr/bin/head -1)"

"$GUARD" install --system --yes --force \
    --executable "$GUARD" \
    --gateway "$gateway" \
    --gateway-server-name "$server_name" \
    --gateway-ca "$UNPACKED/transport-ca.crt" \
    --client-cert "$UNPACKED/guard-client.crt" \
    --client-key "$UNPACKED/guard-client.key" \
    --mitm-ca "$UNPACKED/mitm-ca.crt" \
    --ca-scope system \
    --app-id com.agenticguard.macos \
    --terminal-id "${terminal_id:-com.agenticguard.macos}"

echo "AgenticGuard terminal installed."
echo "Local proxy: 127.0.0.1:18080"
echo "Local console: http://127.0.0.1:18081/"
