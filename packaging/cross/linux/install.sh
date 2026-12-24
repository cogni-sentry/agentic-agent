#!/bin/sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PACKAGE_FILE=""
PASSWORD_FILE=""
CA_SOURCE=""
MTLS_SOURCE=""
GATEWAY="${AGENTICGUARD_GATEWAY:-gateway.example:8443}"
GATEWAY_SERVER_NAME="${AGENTICGUARD_GATEWAY_SERVER_NAME:-gateway}"
TERMINAL_ID="${AGENTICGUARD_TERMINAL_ID:-com.agenticguard.linux}"

usage() {
    echo "usage: sudo ./install.sh --package FILE.agcred [--password-file FILE]" >&2
    echo "   or: sudo ./install.sh --ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem" >&2
    echo "          [--gateway HOST:PORT] [--gateway-server-name NAME] [--terminal-id ID]" >&2
    exit 64
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --package)
            [ "$#" -ge 2 ] || usage
            PACKAGE_FILE="$2"
            shift 2
            ;;
        --password-file)
            [ "$#" -ge 2 ] || usage
            PASSWORD_FILE="$2"
            shift 2
            ;;
        --ca)
            [ "$#" -ge 2 ] || usage
            CA_SOURCE="$2"
            shift 2
            ;;
        --mtls)
            [ "$#" -ge 2 ] || usage
            MTLS_SOURCE="$2"
            shift 2
            ;;
        --gateway)
            [ "$#" -ge 2 ] || usage
            GATEWAY="$2"
            shift 2
            ;;
        --gateway-server-name)
            [ "$#" -ge 2 ] || usage
            GATEWAY_SERVER_NAME="$2"
            shift 2
            ;;
        --terminal-id)
            [ "$#" -ge 2 ] || usage
            TERMINAL_ID="$2"
            shift 2
            ;;
        *) usage ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
if [ -n "$CA_SOURCE" ] || [ -n "$MTLS_SOURCE" ]; then
    [ -n "$CA_SOURCE" ] && [ -n "$MTLS_SOURCE" ] ||
        { echo "--ca and --mtls must be supplied together" >&2; exit 64; }
    [ -n "$PACKAGE_FILE" ] &&
        { echo "--package cannot be combined with --ca/--mtls" >&2; exit 64; }
    CA_SOURCE="$(readlink -f "$CA_SOURCE")"
    MTLS_SOURCE="$(readlink -f "$MTLS_SOURCE")"
    [ -f "$CA_SOURCE" ] && [ -r "$CA_SOURCE" ] ||
        { echo "CA bundle not readable: $CA_SOURCE" >&2; exit 1; }
    [ -f "$MTLS_SOURCE" ] && [ -r "$MTLS_SOURCE" ] ||
        { echo "mTLS bundle not readable: $MTLS_SOURCE" >&2; exit 1; }

    "$ROOT_DIR/guard" install \
        --executable "$ROOT_DIR/guard" \
        --gateway "$GATEWAY" \
        --gateway-server-name "$GATEWAY_SERVER_NAME" \
        --gateway-ca "$CA_SOURCE" \
        --client-cert "$MTLS_SOURCE" \
        --client-key "$MTLS_SOURCE" \
        --app-id com.agenticguard.linux \
        --terminal-id "$TERMINAL_ID" \
        --network-intercept-mode auto \
        --network-intercept-cgroup /sys/fs/cgroup \
        --pass-through-tcp-ports 22,3389

    echo "AgenticGuard terminal installed."
    echo "Local proxy: 127.0.0.1:18080"
    echo "Local console: http://127.0.0.1:18081/"
    exit 0
fi
if [ -z "$PACKAGE_FILE" ]; then
    printf 'AgenticGuard 加密接入文件路径: ' >&2
    IFS= read -r PACKAGE_FILE
fi
[ -f "$PACKAGE_FILE" ] || { echo "credential package not found: $PACKAGE_FILE" >&2; exit 1; }

WORK="$(mktemp -d /tmp/agenticguard-install.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
if [ -z "$PASSWORD_FILE" ]; then
    [ -r /dev/tty ] || { echo "an interactive terminal is required for the password" >&2; exit 1; }
    stty_state="$(stty -g </dev/tty)"
    printf 'AgenticGuard distribution password: ' >/dev/tty
    trap 'stty "$stty_state" </dev/tty 2>/dev/null || true; rm -rf "$WORK"' EXIT HUP INT TERM
    stty -echo </dev/tty
    IFS= read -r PASSWORD </dev/tty
    stty "$stty_state" </dev/tty
    printf '\n' >/dev/tty
    [ -n "$PASSWORD" ] || { echo "credential package password is empty" >&2; exit 1; }
    PASSWORD_FILE="$WORK/package-password"
    printf '%s\n' "$PASSWORD" >"$PASSWORD_FILE"
    chmod 0600 "$PASSWORD_FILE"
    unset PASSWORD
    trap 'rm -rf "$WORK"' EXIT HUP INT TERM
fi
UNPACKED="$WORK/credentials"
"$ROOT_DIR/guard" credentials unpack --package "$PACKAGE_FILE" \
    --password-file "$PASSWORD_FILE" --output-dir "$UNPACKED" >/dev/null

terminal_id="$(sed -n 's/.*"terminal_id": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | head -1)"
gateway="$(sed -n 's/.*"gateway_address": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | head -1)"
server_name="$(sed -n 's/.*"gateway_server_name": "\([^"]*\)".*/\1/p' "$UNPACKED/manifest.json" | head -1)"
[ -n "$gateway" ] && [ -n "$server_name" ] || {
    echo "credential manifest is incomplete" >&2
    exit 1
}

"$ROOT_DIR/guard" install \
    --executable "$ROOT_DIR/guard" \
    --gateway "$gateway" \
    --gateway-server-name "$server_name" \
    --gateway-ca "$UNPACKED/transport-ca.crt" \
    --client-cert "$UNPACKED/guard-client.crt" \
    --client-key "$UNPACKED/guard-client.key" \
    --app-id com.agenticguard.linux \
    --terminal-id "${terminal_id:-com.agenticguard.linux}" \
    --network-intercept-mode auto \
    --network-intercept-cgroup /sys/fs/cgroup \
    --pass-through-tcp-ports 22,3389

echo "AgenticGuard terminal installed."
echo "Local proxy: 127.0.0.1:18080"
echo "Local console: http://127.0.0.1:18081/"
