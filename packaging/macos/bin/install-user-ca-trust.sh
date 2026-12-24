#!/bin/bash
set -Eeuo pipefail

CA_BUNDLE="$1"
STATUS_FILE="$2"
USER_HOME="${3:-${HOME:-}}"
ADDED_RECORD_FILE="${4:-}"
LOG_FILE="/var/tmp/agenticguard-user-ca-install.log"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KEYCHAIN="$USER_HOME/Library/Keychains/login.keychain-db"

: >"$LOG_FILE"
chmod 0600 "$LOG_FILE"
exec >>"$LOG_FILE" 2>&1
rm -f "$STATUS_FILE"

finish_failure() {
    code=$?
    printf 'FAILED exit=%d\n' "$code" >"$STATUS_FILE"
    chmod 0644 "$STATUS_FILE"
    exit "$code"
}
trap finish_failure ERR

[[ "$(/usr/bin/id -u)" -ne 0 ]] || {
    echo "user LaunchAgent must not run as root" >&2
    exit 1
}
[[ -r "$CA_BUNDLE" && -d "$(dirname "$KEYCHAIN")" ]] || {
    echo "CA bundle or login keychain is unavailable" >&2
    exit 1
}

# shellcheck source=root-ca-trust.sh
source "$SCRIPT_DIR/root-ca-trust.sh"
# shellcheck source=user-root-ca-trust.sh
source "$SCRIPT_DIR/user-root-ca-trust.sh"

agenticguard_install_root_ca \
    "$CA_BUNDLE" "AgenticGuard MITM Root CA" "$KEYCHAIN" false "$ADDED_RECORD_FILE"
agenticguard_install_root_ca \
    "$CA_BUNDLE" "AgenticGuard Transport Root CA" "$KEYCHAIN" false "$ADDED_RECORD_FILE"
AGENTICGUARD_CONSOLE_UID="$(/usr/bin/id -u)" \
AGENTICGUARD_CONSOLE_HOME="$USER_HOME" \
    agenticguard_prune_stale_user_product_cas "$CA_BUNDLE"
agenticguard_certificate_present \
    "$CA_BUNDLE" "AgenticGuard MITM Root CA" "$KEYCHAIN"
agenticguard_certificate_present \
    "$CA_BUNDLE" "AgenticGuard Transport Root CA" "$KEYCHAIN"

printf 'SUCCESS\n' >"$STATUS_FILE"
chmod 0644 "$STATUS_FILE"
trap - ERR
