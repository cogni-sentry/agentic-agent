#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
LIBRARY="$ROOT_DIR/packaging/macos/scripts/lib/node-extra-ca.sh"
WORK="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/agenticguard-node-ca.XXXXXX")"

cleanup() {
    status=$?
    if [[ -d "$WORK" ]]; then
        /bin/rm -rf "$WORK"
    fi
    exit "$status"
}
trap cleanup EXIT

if [[ "$(/usr/bin/uname -s)" != "Darwin" ]]; then
    echo "node-extra-ca test requires macOS" >&2
    exit 1
fi

TEST_UID="$(/usr/bin/id -u)"
TEST_USER="$(/usr/bin/id -un)"
TEST_HOME="$WORK/home"
ENV_FILE="$WORK/launchd-node-extra-ca"
BOOTSTRAP_LOG="$WORK/bootstrap.log"
mkdir -p "$TEST_HOME/Library/LaunchAgents" "$WORK/certs"

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=Enterprise Test Root" \
    -keyout "$WORK/certs/enterprise.key" \
    -out "$WORK/certs/enterprise.pem" >/dev/null 2>&1
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=AgenticGuard Test Root CA" \
    -keyout "$WORK/certs/mitm.key" \
    -out "$WORK/certs/mitm.pem" >/dev/null 2>&1
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=AgenticGuard Test Transport Root CA" \
    -keyout "$WORK/certs/transport.key" \
    -out "$WORK/certs/transport.pem" >/dev/null 2>&1
cat "$WORK/certs/mitm.pem" "$WORK/certs/transport.pem" \
    >"$WORK/certs/local-and-transport.pem"

export AGENTICGUARD_NODE_CA_BUNDLE="$WORK/config/node-extra-ca.pem"
export AGENTICGUARD_NODE_CA_STATE="$WORK/state/node-extra-ca.env"
# shellcheck source=../lib/node-extra-ca.sh
source "$LIBRARY"

agenticguard_console_user() { printf '%s\n' "$TEST_USER"; }
agenticguard_console_uid() { printf '%s\n' "$TEST_UID"; }
agenticguard_user_home() { printf '%s\n' "$TEST_HOME"; }
agenticguard_read_launchctl_env() {
    if [[ -f "$ENV_FILE" ]]; then
        /bin/cat "$ENV_FILE"
    fi
}
agenticguard_set_launchctl_env() { printf '%s' "$3" >"$ENV_FILE"; }
agenticguard_unset_launchctl_env() { /bin/rm -f "$ENV_FILE"; }
agenticguard_bootout_user_agent() { :; }
agenticguard_bootstrap_user_agent() {
    printf '%s\n%s\n' "$1" "$2" >"$BOOTSTRAP_LOG"
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

certificate_count() {
    /usr/bin/grep -c -- '-----BEGIN CERTIFICATE-----' "$1"
}

printf '%s' "$WORK/certs/enterprise.pem" >"$ENV_FILE"

agenticguard_install_node_extra_ca "$WORK/certs/mitm.pem"

[[ "$(certificate_count "$AGENTICGUARD_NODE_CA_BUNDLE")" == "2" ]] ||
    fail "managed bundle must contain the existing CA and the MITM CA"
/usr/bin/openssl verify -CAfile "$AGENTICGUARD_NODE_CA_BUNDLE" \
    "$WORK/certs/enterprise.pem" >/dev/null ||
    fail "managed bundle does not trust the existing CA"
/usr/bin/openssl verify -CAfile "$AGENTICGUARD_NODE_CA_BUNDLE" \
    "$WORK/certs/mitm.pem" >/dev/null ||
    fail "managed bundle does not trust the MITM CA"
[[ "$(/bin/cat "$ENV_FILE")" == "$AGENTICGUARD_NODE_CA_BUNDLE" ]] ||
    fail "current session was not pointed at the managed bundle"

# Installing a clean local-MITM and transport bundle must preserve every
# required certificate even when an older shared MITM root is already present.
agenticguard_install_node_extra_ca "$WORK/certs/local-and-transport.pem"
[[ "$(certificate_count "$AGENTICGUARD_NODE_CA_BUNDLE")" == "3" ]] ||
    fail "multi-certificate local/transport bundle was not merged completely"
/usr/bin/openssl verify -CAfile "$AGENTICGUARD_NODE_CA_BUNDLE" \
    "$WORK/certs/transport.pem" >/dev/null ||
    fail "managed bundle omitted the transport CA"

# shellcheck disable=SC1090
source "$AGENTICGUARD_NODE_CA_STATE"
[[ "$NODE_EXTRA_CA_CERTS_ORIGINAL" == "$WORK/certs/enterprise.pem" ]] ||
    fail "install did not preserve the original CA path"
[[ "$NODE_EXTRA_CA_CERTS_MANAGED" == "$AGENTICGUARD_NODE_CA_BUNDLE" ]] ||
    fail "install state does not record the managed bundle"
[[ "$NODE_EXTRA_CA_CERTS_UID" == "$TEST_UID" ]] ||
    fail "install state does not record the desktop session UID"

PLIST="$TEST_HOME/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist"
[[ -f "$PLIST" ]] || fail "per-user LaunchAgent was not written"
/usr/bin/plutil -lint "$PLIST" >/dev/null || fail "per-user LaunchAgent is not a valid plist"
/usr/bin/grep -Fq "$AGENTICGUARD_NODE_CA_BUNDLE" "$PLIST" ||
    fail "per-user LaunchAgent does not point at the managed bundle"
/usr/bin/grep -Fq "$PLIST" "$BOOTSTRAP_LOG" ||
    fail "per-user LaunchAgent was not bootstrapped"

# Re-running the installer must merge the same sources instead of growing the
# bundle or overwriting the remembered original value.
agenticguard_install_node_extra_ca "$WORK/certs/mitm.pem"
[[ "$(certificate_count "$AGENTICGUARD_NODE_CA_BUNDLE")" == "3" ]] ||
    fail "reinstall changed the merged bundle contents"
# shellcheck disable=SC1090
source "$AGENTICGUARD_NODE_CA_STATE"
[[ "$NODE_EXTRA_CA_CERTS_ORIGINAL" == "$WORK/certs/enterprise.pem" ]] ||
    fail "reinstall replaced the original CA path"

agenticguard_uninstall_node_extra_ca
[[ "$(/bin/cat "$ENV_FILE")" == "$WORK/certs/enterprise.pem" ]] ||
    fail "uninstall did not restore the original CA path"
[[ ! -f "$PLIST" ]] || fail "uninstall left the per-user LaunchAgent behind"
[[ ! -f "$AGENTICGUARD_NODE_CA_STATE" ]] || fail "uninstall left the CA state behind"

# Without a pre-existing value, uninstall must clear rather than fabricate one.
/bin/rm -f "$ENV_FILE" "$AGENTICGUARD_NODE_CA_STATE"
agenticguard_install_node_extra_ca "$WORK/certs/mitm.pem"
agenticguard_uninstall_node_extra_ca
[[ ! -f "$ENV_FILE" ]] || fail "uninstall did not clear NODE_EXTRA_CA_CERTS"

# A legacy upgrade may drop the state file while the previous managed bundle
# still contains enterprise roots. The merge must retain them.
/bin/rm -f "$ENV_FILE" "$AGENTICGUARD_NODE_CA_STATE"
agenticguard_install_node_extra_ca "$WORK/certs/mitm.pem"
/bin/rm -f "$AGENTICGUARD_NODE_CA_STATE"
agenticguard_install_node_extra_ca "$WORK/certs/enterprise.pem"
[[ "$(certificate_count "$AGENTICGUARD_NODE_CA_BUNDLE")" == "3" ]] ||
    fail "reinstall without state dropped an existing CA"
/usr/bin/openssl verify -CAfile "$AGENTICGUARD_NODE_CA_BUNDLE" \
    "$WORK/certs/enterprise.pem" >/dev/null ||
    fail "reinstall without state no longer trusts the existing CA"
/usr/bin/openssl verify -CAfile "$AGENTICGUARD_NODE_CA_BUNDLE" \
    "$WORK/certs/mitm.pem" >/dev/null ||
    fail "reinstall without state no longer trusts the MITM CA"

# A malformed CA must fail cleanly without replacing the working bundle.
bundle_before="$(/bin/cat "$AGENTICGUARD_NODE_CA_BUNDLE")"
printf 'not a certificate\n' >"$WORK/certs/invalid.pem"
if agenticguard_install_node_extra_ca "$WORK/certs/invalid.pem" 2>/dev/null; then
    fail "invalid MITM CA was accepted"
fi
[[ "$(/bin/cat "$AGENTICGUARD_NODE_CA_BUNDLE")" == "$bundle_before" ]] ||
    fail "invalid MITM CA replaced the working bundle"

# A value that changed after installation must not be overwritten.
printf 'override-before-uninstall' >"$ENV_FILE"
agenticguard_uninstall_node_extra_ca
[[ "$(/bin/cat "$ENV_FILE")" == "override-before-uninstall" ]] ||
    fail "uninstall overwrote an administrator override"

echo "node-extra-ca install/uninstall tests passed"
