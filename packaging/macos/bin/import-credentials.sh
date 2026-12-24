#!/bin/bash
set -Eeuo pipefail

CERT_DIR="/usr/local/agenticguard/config/certs"
CA_TARGET="$CERT_DIR/ca.pem"
MTLS_TARGET="$CERT_DIR/mtls.pem"
SYSTEM_KEYCHAIN="/Library/Keychains/System.keychain"
MITM_CA_NAME="AgenticGuard MITM Root CA"
TRANSPORT_CA_NAME="AgenticGuard Transport Root CA"
PENDING_FILE="/usr/local/agenticguard/config/credentials.pending"
NODE_CA_HELPER="/usr/local/agenticguard/bin/node-extra-ca.sh"
ROOT_CA_HELPER="/usr/local/agenticguard/bin/root-ca-trust.sh"
USER_CA_HELPER="/usr/local/agenticguard/bin/user-root-ca-trust.sh"
CA_SOURCE=""
MTLS_SOURCE=""

usage() {
    echo "usage: import-credentials.sh --ca CA_BUNDLE.pem --mtls CLIENT_CERT_AND_KEY.pem" >&2
    exit 64
}

fail() {
    echo "credential import failed: $*" >&2
    exit 1
}

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --ca)
            [[ "$#" -ge 2 ]] || usage
            CA_SOURCE="$2"
            shift 2
            ;;
        --mtls)
            [[ "$#" -ge 2 ]] || usage
            MTLS_SOURCE="$2"
            shift 2
            ;;
        *) usage ;;
    esac
done

# shellcheck source=node-extra-ca.sh
source "$NODE_CA_HELPER"
# shellcheck source=root-ca-trust.sh
source "$ROOT_CA_HELPER"
# shellcheck source=user-root-ca-trust.sh
source "$USER_CA_HELPER"

[[ "$(/usr/bin/id -u)" -eq 0 ]] || fail "root is required"
[[ -n "$CA_SOURCE" && -n "$MTLS_SOURCE" ]] || usage
canonical_path() {
    local value="$1"
    local directory
    local filename
    directory="$(/usr/bin/dirname "$value")"
    filename="$(/usr/bin/basename "$value")"
    printf '%s/%s\n' "$(cd "$directory" && /bin/pwd -P)" "$filename"
}
CA_SOURCE="$(canonical_path "$CA_SOURCE")"
MTLS_SOURCE="$(canonical_path "$MTLS_SOURCE")"
[[ -f "$CA_SOURCE" && -r "$CA_SOURCE" ]] || fail "CA bundle is not readable"
[[ -f "$MTLS_SOURCE" && -r "$MTLS_SOURCE" ]] || fail "mTLS bundle is not readable"
[[ "$(/usr/bin/stat -f %z "$CA_SOURCE")" -le 2097152 ]] || fail "CA bundle exceeds 2 MiB"
[[ "$(/usr/bin/stat -f %z "$MTLS_SOURCE")" -le 2097152 ]] || fail "mTLS bundle exceeds 2 MiB"
/usr/bin/grep -q -- '-----BEGIN CERTIFICATE-----' "$CA_SOURCE" ||
    fail "CA bundle contains no certificate"
if /usr/bin/grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$CA_SOURCE"; then
    fail "CA bundle must not contain a private key"
fi
/usr/bin/grep -q -- '-----BEGIN CERTIFICATE-----' "$MTLS_SOURCE" ||
    fail "mTLS bundle contains no client certificate"
/usr/bin/grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$MTLS_SOURCE" ||
    fail "mTLS bundle contains no client private key"
/usr/bin/openssl crl2pkcs7 -nocrl -certfile "$CA_SOURCE" |
    /usr/bin/openssl pkcs7 -print_certs -noout >/dev/null 2>&1 ||
    fail "CA bundle is not valid PEM"
/usr/bin/openssl x509 -in "$MTLS_SOURCE" -noout >/dev/null 2>&1 ||
    fail "mTLS client certificate is not valid PEM"
/usr/bin/openssl pkey -in "$MTLS_SOURCE" -noout >/dev/null 2>&1 ||
    fail "mTLS client private key is not valid PEM"
/usr/bin/openssl verify -CAfile "$CA_SOURCE" "$MTLS_SOURCE" >/dev/null 2>&1 ||
    fail "mTLS client certificate is not signed by the supplied CA bundle"
CERT_PUBLIC_SHA="$(
    /usr/bin/openssl x509 -in "$MTLS_SOURCE" -pubkey -noout |
        /usr/bin/openssl pkey -pubin -outform DER 2>/dev/null |
        /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}'
)"
KEY_PUBLIC_SHA="$(
    /usr/bin/openssl pkey -in "$MTLS_SOURCE" -pubout -outform DER 2>/dev/null |
        /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}'
)"
[[ "$CERT_PUBLIC_SHA" == "$KEY_PUBLIC_SHA" ]] ||
    fail "mTLS certificate and private key do not match"

/usr/bin/install -d -m 0700 "$CERT_DIR"
ca_tmp="$(/usr/bin/mktemp "$CERT_DIR/.ca.XXXXXX")"
mtls_tmp="$(/usr/bin/mktemp "$CERT_DIR/.mtls.XXXXXX")"
trap 'rm -f "$ca_tmp" "$mtls_tmp"' EXIT HUP INT TERM
/usr/bin/install -m 0644 "$CA_SOURCE" "$ca_tmp"
/usr/bin/install -m 0600 "$MTLS_SOURCE" "$mtls_tmp"
/bin/mv -f "$ca_tmp" "$CA_TARGET"
/bin/mv -f "$mtls_tmp" "$MTLS_TARGET"
/bin/chmod 0600 "$MTLS_TARGET"

split_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-credentials.XXXXXX)"
trap 'rm -rf "$split_dir"; rm -f "$ca_tmp" "$mtls_tmp"' EXIT HUP INT TERM
agenticguard_split_pem_bundle "$CA_TARGET" "$split_dir" ||
    fail "could not split the CA bundle"
mitm_written=false
transport_written=false
for certificate in "$split_dir"/cert-*.pem; do
    [[ -f "$certificate" ]] || continue
    common_names="$(agenticguard_certificate_common_names "$certificate")"
    if [[ $'\n'"$common_names"$'\n' == *$'\n'"$MITM_CA_NAME"$'\n'* ]]; then
        /usr/bin/install -m 0644 "$certificate" "$CERT_DIR/mitm-ca.crt"
        mitm_written=true
    elif [[ $'\n'"$common_names"$'\n' == *$'\n'"$TRANSPORT_CA_NAME"$'\n'* ]]; then
        /usr/bin/install -m 0644 "$certificate" "$CERT_DIR/transport-ca.crt"
        transport_written=true
    fi
done
[[ "$mitm_written" == "true" && "$transport_written" == "true" ]] ||
    fail "CA bundle must contain MITM and Transport root certificates"
/usr/bin/openssl x509 -in "$MTLS_TARGET" -out "$split_dir/guard-client.crt"
/usr/bin/openssl pkey -in "$MTLS_TARGET" -out "$split_dir/guard-client.key"
/usr/bin/install -m 0644 "$split_dir/guard-client.crt" "$CERT_DIR/guard-client.crt"
/usr/bin/install -m 0600 "$split_dir/guard-client.key" "$CERT_DIR/guard-client.key"

if ! agenticguard_install_root_ca \
    "$CERT_DIR/mitm-ca.crt" "$MITM_CA_NAME" "$SYSTEM_KEYCHAIN" true; then
    fail "could not install MITM root CA into System.keychain"
fi
if ! agenticguard_install_root_ca \
    "$CERT_DIR/transport-ca.crt" "$TRANSPORT_CA_NAME" "$SYSTEM_KEYCHAIN" true; then
    fail "could not install Transport root CA into System.keychain"
fi
agenticguard_certificate_present \
    "$CERT_DIR/mitm-ca.crt" "$MITM_CA_NAME" "$SYSTEM_KEYCHAIN" ||
    fail "MITM root CA is missing from System.keychain after import"
agenticguard_certificate_present \
    "$CERT_DIR/transport-ca.crt" "$TRANSPORT_CA_NAME" "$SYSTEM_KEYCHAIN" ||
    fail "Transport root CA is missing from System.keychain after import"

# System-keychain trust is authoritative for desktop applications and browser
# network services. User trust remains best effort because macOS can reject
# trust-domain writes from a root helper that is not attached to the active
# user's authorization session.
if agenticguard_prune_stale_user_product_cas "$CA_TARGET" &&
    agenticguard_install_user_ca_bundle "$CA_TARGET"; then
    :
else
    echo "warning: user-level CA mirror could not be updated; System.keychain trust is active" >&2
fi
agenticguard_install_node_extra_ca "$CA_TARGET"

rm -f "$PENDING_FILE"
trap - EXIT HUP INT TERM
rm -rf "$split_dir"
rm -f "$ca_tmp" "$mtls_tmp"
echo "AGENTICGUARD_CREDENTIALS_IMPORTED"
