#!/bin/sh
set -eu

BASE="/usr/local/agenticguard"
CERT_DIR="$BASE/config/certs"
CA_TARGET="$CERT_DIR/ca.pem"
MTLS_TARGET="$CERT_DIR/mtls.pem"
LOCAL_MITM_DIR="$CERT_DIR/local-mitm"
LOCAL_MITM_CA="$LOCAL_MITM_DIR/local-mitm-ca.crt"
PENDING_FILE="$BASE/config/credentials.pending"
MAX_BYTES=2097152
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

while [ "$#" -gt 0 ]; do
    case "$1" in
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
        *) usage ;;
    esac
done

[ "$(id -u)" -eq 0 ] || fail "root is required"
[ -n "$CA_SOURCE" ] && [ -n "$MTLS_SOURCE" ] || usage
for command in install openssl sha256sum grep awk sed mktemp; do
    command -v "$command" >/dev/null 2>&1 || fail "missing command: $command"
done

CA_SOURCE="$(readlink -f "$CA_SOURCE")"
MTLS_SOURCE="$(readlink -f "$MTLS_SOURCE")"
[ -f "$CA_SOURCE" ] && [ -r "$CA_SOURCE" ] || fail "CA bundle is not readable: $CA_SOURCE"
[ -f "$MTLS_SOURCE" ] && [ -r "$MTLS_SOURCE" ] || fail "mTLS bundle is not readable: $MTLS_SOURCE"
[ "$(wc -c <"$CA_SOURCE")" -le "$MAX_BYTES" ] || fail "CA bundle exceeds 2 MiB"
[ "$(wc -c <"$MTLS_SOURCE")" -le "$MAX_BYTES" ] || fail "mTLS bundle exceeds 2 MiB"

grep -q -- '-----BEGIN CERTIFICATE-----' "$CA_SOURCE" ||
    fail "CA bundle contains no certificate"
if grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$CA_SOURCE"; then
    fail "CA bundle must not contain a private key"
fi
grep -q -- '-----BEGIN CERTIFICATE-----' "$MTLS_SOURCE" ||
    fail "mTLS bundle contains no client certificate"
grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$MTLS_SOURCE" ||
    fail "mTLS bundle contains no client private key"

openssl crl2pkcs7 -nocrl -certfile "$CA_SOURCE" |
    openssl pkcs7 -print_certs -noout >/dev/null 2>&1 ||
    fail "CA bundle is not valid PEM"
openssl x509 -in "$MTLS_SOURCE" -noout >/dev/null 2>&1 ||
    fail "mTLS client certificate is not valid PEM"
openssl pkey -in "$MTLS_SOURCE" -noout >/dev/null 2>&1 ||
    fail "mTLS client private key is not valid PEM"
openssl verify -CAfile "$CA_SOURCE" "$MTLS_SOURCE" >/dev/null 2>&1 ||
    fail "mTLS client certificate is not signed by the supplied CA bundle"

CERT_PUBLIC_SHA="$(
    openssl x509 -in "$MTLS_SOURCE" -pubkey -noout |
        openssl pkey -pubin -outform DER 2>/dev/null |
        sha256sum | awk '{print $1}'
)"
KEY_PUBLIC_SHA="$(
    openssl pkey -in "$MTLS_SOURCE" -pubout -outform DER 2>/dev/null |
        sha256sum | awk '{print $1}'
)"
[ "$CERT_PUBLIC_SHA" = "$KEY_PUBLIC_SHA" ] ||
    fail "mTLS certificate and private key do not match"

install -d -m 0700 "$CERT_DIR"
ca_tmp="$(mktemp "$CERT_DIR/.ca.XXXXXX")"
mtls_tmp="$(mktemp "$CERT_DIR/.mtls.XXXXXX")"
trap 'rm -f "$ca_tmp" "$mtls_tmp"' EXIT HUP INT TERM
install -m 0644 "$CA_SOURCE" "$ca_tmp"
install -m 0600 "$MTLS_SOURCE" "$mtls_tmp"
mv -f "$ca_tmp" "$CA_TARGET"
mv -f "$mtls_tmp" "$MTLS_TARGET"
chmod 0600 "$MTLS_TARGET"

install -d -m 0700 -o root -g root "$LOCAL_MITM_DIR"
"$BASE/bin/guard" local-mitm init \
    --dir "$LOCAL_MITM_DIR" \
    --terminal-id "$(/bin/hostname)" >/dev/null
chmod 0644 "$LOCAL_MITM_CA"
chmod 0600 "$LOCAL_MITM_DIR/local-mitm-ca.key"

TRUST_BUNDLE="$(mktemp "$CERT_DIR/.trust.XXXXXX")"
cat "$LOCAL_MITM_CA" "$CA_TARGET" >"$TRUST_BUNDLE"
trap 'rm -f "$ca_tmp" "$mtls_tmp" "$TRUST_BUNDLE"' EXIT HUP INT TERM

if command -v update-ca-certificates >/dev/null 2>&1; then
    install -d -m 0755 /usr/local/share/ca-certificates
    rm -f /usr/local/share/ca-certificates/agenticguard-mitm-ca.crt
    install -m 0644 "$TRUST_BUNDLE" \
        /usr/local/share/ca-certificates/agenticguard-ca-bundle.crt
    update-ca-certificates
    system_ca_bundle=/etc/ssl/certs/ca-certificates.crt
elif command -v update-ca-trust >/dev/null 2>&1; then
    install -d -m 0755 /etc/pki/ca-trust/source/anchors
    rm -f /etc/pki/ca-trust/source/anchors/agenticguard-mitm-ca.crt
    install -m 0644 "$TRUST_BUNDLE" \
        /etc/pki/ca-trust/source/anchors/agenticguard-ca-bundle.crt
    update-ca-trust
    system_ca_bundle=/etc/pki/tls/certs/ca-bundle.crt
else
    fail "no supported Linux CA trust updater is available"
fi

openssl x509 -in "$LOCAL_MITM_CA" -noout -checkend 0 >/dev/null ||
    fail "local MITM CA is not valid"
trap - EXIT HUP INT TERM
rm -f "$TRUST_BUNDLE"

rm -f "$PENDING_FILE"
rm -f "$ca_tmp" "$mtls_tmp"
echo "AGENTICGUARD_CREDENTIALS_IMPORTED"
echo "ca=$CA_TARGET"
echo "mtls=$MTLS_TARGET"
echo "local_mitm_ca=$LOCAL_MITM_CA"
