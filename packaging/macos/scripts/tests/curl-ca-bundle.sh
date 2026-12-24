#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-curl-ca-test.XXXXXX")"
trap '/bin/rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$WORK/product.key" -out "$WORK/product.pem" \
    -days 1 -subj '/O=AgenticGuard Test/CN=AgenticGuard Test Root' \
    >/dev/null 2>&1
cp /etc/ssl/cert.pem "$WORK/cert.pem"

export AGENTICGUARD_CURL_CA_BUNDLE="$WORK/cert.pem"
export AGENTICGUARD_CA_BACKUP_DIR="$WORK/backups"
source "$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh"

before="$(shasum -a 256 "$AGENTICGUARD_CURL_CA_BUNDLE" | awk '{print $1}')"
agenticguard_install_curl_ca_bundle "$WORK/product.pem"
grep -Fxq "$AGENTICGUARD_CA_BEGIN" "$AGENTICGUARD_CURL_CA_BUNDLE"
grep -Fxq "$AGENTICGUARD_CA_END" "$AGENTICGUARD_CURL_CA_BUNDLE"
openssl verify -CAfile "$AGENTICGUARD_CURL_CA_BUNDLE" "$WORK/product.pem" >/dev/null

agenticguard_install_curl_ca_bundle "$WORK/product.pem"
managed_count="$(grep -Fxc "$AGENTICGUARD_CA_BEGIN" "$AGENTICGUARD_CURL_CA_BUNDLE")"
[[ "$managed_count" -eq 1 ]]

agenticguard_remove_curl_ca_bundle
if grep -Fq "$AGENTICGUARD_CA_BEGIN" "$AGENTICGUARD_CURL_CA_BUNDLE"; then
    echo "managed CA section was not removed" >&2
    exit 1
fi
after="$(shasum -a 256 "$AGENTICGUARD_CURL_CA_BUNDLE" | awk '{print $1}')"
[[ "$before" == "$after" ]]

echo CURL_CA_BUNDLE_TEST_OK
