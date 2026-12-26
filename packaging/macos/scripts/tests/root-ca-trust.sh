#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
LIBRARY="$ROOT_DIR/packaging/macos/scripts/lib/root-ca-trust.sh"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "root CA trust test requires macOS" >&2
    exit 0
fi

fail() {
    echo "$1" >&2
    exit 1
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-root-ca-test.XXXXXX")"
KEYCHAIN="$WORK/test.keychain-db"
trap 'security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
FAKE_TRUST_STATE="$WORK/fake-trust-state"
FAKE_TRUST_LOG="$WORK/fake-trust-add.log"
export FAKE_TRUST_STATE FAKE_TRUST_LOG

security create-keychain -p test-password "$KEYCHAIN"
security unlock-keychain -p test-password "$KEYCHAIN"

TEST_SECURITY="$WORK/security"
cat >"$TEST_SECURITY" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "add-trusted-cert" ]]; then
    keychain=""
    cert=""
    while [[ "\$#" -gt 0 ]]; do
        case "\$1" in
            -k) keychain="\${2:-}"; shift 2 ;;
            -r|-p) shift 2 ;;
            -d) shift ;;
            -*) shift ;;
            *) cert="\$1"; shift ;;
        esac
    done
    [[ -n "\$keychain" && -f "\$cert" ]] || exit 2
    /usr/bin/security import "\$cert" -k "\$keychain" -T /usr/bin/security
    fingerprint="\$(/usr/bin/openssl x509 -in "\$cert" -noout -fingerprint -sha256 |
        /usr/bin/sed -n 's/^[^=]*=//p' | /usr/bin/tr -d ':' |
        /usr/bin/tr '[:lower:]' '[:upper:]')"
    printf '%s\n' "\$fingerprint" >>"$FAKE_TRUST_STATE"
    printf '%s\n' "\$fingerprint" >>"$FAKE_TRUST_LOG"
    exit 0
fi
if [[ "\${1:-}" == "verify-cert" ]]; then
    cert="\${3:-}"
    [[ -n "\$cert" && -f "\$cert" ]] || exit 1
    fingerprint="\$(/usr/bin/openssl x509 -in "\$cert" -noout -fingerprint -sha256 |
        /usr/bin/sed -n 's/^[^=]*=//p' | /usr/bin/tr -d ':' |
        /usr/bin/tr '[:lower:]' '[:upper:]')"
    /usr/bin/grep -Fxq "\$fingerprint" "$FAKE_TRUST_STATE" 2>/dev/null
    exit \$?
fi
exec /usr/bin/security "\$@"
EOF
chmod 0755 "$TEST_SECURITY"
AGENTICGUARD_SECURITY_BIN="$TEST_SECURITY"
export AGENTICGUARD_SECURITY_BIN

make_ca() {
    local certificate="$1"
    local key="$2"
    local common_name="${3:-AgenticGuard Test Root CA}"
    openssl req -x509 \
        -newkey rsa:2048 \
        -nodes -keyout "$key" -out "$certificate" -days 1 \
        -subj "/O=AgenticGuard/CN=$common_name" >/dev/null 2>&1
}

FIRST_CA="$WORK/first-ca.crt"
SECOND_CA="$WORK/second-ca.crt"
make_ca "$FIRST_CA" "$WORK/first-ca.key"
make_ca "$SECOND_CA" "$WORK/second-ca.key"

# shellcheck source=../lib/root-ca-trust.sh
source "$LIBRARY"

CA_NAME="AgenticGuard Test Root CA"
agenticguard_certificate_present "$FIRST_CA" "$CA_NAME" "$KEYCHAIN" &&
    fail "test CA unexpectedly existed before installation"

agenticguard_install_root_ca "$FIRST_CA" "$CA_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$FIRST_CA" "$CA_NAME" "$KEYCHAIN" ||
    fail "installed CA fingerprint was not found"
"$TEST_SECURITY" verify-cert -c "$FIRST_CA" -p ssl -k "$KEYCHAIN" -L >/dev/null

# A completed install must be idempotent, but an existing certificate without
# trust settings (the residue of an interrupted package authorization) must be
# repaired rather than treated as a successful install merely because its
# fingerprint is in the keychain.
FIRST_FINGERPRINT="$(agenticguard_certificate_sha256 "$FIRST_CA")"
BEFORE_REPAIR_ADDS="$(wc -l <"$FAKE_TRUST_LOG" | tr -d ' ')"
agenticguard_install_root_ca "$FIRST_CA" "$CA_NAME" "$KEYCHAIN" ||
    fail "trusted CA reinstall failed"
AFTER_IDEMPOTENT_ADDS="$(wc -l <"$FAKE_TRUST_LOG" | tr -d ' ')"
[[ "$AFTER_IDEMPOTENT_ADDS" == "$BEFORE_REPAIR_ADDS" ]] ||
    fail "trusted CA reinstall unnecessarily rewrote trust settings"
/usr/bin/grep -Fvx "$FIRST_FINGERPRINT" "$FAKE_TRUST_STATE" >"$FAKE_TRUST_STATE.tmp" || true
/bin/mv "$FAKE_TRUST_STATE.tmp" "$FAKE_TRUST_STATE"
agenticguard_install_root_ca "$FIRST_CA" "$CA_NAME" "$KEYCHAIN" ||
    fail "existing CA with missing trust settings was not repaired"
AFTER_REPAIR_ADDS="$(wc -l <"$FAKE_TRUST_LOG" | tr -d ' ')"
[[ "$AFTER_REPAIR_ADDS" -gt "$AFTER_IDEMPOTENT_ADDS" ]] ||
    fail "missing trust settings did not re-run add-trusted-cert"
"$TEST_SECURITY" verify-cert -c "$FIRST_CA" -p ssl -k "$KEYCHAIN" -L >/dev/null ||
    fail "repaired CA did not verify as a trusted root"

# A different certificate with the same product name must not satisfy the
# fingerprint check or cause the exact certificate to be removed incorrectly.
agenticguard_certificate_present "$SECOND_CA" "$CA_NAME" "$KEYCHAIN" &&
    fail "same-name certificate bypassed fingerprint verification"
agenticguard_install_root_ca "$SECOND_CA" "$CA_NAME" "$KEYCHAIN"

# Unified CA bundles must match the certificate by fingerprint and subject
# name rather than inspecting only the first certificate in the file.
BUNDLED_MITM="$WORK/bundled-mitm.crt"
BUNDLED_TRANSPORT="$WORK/bundled-transport.crt"
make_ca "$BUNDLED_MITM" "$WORK/bundled-mitm.key" "AgenticGuard MITM Root CA"
make_ca "$BUNDLED_TRANSPORT" "$WORK/bundled-transport.key" "AgenticGuard Transport Root CA"
agenticguard_install_root_ca "$BUNDLED_MITM" "AgenticGuard MITM Root CA" "$KEYCHAIN"
agenticguard_install_root_ca "$BUNDLED_TRANSPORT" "AgenticGuard Transport Root CA" "$KEYCHAIN"
cat "$BUNDLED_MITM" "$BUNDLED_TRANSPORT" >"$WORK/ca-bundle.pem"
agenticguard_certificate_present \
    "$WORK/ca-bundle.pem" "AgenticGuard MITM Root CA" "$KEYCHAIN" ||
    fail "MITM certificate in a CA bundle was not found"
agenticguard_certificate_present \
    "$WORK/ca-bundle.pem" "AgenticGuard Transport Root CA" "$KEYCHAIN" ||
    fail "secondary certificate in a CA bundle was not found"
agenticguard_certificate_present \
    "$BUNDLED_MITM" "AgenticGuard Transport Root CA" "$KEYCHAIN" &&
    fail "certificate presence check ignored the requested subject name"

agenticguard_remove_root_ca "$FIRST_CA" "$CA_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$FIRST_CA" "$CA_NAME" "$KEYCHAIN" &&
    fail "exact CA fingerprint was not removed"
agenticguard_certificate_present "$SECOND_CA" "$CA_NAME" "$KEYCHAIN" ||
    fail "removing one certificate removed a different same-name CA"

agenticguard_remove_named_root_cas "$CA_NAME" "$KEYCHAIN"
certificates="$(agenticguard_named_certificates "$CA_NAME" "$KEYCHAIN")"
[[ -z "${certificates//[[:space:]]/}" ]] ||
    fail "uninstall cleanup left named product CAs behind"

# Upgrade cleanup must remove legacy/per-terminal product CAs while preserving
# the exact current root(s), including a newly installed local MITM CA.
CURRENT_PRODUCT_CA="$WORK/current-product-ca.crt"
LEGACY_LOCAL_CA="$WORK/legacy-local-ca.crt"
make_ca "$CURRENT_PRODUCT_CA" "$WORK/current-product-ca.key" \
    "AgenticGuard MITM Root CA"
make_ca "$LEGACY_LOCAL_CA" "$WORK/legacy-local-ca.key" \
    "AgenticGuard Local MITM CA legacy-terminal"
agenticguard_install_root_ca \
    "$CURRENT_PRODUCT_CA" "AgenticGuard MITM Root CA" "$KEYCHAIN"
agenticguard_install_root_ca \
    "$LEGACY_LOCAL_CA" "AgenticGuard Local MITM CA legacy-terminal" "$KEYCHAIN"
agenticguard_prune_stale_named_root_cas \
    "AgenticGuard" "$KEYCHAIN" "$CURRENT_PRODUCT_CA" ||
    fail "failed to prune stale product CAs"
agenticguard_certificate_present \
    "$CURRENT_PRODUCT_CA" "AgenticGuard MITM Root CA" "$KEYCHAIN" ||
    fail "pruning removed the current product CA"
agenticguard_certificate_present \
    "$LEGACY_LOCAL_CA" "AgenticGuard Local MITM CA legacy-terminal" "$KEYCHAIN" &&
    fail "pruning left the legacy per-terminal product CA behind"

# Multi-certificate ca.pem bundles (both MITM+Transport and Transport+MITM
# orders) must match, extract, install, and remove only the named CA.
MITM_NAME="AgenticGuard MITM Root CA"
TRANSPORT_NAME="AgenticGuard Transport Root CA"
MITM_CA="$WORK/mitm-ca.crt"
TRANSPORT_CA="$WORK/transport-ca.crt"
make_ca "$MITM_CA" "$WORK/mitm-ca.key" "$MITM_NAME"
make_ca "$TRANSPORT_CA" "$WORK/transport-ca.key" "$TRANSPORT_NAME"

BUNDLE_MITM_FIRST="$WORK/ca-mitm-first.pem"
BUNDLE_TRANSPORT_FIRST="$WORK/ca-transport-first.pem"
cat "$MITM_CA" "$TRANSPORT_CA" >"$BUNDLE_MITM_FIRST"
cat "$TRANSPORT_CA" "$MITM_CA" >"$BUNDLE_TRANSPORT_FIRST"

MITM_SHA256="$(agenticguard_certificate_sha256 "$MITM_CA")"
TRANSPORT_SHA256="$(agenticguard_certificate_sha256 "$TRANSPORT_CA")"

for bundle in "$BUNDLE_MITM_FIRST" "$BUNDLE_TRANSPORT_FIRST"; do
    extracted_mitm="$WORK/extracted-mitm.pem"
    extracted_transport="$WORK/extracted-transport.pem"
    agenticguard_extract_certificate "$bundle" "$MITM_NAME" "$extracted_mitm" ||
        fail "failed to extract MITM CA from bundle $bundle"
    agenticguard_extract_certificate "$bundle" "$TRANSPORT_NAME" "$extracted_transport" ||
        fail "failed to extract Transport CA from bundle $bundle"
    [[ "$(agenticguard_certificate_sha256 "$extracted_mitm")" == "$MITM_SHA256" ]] ||
        fail "extracted MITM CA fingerprint mismatch for $bundle"
    [[ "$(agenticguard_certificate_sha256 "$extracted_transport")" == "$TRANSPORT_SHA256" ]] ||
        fail "extracted Transport CA fingerprint mismatch for $bundle"
    agenticguard_extract_certificate "$bundle" "AgenticGuard Missing Root CA" "$WORK/missing.pem" &&
        fail "unknown CA name unexpectedly matched inside multi-cert bundle $bundle"
done

agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "Transport CA unexpectedly existed in keychain before installation"

# Install only MITM CA first: Transport CA must still report absent even though
# MITM CA is the first certificate in ca-mitm-first.pem.
agenticguard_install_root_ca "$BUNDLE_MITM_FIRST" "$MITM_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$MITM_NAME" "$KEYCHAIN" ||
    fail "MITM CA was not detected via MITM-first bundle"
agenticguard_certificate_present "$BUNDLE_TRANSPORT_FIRST" "$MITM_NAME" "$KEYCHAIN" ||
    fail "MITM CA was not detected via Transport-first bundle"
agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "MITM CA satisfied Transport CA presence check"

# Install Transport CA from the combined bundle (MITM first), then verify both
# CAs are detected regardless of bundle ordering (reinstall/upgrade path).
agenticguard_install_root_ca "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "Transport CA was not detected via MITM-first bundle after install"
agenticguard_certificate_present "$BUNDLE_TRANSPORT_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "Transport CA was not detected via Transport-first bundle after install"
"$TEST_SECURITY" verify-cert -c "$TRANSPORT_CA" -p ssl -k "$KEYCHAIN" -L >/dev/null

# CRLF bundle without trailing newline must also parse and match cleanly.
BUNDLE_CRLF="$WORK/ca-crlf.pem"
awk '{printf "%s\r\n", $0}' "$BUNDLE_MITM_FIRST" | sed '$ s/\r$//' >"$BUNDLE_CRLF"
agenticguard_certificate_present "$BUNDLE_CRLF" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "Transport CA was not detected via CRLF bundle"

# Removing Transport CA via the combined bundle must leave MITM CA intact.
agenticguard_remove_root_ca "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "Transport CA remained after bundle-based removal"
agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$MITM_NAME" "$KEYCHAIN" ||
    fail "removing Transport CA from bundle unexpectedly removed MITM CA"

# Single-certificate files must still enforce CN matching when a target name is
# given (preventing MITM-only or Transport-only ca.pem from crossing roles).
agenticguard_extract_certificate "$MITM_CA" "$TRANSPORT_NAME" "$WORK/wrong-single.pem" &&
    fail "single MITM CA unexpectedly matched Transport CA name on extract"
set +e
agenticguard_certificate_present "$MITM_CA" "$TRANSPORT_NAME" "$KEYCHAIN"
wrong_single_status=$?
set -e
[[ "$wrong_single_status" -eq 2 ]] ||
    fail "expected exit code 2 for single-cert wrong CN check, got $wrong_single_status"
agenticguard_install_root_ca "$MITM_CA" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "single MITM CA was unexpectedly installed under Transport CA name"

# Truncated / nested BEGIN, stray END, and corrupted PEM payloads must fail closed.
TRUNCATED_BUNDLE="$WORK/ca-truncated.pem"
{
    head -n 3 "$MITM_CA"
    cat "$TRANSPORT_CA"
} >"$TRUNCATED_BUNDLE"
agenticguard_extract_certificate "$TRUNCATED_BUNDLE" "$TRANSPORT_NAME" "$WORK/trunc.pem" &&
    fail "truncated nested BEGIN bundle unexpectedly parsed"

STRAY_END_BUNDLE="$WORK/ca-stray-end.pem"
{
    printf '%s\n' '-----END CERTIFICATE-----'
    cat "$TRANSPORT_CA"
} >"$STRAY_END_BUNDLE"
agenticguard_extract_certificate "$STRAY_END_BUNDLE" "$TRANSPORT_NAME" "$WORK/stray.pem" &&
    fail "stray END CERTIFICATE bundle unexpectedly parsed"

CORRUPT_BUNDLE="$WORK/ca-corrupt.pem"
cat >"$CORRUPT_BUNDLE" <<'EOF'
-----BEGIN CERTIFICATE-----
NOT_VALID_BASE64_CERT_DATA
-----END CERTIFICATE-----
EOF
cat "$TRANSPORT_CA" >>"$CORRUPT_BUNDLE"
agenticguard_extract_certificate "$CORRUPT_BUNDLE" "$TRANSPORT_NAME" "$WORK/corrupt.pem" &&
    fail "corrupt PEM certificate block unexpectedly passed split validation"

# Stale non-existent TMPDIR (like deleted PKInstallSandbox) must fall back cleanly.
TMPDIR="$WORK/deleted-pksandbox-dir" \
    agenticguard_extract_certificate "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$WORK/stale-tmpdir.pem" ||
    fail "extract failed when TMPDIR pointed to a deleted directory"
[[ "$(agenticguard_certificate_sha256 "$WORK/stale-tmpdir.pem")" == "$TRANSPORT_SHA256" ]] ||
    fail "extracted cert mismatch under stale TMPDIR"

# CA rotation: two same-CN Transport CAs (T1 pre-existing, T2 newly added).
TRANSPORT_CA_2="$WORK/transport-ca-2.crt"
make_ca "$TRANSPORT_CA_2" "$WORK/transport-ca-2.key" "$TRANSPORT_NAME"
ROTATION_BUNDLE="$WORK/ca-rotation.pem"
cat "$MITM_CA" "$TRANSPORT_CA" "$TRANSPORT_CA_2" >"$ROTATION_BUNDLE"
T1_SHA1="$(agenticguard_certificate_sha1 "$TRANSPORT_CA")"
T2_SHA1="$(agenticguard_certificate_sha1 "$TRANSPORT_CA_2")"

agenticguard_install_root_ca "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN"
# If installing T2 fails mid-rotation, pre-existing T1 must remain untouched.
FAIL_ON_ADD_SECURITY="$WORK/fail-on-add-security.sh"
cat >"$FAIL_ON_ADD_SECURITY" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "add-trusted-cert" ]]; then
    exit 42
fi
exec /usr/bin/security "$@"
EOF
chmod 0755 "$FAIL_ON_ADD_SECURITY"
ADDED_RECORD="$WORK/added-sha1.txt"
set +e
AGENTICGUARD_SECURITY_BIN="$FAIL_ON_ADD_SECURITY" \
    agenticguard_install_root_ca "$ROTATION_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" false "$ADDED_RECORD"
rotation_fail_status=$?
set -e
[[ "$rotation_fail_status" -eq 42 ]] ||
    fail "expected failing rotation install exit code 42, got $rotation_fail_status"
agenticguard_certificate_present "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "failed rotation install removed pre-existing T1"
[[ ! -s "$ADDED_RECORD" ]] ||
    fail "failed rotation install unexpectedly recorded added SHA-1s"

# Successful rotation must add only T2 and record only T2 in added_record_file.
agenticguard_install_root_ca "$ROTATION_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" false "$ADDED_RECORD"
[[ "$(cat "$ADDED_RECORD")" == "$T2_SHA1" ]] ||
    fail "rotation install did not record only newly added T2 SHA-1 (got: $(cat "$ADDED_RECORD"))"
agenticguard_certificate_present "$ROTATION_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "rotation bundle was not detected after adding T2"

# Removal verification must fail if delete-certificate leaves one of two same-CN
# certs behind (forall absent, not exists absent).
NOOP_SECOND_DELETE="$WORK/noop-second-delete.sh"
cat >"$NOOP_SECOND_DELETE" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "delete-certificate" && "\${3:-}" == "$T2_SHA1" ]]; then
    exit 0
fi
exec /usr/bin/security "\$@"
EOF
chmod 0755 "$NOOP_SECOND_DELETE"
AGENTICGUARD_SECURITY_BIN="$NOOP_SECOND_DELETE" \
    agenticguard_remove_root_ca "$ROTATION_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "remove_root_ca falsely reported success while T2 remained in keychain"
agenticguard_certificate_present "$TRANSPORT_CA_2" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "T2 should still be present after skipped delete"
agenticguard_certificate_present "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "T1 should have been removed during partial delete test"

# Normal removal cleans up remaining T2 cleanly.
agenticguard_remove_root_ca "$ROTATION_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN"
agenticguard_certificate_present "$TRANSPORT_CA_2" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "T2 remained after full rotation bundle removal"

# Duplicate identical certificates ([T1, T1]) must be deduplicated across
# install, presence verification, and removal (never failing with status 44).
DUPLICATE_BUNDLE="$WORK/ca-duplicate.pem"
cat "$MITM_CA" "$TRANSPORT_CA" "$TRANSPORT_CA" >"$DUPLICATE_BUNDLE"
DUP_ADDED_RECORD="$WORK/dup-added-sha1.txt"
agenticguard_install_root_ca "$DUPLICATE_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" false "$DUP_ADDED_RECORD"
[[ "$(cat "$DUP_ADDED_RECORD")" == "$T1_SHA1" ]] ||
    fail "duplicate bundle recorded unexpected added SHA-1s: $(cat "$DUP_ADDED_RECORD")"
agenticguard_certificate_present "$DUPLICATE_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "duplicate bundle was not detected as present"
agenticguard_remove_root_ca "$DUPLICATE_BUNDLE" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "duplicate bundle removal failed (likely attempted double delete)"
agenticguard_certificate_present "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "T1 remained after duplicate bundle removal"

# Security exit code 1 from find-certificate must be normalized to 2 so callers
# do not mistake a generic security CLI failure for certificate absence (1).
EXIT1_SECURITY="$WORK/exit1-security.sh"
cat >"$EXIT1_SECURITY" <<'EOF'
#!/bin/bash
exit 1
EOF
chmod 0755 "$EXIT1_SECURITY"
set +e
AGENTICGUARD_SECURITY_BIN="$EXIT1_SECURITY" \
    agenticguard_certificate_present "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN"
present_exit1_status=$?
set -e
[[ "$present_exit1_status" -eq 2 ]] ||
    fail "expected exit code 2 when security returns 1, got $present_exit1_status"

# Failing security binary must propagate non-zero exit status (never mask as 0).
FAILING_SECURITY="$WORK/failing-security.sh"
cat >"$FAILING_SECURITY" <<'EOF'
#!/bin/bash
exit 42
EOF
chmod 0755 "$FAILING_SECURITY"
set +e
AGENTICGUARD_SECURITY_BIN="$FAILING_SECURITY" \
    agenticguard_install_root_ca "$BUNDLE_MITM_FIRST" "$TRANSPORT_NAME" "$KEYCHAIN"
install_status=$?
set -e
[[ "$install_status" -eq 42 ]] ||
    fail "expected failing security exit code 42, got $install_status"

agenticguard_remove_named_root_cas "$MITM_NAME" "$KEYCHAIN"
agenticguard_remove_named_root_cas "$TRANSPORT_NAME" "$KEYCHAIN"

echo "root CA trust install/uninstall tests passed"
