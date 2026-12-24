#!/bin/bash
# shellcheck shell=bash

AGENTICGUARD_CURL_CA_BUNDLE="${AGENTICGUARD_CURL_CA_BUNDLE:-/etc/ssl/cert.pem}"
AGENTICGUARD_CA_BACKUP_DIR="${AGENTICGUARD_CA_BACKUP_DIR:-/var/backups/agenticguard}"
AGENTICGUARD_CA_BEGIN="# BEGIN AgenticGuard managed CA bundle"
AGENTICGUARD_CA_END="# END AgenticGuard managed CA bundle"

agenticguard_ca_bundle_without_managed_section() {
    local input="$1"
    local output="$2"
    /usr/bin/awk \
        -v begin="$AGENTICGUARD_CA_BEGIN" \
        -v end="$AGENTICGUARD_CA_END" '
        $0 == begin { managed = 1; next }
        $0 == end { managed = 0; next }
        !managed { print }
    ' "$input" >"$output"
}

agenticguard_validate_ca_bundle() {
    local bundle="$1"
    /usr/bin/openssl crl2pkcs7 -nocrl -certfile "$bundle" 2>/dev/null |
        /usr/bin/openssl pkcs7 -print_certs -noout >/dev/null 2>&1
}

agenticguard_replace_ca_bundle() {
    local temporary="$1"
    local previous="$2"
    if [[ "$(/usr/bin/id -u)" -eq 0 ]]; then
        /usr/bin/install -m 0644 -o root -g wheel "$temporary" "$AGENTICGUARD_CURL_CA_BUNDLE" || {
            /bin/cp -p "$previous" "$AGENTICGUARD_CURL_CA_BUNDLE"
            return 1
        }
    else
        /usr/bin/install -m 0644 "$temporary" "$AGENTICGUARD_CURL_CA_BUNDLE" || {
            /bin/cp -p "$previous" "$AGENTICGUARD_CURL_CA_BUNDLE"
            return 1
        }
    fi
}

# LibreSSL/SecureTransport clients such as /usr/bin/curl do not consistently
# consume user Keychain trust settings. Install the product roots into the
# system CA file as a marked, replaceable section so MITM traffic remains
# verifiable without leaving duplicate roots behind on upgrades.
agenticguard_install_curl_ca_bundle() (
    local product_bundle="$1"
    local work_dir temporary cleaned
    [[ -r "$product_bundle" && -r "$AGENTICGUARD_CURL_CA_BUNDLE" ]] || return 1
    agenticguard_validate_ca_bundle "$product_bundle" || return 1

    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-curl-ca.XXXXXX)" || return 1
    temporary="$work_dir/cert.pem"
    cleaned="$work_dir/cleaned.pem"
    trap '/bin/rm -rf "$work_dir"' EXIT

    agenticguard_ca_bundle_without_managed_section \
        "$AGENTICGUARD_CURL_CA_BUNDLE" "$cleaned" || return 1
    {
        /bin/cat "$cleaned"
        /usr/bin/printf '\n%s\n' "$AGENTICGUARD_CA_BEGIN"
        /bin/cat "$product_bundle"
        /usr/bin/printf '%s\n' "$AGENTICGUARD_CA_END"
    } >"$temporary" || return 1
    agenticguard_validate_ca_bundle "$temporary" || return 1

    /bin/mkdir -p "$AGENTICGUARD_CA_BACKUP_DIR" || return 1
    if [[ ! -f "$AGENTICGUARD_CA_BACKUP_DIR/curl-ca-bundle.original.pem" ]]; then
        /bin/cp -p "$AGENTICGUARD_CURL_CA_BUNDLE" \
            "$AGENTICGUARD_CA_BACKUP_DIR/curl-ca-bundle.original.pem" || return 1
    fi
    agenticguard_replace_ca_bundle "$temporary" "$AGENTICGUARD_CURL_CA_BUNDLE"
)

agenticguard_remove_curl_ca_bundle() (
    local work_dir temporary
    [[ -r "$AGENTICGUARD_CURL_CA_BUNDLE" ]] || return 0
    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-curl-ca.XXXXXX)" || return 1
    temporary="$work_dir/cert.pem"
    trap '/bin/rm -rf "$work_dir"' EXIT
    agenticguard_ca_bundle_without_managed_section \
        "$AGENTICGUARD_CURL_CA_BUNDLE" "$temporary" || return 1
    agenticguard_validate_ca_bundle "$temporary" || return 1
    agenticguard_replace_ca_bundle "$temporary" "$AGENTICGUARD_CURL_CA_BUNDLE"
)
