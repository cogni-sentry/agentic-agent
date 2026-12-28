#!/bin/bash
# shellcheck shell=bash

AGENTICGUARD_SECURITY_BIN="${AGENTICGUARD_SECURITY_BIN:-/usr/bin/security}"
AGENTICGUARD_OPENSSL_BIN="${AGENTICGUARD_OPENSSL_BIN:-/usr/bin/openssl}"

agenticguard_mktemp_dir() {
    local base="/tmp"
    if [[ "$(/usr/bin/id -u)" -ne 0 && -n "${TMPDIR:-}" && -d "$TMPDIR" && -w "$TMPDIR" ]]; then
        base="${TMPDIR%/}"
        [[ -n "$base" ]] || base="/"
    elif [[ -d "/var/tmp" && -w "/var/tmp" ]]; then
        base="/var/tmp"
    fi
    /usr/bin/mktemp -d "$base/agenticguard-ca-trust.XXXXXX"
}

agenticguard_certificate_sha256() {
    "$AGENTICGUARD_OPENSSL_BIN" x509 -in "$1" -noout -fingerprint -sha256 |
        /usr/bin/sed -n 's/^[^=]*=//p' |
        /usr/bin/tr -d ':' |
        /usr/bin/tr '[:lower:]' '[:upper:]'
}

agenticguard_certificate_sha1() {
    "$AGENTICGUARD_OPENSSL_BIN" x509 -in "$1" -noout -fingerprint -sha1 |
        /usr/bin/sed -n 's/^[^=]*=//p' |
        /usr/bin/tr -d ':' |
        /usr/bin/tr '[:lower:]' '[:upper:]'
}

agenticguard_certificate_common_names() {
    "$AGENTICGUARD_OPENSSL_BIN" x509 -in "$1" -noout -subject -nameopt sep_multiline,sname 2>/dev/null |
        /usr/bin/sed -n 's/^[[:space:]]*CN[[:space:]]*=[[:space:]]*//p'
}

agenticguard_split_pem_bundle() {
    local bundle="$1"
    local output_dir="$2"
    local index=0
    local in_cert=false
    local line clean_line target=""

    [[ -r "$bundle" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        clean_line="${line%$'\r'}"
        if [[ "$clean_line" == "-----BEGIN CERTIFICATE-----" ]]; then
            [[ "$in_cert" == "false" ]] || return 1
            index=$((index + 1))
            in_cert=true
            target="$output_dir/$(printf 'cert-%04d.pem' "$index")"
        elif [[ "$clean_line" == "-----END CERTIFICATE-----" && "$in_cert" == "false" ]]; then
            return 1
        fi
        if [[ "$in_cert" == "true" ]]; then
            printf '%s\n' "$clean_line" >>"$target"
        fi
        if [[ "$clean_line" == "-----END CERTIFICATE-----" ]]; then
            in_cert=false
            "$AGENTICGUARD_OPENSSL_BIN" x509 -in "$target" -noout >/dev/null 2>&1 || return 1
        fi
    done <"$bundle"
    [[ "$index" -gt 0 && "$in_cert" == "false" ]]
}

agenticguard_resolve_certificates() {
    local certificate="$1"
    local name="$2"
    local output_dir="$3"
    local cert_files=()
    local matched=()
    local seen_sha256=$'\n'
    local cert_file common_names sha256

    agenticguard_split_pem_bundle "$certificate" "$output_dir" || return 1
    for cert_file in "$output_dir"/cert-*.pem; do
        [[ -f "$cert_file" ]] && cert_files+=("$cert_file")
    done
    [[ "${#cert_files[@]}" -gt 0 ]] || return 1
    if [[ -z "$name" ]]; then
        [[ "${#cert_files[@]}" -eq 1 ]] || return 1
        printf '%s\n' "${cert_files[0]}"
        return 0
    fi
    for cert_file in "${cert_files[@]}"; do
        common_names="$(agenticguard_certificate_common_names "$cert_file")"
        if [[ $'\n'"$common_names"$'\n' != *$'\n'"$name"$'\n'* ]]; then
            continue
        fi
        sha256="$(agenticguard_certificate_sha256 "$cert_file")" || return 1
        [[ -n "$sha256" ]] || return 1
        if [[ "$seen_sha256" == *$'\n'"$sha256"$'\n'* ]]; then
            continue
        fi
        seen_sha256+="${sha256}"$'\n'
        matched+=("$cert_file")
    done
    [[ "${#matched[@]}" -gt 0 ]] || return 1
    printf '%s\n' "${matched[@]}"
}

# Run a callback inside an isolated subshell so temp-dir cleanup traps cannot
# overwrite a caller's EXIT trap (e.g. installer postinstall rollback traps).
agenticguard_with_resolved_certificates() {
    local certificate="$1"
    local name="$2"
    local missing_status="$3"
    local callback="$4"
    shift 4
    (
        local work_dir
        local cert_files=()
        local cert_file

        work_dir="$(agenticguard_mktemp_dir)" || exit 2
        trap 'rm -rf "$work_dir"' EXIT
        trap 'rm -rf "$work_dir"; exit 129' HUP
        trap 'rm -rf "$work_dir"; exit 130' INT
        trap 'rm -rf "$work_dir"; exit 143' TERM

        while IFS= read -r cert_file; do
            [[ -n "$cert_file" ]] && cert_files+=("$cert_file")
        done < <(agenticguard_resolve_certificates "$certificate" "$name" "$work_dir" || true)
        [[ "${#cert_files[@]}" -gt 0 ]] || exit "$missing_status"

        "$callback" "$@" -- "${cert_files[@]}"
    )
}

agenticguard_named_certificates() {
    local name="$1"
    local keychain="$2"
    local certificates

    if certificates="$("$AGENTICGUARD_SECURITY_BIN" find-certificate -a -c "$name" \
        -Z "$keychain" 2>/dev/null)"; then
        printf '%s\n' "$certificates"
        return 0
    else
        local status=$?
        if [[ "$status" -eq 44 ]]; then
            return 0
        fi
        return "$status"
    fi
}

agenticguard_sha256_in_keychain_output() {
    local fingerprint="$1"
    local certificates="$2"
    [[ -n "$fingerprint" &&
        $'\n'"$certificates"$'\n' == *$'\n'"SHA-256 hash: $fingerprint"$'\n'* ]]
}

agenticguard_delete_certificate_sha1s() {
    local keychain="$1"
    shift
    local sha1
    for sha1 in "$@"; do
        [[ -n "$sha1" ]] || continue
        "$AGENTICGUARD_SECURITY_BIN" delete-certificate -Z "$sha1" "$keychain" >/dev/null 2>&1 || true
    done
}

_agenticguard_extract_first_cert() {
    local output_file="$1"
    shift 2
    /bin/cp "$1" "$output_file"
}

agenticguard_extract_certificate() {
    local certificate="$1"
    local name="$2"
    local output_file="$3"

    [[ -r "$certificate" ]] || return 1
    agenticguard_with_resolved_certificates \
        "$certificate" "$name" 1 _agenticguard_extract_first_cert "$output_file"
}

_agenticguard_check_certs_present() {
    local name="$1"
    local keychain="$2"
    shift 3
    local certificates cert_file fingerprint

    if certificates="$(agenticguard_named_certificates "$name" "$keychain")"; then
        :
    else
        local status=$?
        [[ "$status" -eq 1 ]] && return 2
        return "$status"
    fi
    for cert_file in "$@"; do
        fingerprint="$(agenticguard_certificate_sha256 "$cert_file")" || return 2
        agenticguard_sha256_in_keychain_output "$fingerprint" "$certificates" || return 1
    done
}

_agenticguard_check_certs_trusted() {
    local keychain="$1"
    shift 2
    local cert_file

    for cert_file in "$@"; do
        "$AGENTICGUARD_SECURITY_BIN" verify-cert \
            -c "$cert_file" -p ssl -l -L -k "$keychain" >/dev/null 2>&1 || return 1
    done
}

agenticguard_certificate_fingerprints() {
    local certificate="$1"
    local directory certificate_file

    directory="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/agenticguard-ca-inspect.XXXXXX")"
    /usr/bin/awk -v directory="$directory" '
        /-----BEGIN CERTIFICATE-----/ {
            count++
            file = sprintf("%s/cert-%d.pem", directory, count)
            in_block = 1
        }
        in_block { print > file }
        /-----END CERTIFICATE-----/ {
            close(file)
            in_block = 0
        }
    ' "$certificate"

    for certificate_file in "$directory"/cert-*.pem; do
        [[ -f "$certificate_file" ]] || continue
        agenticguard_certificate_sha256 "$certificate_file"
    done
    /bin/rm -rf "$directory"
}

agenticguard_certificate_present() {
    local certificate="$1"
    local name="$2"
    local keychain="$3"
    [[ -r "$certificate" ]] || return 2
    agenticguard_with_resolved_certificates \
        "$certificate" "$name" 2 _agenticguard_check_certs_present "$name" "$keychain"
}

_agenticguard_install_resolved_certs() {
    local name="$1"
    local keychain="$2"
    local system="$3"
    local added_record_file="$4"
    shift 5
    local existing cert_file sha256 sha1 present
    local added_sha1s=()
    local arguments=(
        add-trusted-cert
        -r trustRoot
        -p ssl
    )

    if [[ "$system" == "true" ]]; then
        arguments+=(-d)
    fi
    existing="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    for cert_file in "$@"; do
        if ! sha256="$(agenticguard_certificate_sha256 "$cert_file")"; then
            agenticguard_delete_certificate_sha1s "$keychain" ${added_sha1s[@]+"${added_sha1s[@]}"}
            return 1
        fi
        present=false
        if agenticguard_sha256_in_keychain_output "$sha256" "$existing"; then
            present=true
            if _agenticguard_check_certs_trusted "$keychain" -- "$cert_file"; then
                continue
            fi
        fi
        if ! sha1="$(agenticguard_certificate_sha1 "$cert_file")"; then
            agenticguard_delete_certificate_sha1s "$keychain" ${added_sha1s[@]+"${added_sha1s[@]}"}
            return 1
        fi
        if "$AGENTICGUARD_SECURITY_BIN" "${arguments[@]}" -k "$keychain" "$cert_file"; then
            # An existing certificate may have been imported by an interrupted
            # install without its trust settings. Repair that state by running
            # add-trusted-cert again, but never remove a pre-existing item as
            # rollback for this invocation.
            if [[ "$present" == "false" ]]; then
                added_sha1s+=("$sha1")
            fi
        else
            local status=$?
            agenticguard_delete_certificate_sha1s "$keychain" ${added_sha1s[@]+"${added_sha1s[@]}"}
            return "$status"
        fi
    done
    if ! _agenticguard_check_certs_present "$name" "$keychain" -- "$@" ||
        ! _agenticguard_check_certs_trusted "$keychain" -- "$@"; then
        agenticguard_delete_certificate_sha1s "$keychain" ${added_sha1s[@]+"${added_sha1s[@]}"}
        return 1
    fi
    if [[ -n "$added_record_file" && "${#added_sha1s[@]}" -gt 0 ]]; then
        if ! printf '%s\n' "${added_sha1s[@]}" >>"$added_record_file"; then
            agenticguard_delete_certificate_sha1s "$keychain" "${added_sha1s[@]}"
            return 1
        fi
    fi
}

agenticguard_install_root_ca() {
    local certificate="$1"
    local name="$2"
    local keychain="$3"
    local system="${4:-false}"
    local added_record_file="${5:-}"

    [[ -r "$certificate" ]] || return 1
    agenticguard_with_resolved_certificates \
        "$certificate" "$name" 1 \
        _agenticguard_install_resolved_certs \
        "$name" "$keychain" "$system" "$added_record_file"
}

_agenticguard_remove_resolved_certs() {
    local name="$1"
    local keychain="$2"
    shift 3
    local certificates remaining cert_file sha256 sha1

    certificates="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    for cert_file in "$@"; do
        sha256="$(agenticguard_certificate_sha256 "$cert_file")" || return 1
        if ! agenticguard_sha256_in_keychain_output "$sha256" "$certificates"; then
            continue
        fi
        sha1="$(agenticguard_certificate_sha1 "$cert_file")" || return 1
        "$AGENTICGUARD_SECURITY_BIN" delete-certificate -Z "$sha1" "$keychain" || return $?
    done
    remaining="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    for cert_file in "$@"; do
        sha256="$(agenticguard_certificate_sha256 "$cert_file")" || return 1
        if agenticguard_sha256_in_keychain_output "$sha256" "$remaining"; then
            return 1
        fi
    done
}

agenticguard_remove_root_ca() {
    local certificate="$1"
    local name="$2"
    local keychain="$3"

    [[ -r "$certificate" ]] || return 0
    agenticguard_with_resolved_certificates \
        "$certificate" "$name" 0 \
        _agenticguard_remove_resolved_certs "$name" "$keychain"
}

agenticguard_remove_named_root_cas() {
    local name="$1"
    local keychain="$2"
    local certificates
    local fingerprint

    certificates="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    while read -r fingerprint; do
        [[ -n "$fingerprint" ]] || continue
        # A concurrent pass can remove the certificate between lookup and
        # deletion. The final named lookup below remains authoritative.
        "$AGENTICGUARD_SECURITY_BIN" delete-certificate -Z "$fingerprint" "$keychain" ||
            true
    done < <(
        printf '%s\n' "$certificates" |
            /usr/bin/sed -n 's/^SHA-1 hash: //p'
    )
    certificates="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    [[ -z "${certificates//[[:space:]]/}" ]]
}

# Remove product certificates that are not part of the current installation,
# while leaving the newly installed/reused roots untouched. Keep files may be
# single certificates or multi-certificate PEM bundles.
agenticguard_prune_stale_named_root_cas() {
    local name="$1"
    local keychain="$2"
    shift 2
    local expected=$'\n'
    local keep_file fingerprint certificates sha256 sha1

    for keep_file in "$@"; do
        [[ -r "$keep_file" ]] || return 1
        while IFS= read -r fingerprint; do
            [[ -n "$fingerprint" ]] && expected+="${fingerprint}"$'\n'
        done < <(agenticguard_certificate_fingerprints "$keep_file")
    done
    [[ "$expected" != $'\n' ]] || return 1

    certificates="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    while IFS=$'\t' read -r sha256 sha1; do
        [[ -n "$sha256" && -n "$sha1" ]] || continue
        if [[ "$expected" != *$'\n'"$sha256"$'\n'* ]]; then
            "$AGENTICGUARD_SECURITY_BIN" delete-certificate -Z "$sha1" "$keychain" >/dev/null
        fi
    done < <(
        printf '%s\n' "$certificates" |
            /usr/bin/awk '
                /^SHA-256 hash:/ { fp=$3 }
                /^SHA-1 hash:/ { print fp "\t" $3 }
            '
    )
    certificates="$(agenticguard_named_certificates "$name" "$keychain")" || return $?
    while IFS=$'\t' read -r sha256 sha1; do
        [[ -n "$sha256" && -n "$sha1" ]] || continue
        [[ "$expected" == *$'\n'"$sha256"$'\n'* ]] || return 1
    done < <(
        printf '%s\n' "$certificates" |
            /usr/bin/awk '
                /^SHA-256 hash:/ { fp=$3 }
                /^SHA-1 hash:/ { print fp "\t" $3 }
            '
    )
}
