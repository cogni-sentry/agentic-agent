#!/bin/bash
# shellcheck shell=bash

agenticguard_console_uid() {
    if [[ -n "${AGENTICGUARD_CONSOLE_UID:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_UID"
        return
    fi
    /usr/bin/stat -f %u /dev/console 2>/dev/null
}

agenticguard_console_home() {
    local uid="${1:-$(agenticguard_console_uid)}"
    local user
    if [[ -n "${AGENTICGUARD_CONSOLE_HOME:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_HOME"
        return
    fi
    [[ "$uid" =~ ^[0-9]+$ && "$uid" -ne 0 ]] || return 1
    user="$(/usr/bin/id -un "$uid" 2>/dev/null)" || return 1
    /usr/bin/dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null |
        /usr/bin/awk 'NR == 1 { print $2 }'
}

agenticguard_console_keychain() {
    local home
    if [[ -n "${AGENTICGUARD_CONSOLE_KEYCHAIN:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_KEYCHAIN"
        return
    fi
    home="$(agenticguard_console_home "${1:-}")" || return 1
    printf '%s\n' "$home/Library/Keychains/login.keychain-db"
}

agenticguard_write_console_security_wrapper() {
    local output="$1"
    local uid="$2"
    local launchctl_bin="${AGENTICGUARD_LAUNCHCTL_BIN:-/bin/launchctl}"
    local security_bin="${AGENTICGUARD_CONSOLE_SECURITY_BIN:-/usr/bin/security}"
    printf '%s\n' \
        '#!/bin/bash' \
        "exec $(printf '%q' "$launchctl_bin") asuser $uid $(printf '%q' "$security_bin") \"\$@\"" >"$output" || return 1
    /bin/chmod 0700 "$output"
}

agenticguard_install_user_ca_bundle() {
    local bundle="$1"
    local added_record_file="${2:-}"
    local uid home keychain work_dir wrapper cert_file fingerprint sha1

    uid="$(agenticguard_console_uid)" || return 1
    home="$(agenticguard_console_home "$uid")" || return 1
    keychain="$(agenticguard_console_keychain "$uid")" || return 1
    [[ -r "$bundle" ]] || return 1

    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-user-ca.XXXXXX)" || return 1
    wrapper="$work_dir/security-as-user"
    /bin/mkdir -p "$work_dir/certs" || {
        /bin/rm -rf "$work_dir"
        return 1
    }
    if ! agenticguard_write_console_security_wrapper "$wrapper" "$uid" ||
        ! agenticguard_split_pem_bundle "$bundle" "$work_dir/certs"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi

    for cert_file in "$work_dir"/certs/cert-*.pem; do
        [[ -f "$cert_file" ]] || continue
        fingerprint="$(agenticguard_certificate_sha256 "$cert_file")" || {
            /bin/rm -rf "$work_dir"
            return 1
        }
        # Verify the CA as an anchor. Verifying a root as an SSL leaf fails
        # with ServerAuthEKU/validity errors even after trustRoot is installed.
        if "$wrapper" verify-cert -c "$cert_file" -p ssl -l -L >/dev/null 2>&1; then
            continue
        fi
        sha1="$(agenticguard_certificate_sha1 "$cert_file")" || {
            /bin/rm -rf "$work_dir"
            return 1
        }
        "$wrapper" delete-certificate -Z "$sha1" "$keychain" >/dev/null 2>&1 || true
        if ! "$wrapper" add-trusted-cert -r trustRoot -p ssl -k "$keychain" "$cert_file"; then
            /bin/rm -rf "$work_dir"
            return 1
        fi
        if ! "$wrapper" verify-cert -c "$cert_file" -p ssl -l -L >/dev/null 2>&1; then
            "$wrapper" delete-certificate -Z "$sha1" "$keychain" >/dev/null 2>&1 || true
            /bin/rm -rf "$work_dir"
            return 1
        fi
        if [[ -n "$added_record_file" ]]; then
            printf '%s\n' "$sha1" >>"$added_record_file" || {
                "$wrapper" delete-certificate -Z "$sha1" "$keychain" >/dev/null 2>&1 || true
                /bin/rm -rf "$work_dir"
                return 1
            }
        fi
    done
    /bin/rm -rf "$work_dir"
}

agenticguard_prune_stale_user_product_cas() {
    local bundle="$1"
    local uid keychain work_dir wrapper
    uid="$(agenticguard_console_uid)" || return 1
    keychain="$(agenticguard_console_keychain "$uid")" || return 1
    [[ -r "$bundle" ]] || return 1
    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-user-ca-prune.XXXXXX)" || return 1
    wrapper="$work_dir/security-as-user"
    if ! agenticguard_write_console_security_wrapper "$wrapper" "$uid"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    if ! AGENTICGUARD_SECURITY_BIN="$wrapper" agenticguard_prune_stale_named_root_cas \
        "AgenticGuard" "$keychain" "$bundle"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    /bin/rm -rf "$work_dir"
}

agenticguard_remove_user_ca_records() {
    local added_record_file="$1"
    local uid keychain work_dir wrapper sha1
    [[ -s "$added_record_file" ]] || return 0
    uid="$(agenticguard_console_uid)" || return 1
    keychain="$(agenticguard_console_keychain "$uid")" || return 1
    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-user-ca-remove.XXXXXX)" || return 1
    wrapper="$work_dir/security-as-user"
    if ! agenticguard_write_console_security_wrapper "$wrapper" "$uid"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    while IFS= read -r sha1; do
        [[ -n "$sha1" ]] || continue
        "$wrapper" delete-certificate -Z "$sha1" "$keychain" >/dev/null 2>&1 || true
    done <"$added_record_file"
    /bin/rm -rf "$work_dir"
}

agenticguard_remove_product_cas_from_user_keychain() {
    local uid="$1"
    local home="$2"
    local keychain="$3"
    local work_dir wrapper

    [[ "$uid" =~ ^[0-9]+$ && "$uid" -ne 0 ]] || return 0
    [[ -n "$home" && -d "$home" && -f "$keychain" ]] || return 0
    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-user-ca-remove.XXXXXX)" || return 1
    wrapper="$work_dir/security-as-user"
    if ! AGENTICGUARD_CONSOLE_HOME="$home" \
        agenticguard_write_console_security_wrapper "$wrapper" "$uid"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    if ! AGENTICGUARD_SECURITY_BIN="$wrapper" agenticguard_remove_named_root_cas \
        "AgenticGuard" "$keychain"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    /bin/rm -rf "$work_dir"
}

agenticguard_delete_user_keychain_fingerprints() {
    local uid="$1"
    local home="$2"
    local keychain="$3"
    local work_dir wrapper fingerprint
    shift 3

    [[ "$uid" =~ ^[0-9]+$ && "$uid" -ne 0 ]] || return 0
    [[ -n "$home" && -d "$home" && -f "$keychain" ]] || return 0
    [[ "$#" -gt 0 ]] || return 0
    work_dir="$(/usr/bin/mktemp -d /var/tmp/agenticguard-user-ca-delete.XXXXXX)" || return 1
    wrapper="$work_dir/security-as-user"
    if ! AGENTICGUARD_CONSOLE_HOME="$home" \
        agenticguard_write_console_security_wrapper "$wrapper" "$uid"; then
        /bin/rm -rf "$work_dir"
        return 1
    fi
    for fingerprint in "$@"; do
        [[ -n "$fingerprint" ]] || continue
        "$wrapper" delete-certificate -Z "$fingerprint" "$keychain" >/dev/null 2>&1 || true
    done
    /bin/rm -rf "$work_dir"
}

agenticguard_remove_user_product_cas() {
    local uid keychain home
    uid="$(agenticguard_console_uid)" || return 0
    home="$(agenticguard_console_home "$uid")" || return 0
    keychain="$(agenticguard_console_keychain "$uid")" || return 0
    agenticguard_remove_product_cas_from_user_keychain "$uid" "$home" "$keychain"
}
