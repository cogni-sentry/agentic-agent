#!/bin/bash

# macOS does not expose a supported, system-wide environment file for GUI
# applications. Node/Electron applications and Codex use bundled TLS trust
# stores instead of trusting only System.keychain, so a TLS-intercepting proxy
# needs its root CA added through the environment variables those clients read.
AGENTICGUARD_NODE_CA_BUNDLE="${AGENTICGUARD_NODE_CA_BUNDLE:-/usr/local/agenticguard/config/certs/node-extra-ca.pem}"
AGENTICGUARD_NODE_CA_STATE="${AGENTICGUARD_NODE_CA_STATE:-/Library/Application Support/AgenticGuard/node-extra-ca.env}"
AGENTICGUARD_NODE_LAUNCHCTL_BIN="${AGENTICGUARD_NODE_LAUNCHCTL_BIN:-/bin/launchctl}"

agenticguard_console_user() {
    if [[ -n "${AGENTICGUARD_CONSOLE_USER:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_USER"
        return
    fi
    /usr/bin/stat -f %Su /dev/console 2>/dev/null || printf '%s\n' "${SUDO_USER:-$(/usr/bin/id -un)}"
}

agenticguard_console_uid() {
    if [[ -n "${AGENTICGUARD_CONSOLE_UID:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_UID"
        return
    fi
    /usr/bin/stat -f %u /dev/console 2>/dev/null || printf '%s\n' "${SUDO_UID:-$(/usr/bin/id -u)}"
}

agenticguard_user_home() {
    local user="$1"
    if [[ -n "${AGENTICGUARD_CONSOLE_HOME:-}" &&
        "$user" == "${AGENTICGUARD_CONSOLE_USER:-}" ]]; then
        printf '%s\n' "$AGENTICGUARD_CONSOLE_HOME"
        return
    fi
    /usr/bin/dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null |
        /usr/bin/awk '{print $2}'
}

agenticguard_read_launchctl_env() {
    local uid="$1" name="$2"
    "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" asuser "$uid" \
        "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" getenv "$name" 2>/dev/null || true
}

agenticguard_set_launchctl_env() {
    local uid="$1" name="$2" value="$3"
    "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" asuser "$uid" \
        "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" setenv "$name" "$value"
}

agenticguard_unset_launchctl_env() {
    local uid="$1" name="$2"
    "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" asuser "$uid" \
        "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" unsetenv "$name"
}

agenticguard_bootout_user_agent() {
    local uid="$1"
    "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" bootout \
        "gui/$uid/com.agenticguard.node-extra-ca" >/dev/null 2>&1 || true
}

agenticguard_bootstrap_user_agent() {
    local uid="$1" plist="$2"
    "$AGENTICGUARD_NODE_LAUNCHCTL_BIN" bootstrap "gui/$uid" "$plist"
}

agenticguard_state_value() {
    local key="$1" file="$2"
    [[ -f "$file" ]] || return 0
    /usr/bin/sed -n "s/^${key}=//p" "$file" | /usr/bin/head -n 1
}

agenticguard_state_has_key() {
    local key="$1" file="$2"
    [[ -f "$file" ]] && /usr/bin/grep -Fq "${key}=" "$file"
}

# Concatenate certificate blocks while dropping repeated roots. Installers may
# run repeatedly, and the previous managed bundle can itself be a source when a
# legacy state file is missing.
agenticguard_merge_certificates() {
    local destination="$1"
    shift
    /usr/bin/awk '
        /-----BEGIN CERTIFICATE-----/ { in_block = 1; body = ""; next }
        /-----END CERTIFICATE-----/ {
            if (in_block && !seen[body]++) {
                print "-----BEGIN CERTIFICATE-----"
                printf "%s", body
                print "-----END CERTIFICATE-----"
            }
            in_block = 0
            body = ""
            next
        }
        in_block { body = body $0 "\n" }
    ' "$@" >"$destination"
}

# Summary: merge every source PEM into the managed bundle, then expose the
# bundle to the logged-in desktop session through launchd. Existing Node and
# Codex CA chains are preserved rather than replaced, because they may carry
# enterprise or private roots used by unrelated applications.
agenticguard_install_node_extra_ca() {
    local mitm_ca="$1"
    local user uid home launch_agents plist
    local existing existing_codex existing_ssl original_file original_codex_file

    user="$(agenticguard_console_user)"
    uid="$(agenticguard_console_uid)"
    if [[ -z "$user" || "$user" == "root" || ! "$uid" =~ ^[0-9]+$ || "$uid" -eq 0 ]]; then
        logger -t AgenticGuard "No logged-in desktop session for user CA environment"
        return 0
    fi
    home="$(agenticguard_user_home "$user")"
    if [[ -z "$home" || ! -d "$home" ]]; then
        logger -t AgenticGuard "Cannot resolve home for $user; skipping user CA environment"
        return 0
    fi

    existing="$(agenticguard_read_launchctl_env "$uid" NODE_EXTRA_CA_CERTS)"
    existing="${existing%$'\n'}"
    existing_codex="$(agenticguard_read_launchctl_env "$uid" CODEX_CA_CERTIFICATE)"
    existing_codex="${existing_codex%$'\n'}"
    existing_ssl="$(agenticguard_read_launchctl_env "$uid" SSL_CERT_FILE)"
    existing_ssl="${existing_ssl%$'\n'}"
    original_file="$(agenticguard_state_value NODE_EXTRA_CA_CERTS_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE")"
    if ! agenticguard_state_has_key \
        NODE_EXTRA_CA_CERTS_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE"; then
        original_file="$(agenticguard_state_value NODE_EXTRA_CA_CERTS_MANAGED "$AGENTICGUARD_NODE_CA_STATE")"
        if [[ ! -f "$original_file" ]]; then
            original_file=""
        fi
    fi
    if [[ -n "$existing" && "$existing" != "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        original_file="$existing"
    fi
    original_codex_file="$(agenticguard_state_value CODEX_CA_CERTIFICATE_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE")"
    if ! agenticguard_state_has_key \
        CODEX_CA_CERTIFICATE_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE"; then
        original_codex_file="$(agenticguard_state_value CODEX_CA_CERTIFICATE_MANAGED "$AGENTICGUARD_NODE_CA_STATE")"
        if [[ ! -f "$original_codex_file" ]]; then
            original_codex_file=""
        fi
    fi
    if [[ -n "$existing_codex" && "$existing_codex" != "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        original_codex_file="$existing_codex"
    fi

    local bundle_dir state_dir merged sources
    bundle_dir="$(/usr/bin/dirname "$AGENTICGUARD_NODE_CA_BUNDLE")"
    state_dir="$(/usr/bin/dirname "$AGENTICGUARD_NODE_CA_STATE")"
    /usr/bin/install -d -m 0755 "$bundle_dir" "$state_dir"
    merged="$(/usr/bin/mktemp "$bundle_dir/.node-extra-ca.XXXXXX")"
    sources=()
    if [[ -n "$original_file" && -f "$original_file" &&
        "$original_file" != "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        sources+=("$original_file")
    fi
    if [[ -n "$original_codex_file" && -f "$original_codex_file" &&
        "$original_codex_file" != "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        sources+=("$original_codex_file")
    fi
    # Setting CODEX_CA_CERTIFICATE takes precedence over SSL_CERT_FILE. Include
    # an administrator's existing SSL bundle so that fallback trust is not
    # silently replaced for Codex.
    if [[ -n "$existing_ssl" && -f "$existing_ssl" &&
        "$existing_ssl" != "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        sources+=("$existing_ssl")
    fi
    if [[ -f "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        sources+=("$AGENTICGUARD_NODE_CA_BUNDLE")
    fi
    sources+=("$mitm_ca")
    agenticguard_merge_certificates "$merged" "${sources[@]}"
    local merged_material required required_count verified_count
    if ! /usr/bin/openssl crl2pkcs7 -nocrl -certfile "$mitm_ca" 2>/dev/null |
        /usr/bin/openssl pkcs7 -print_certs -noout >/dev/null 2>&1; then
        /bin/rm -f "$merged"
        logger -t AgenticGuard "MITM CA input is not a valid PEM certificate bundle"
        return 1
    fi
    merged_material="$(/usr/bin/tr -d '\r\n' <"$merged")"
    required_count=0
    verified_count=0
    while IFS= read -r required; do
        [[ -n "$required" ]] || continue
        required_count=$((required_count + 1))
        if [[ "$merged_material" == *"$required"* ]]; then
            verified_count=$((verified_count + 1))
        fi
    done <<<"$(
        /usr/bin/awk '
            /-----BEGIN CERTIFICATE-----/ { in_block = 1; body = "-----BEGIN CERTIFICATE-----"; next }
            /-----END CERTIFICATE-----/ {
                if (in_block) print body "-----END CERTIFICATE-----"
                in_block = 0
                body = ""
                next
            }
            in_block { gsub(/\r/, ""); body = body $0 }
        ' "$mitm_ca"
    )"
    if [[ "$required_count" -eq 0 || "$verified_count" -ne "$required_count" ]]; then
        /bin/rm -f "$merged"
        logger -t AgenticGuard "Managed user CA bundle omitted one or more required CAs"
        return 1
    fi
    /bin/chmod 0644 "$merged"
    /bin/mv -f "$merged" "$AGENTICGUARD_NODE_CA_BUNDLE"

    {
        printf 'NODE_EXTRA_CA_CERTS_ORIGINAL=%s\n' "$original_file"
        printf 'NODE_EXTRA_CA_CERTS_MANAGED=%s\n' "$AGENTICGUARD_NODE_CA_BUNDLE"
        printf 'NODE_EXTRA_CA_CERTS_UID=%s\n' "$uid"
        printf 'CODEX_CA_CERTIFICATE_ORIGINAL=%s\n' "$original_codex_file"
        printf 'CODEX_CA_CERTIFICATE_MANAGED=%s\n' "$AGENTICGUARD_NODE_CA_BUNDLE"
        printf 'CODEX_CA_CERTIFICATE_UID=%s\n' "$uid"
    } >"$AGENTICGUARD_NODE_CA_STATE"
    /bin/chmod 0644 "$AGENTICGUARD_NODE_CA_STATE"

    # launchctl setenv only affects the current login session. A per-user
    # LaunchAgent restores the value after the next login without requiring a
    # second administrator prompt.
    launch_agents="$home/Library/LaunchAgents"
    plist="$launch_agents/com.agenticguard.node-extra-ca.plist"
    /bin/mkdir -p "$launch_agents"
    /usr/bin/tee "$plist" >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.agenticguard.node-extra-ca</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>/bin/launchctl setenv NODE_EXTRA_CA_CERTS "\$1"
/bin/launchctl setenv CODEX_CA_CERTIFICATE "\$1"</string>
    <string>agenticguard-user-ca-env</string>
    <string>${AGENTICGUARD_NODE_CA_BUNDLE}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
PLIST
    /usr/sbin/chown "$uid" "$launch_agents" "$plist"
    /bin/chmod 0644 "$plist"

    agenticguard_set_launchctl_env "$uid" NODE_EXTRA_CA_CERTS "$AGENTICGUARD_NODE_CA_BUNDLE"
    agenticguard_set_launchctl_env "$uid" CODEX_CA_CERTIFICATE "$AGENTICGUARD_NODE_CA_BUNDLE"
    agenticguard_bootout_user_agent "$uid"
    agenticguard_bootstrap_user_agent "$uid" "$plist"
    logger -t AgenticGuard "Configured Node and Codex CA trust for $user: $AGENTICGUARD_NODE_CA_BUNDLE"
}

# Summary: restore the value seen before installation. The launchd variable and
# LaunchAgent are removed only while they still point at the managed bundle, so
# an administrator's later override is never overwritten.
agenticguard_uninstall_node_extra_ca() {
    local user uid home plist current

    user="$(agenticguard_console_user)"
    uid="$(agenticguard_console_uid)"
    if [[ -z "$user" || "$user" == "root" || ! "$uid" =~ ^[0-9]+$ || "$uid" -eq 0 ]]; then
        return 0
    fi
    home="$(agenticguard_user_home "$user")"
    if [[ -z "$home" || ! -d "$home" ]]; then
        return 0
    fi
    plist="$home/Library/LaunchAgents/com.agenticguard.node-extra-ca.plist"

    current="$(agenticguard_read_launchctl_env "$uid" NODE_EXTRA_CA_CERTS)"
    if [[ "$current" == "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        local original_file
        original_file="$(agenticguard_state_value NODE_EXTRA_CA_CERTS_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE")"
        if [[ -n "$original_file" && -f "$original_file" ]]; then
            agenticguard_set_launchctl_env "$uid" NODE_EXTRA_CA_CERTS "$original_file"
        else
            agenticguard_unset_launchctl_env "$uid" NODE_EXTRA_CA_CERTS
        fi
    fi
    current="$(agenticguard_read_launchctl_env "$uid" CODEX_CA_CERTIFICATE)"
    if [[ "$current" == "$AGENTICGUARD_NODE_CA_BUNDLE" ]]; then
        local original_codex_file
        original_codex_file="$(agenticguard_state_value CODEX_CA_CERTIFICATE_ORIGINAL "$AGENTICGUARD_NODE_CA_STATE")"
        if [[ -n "$original_codex_file" && -f "$original_codex_file" ]]; then
            agenticguard_set_launchctl_env "$uid" CODEX_CA_CERTIFICATE "$original_codex_file"
        else
            agenticguard_unset_launchctl_env "$uid" CODEX_CA_CERTIFICATE
        fi
    fi
    agenticguard_bootout_user_agent "$uid"
    if [[ -f "$plist" ]]; then
        /bin/rm -f "$plist"
    fi
    if [[ -f "$AGENTICGUARD_NODE_CA_STATE" ]]; then
        /bin/rm -f "$AGENTICGUARD_NODE_CA_STATE"
    fi
}
