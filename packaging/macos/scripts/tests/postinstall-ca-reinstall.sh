#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
POSTINSTALL="$ROOT_DIR/packaging/macos/scripts/installer/postinstall"
ROOT_CA_LIB="$ROOT_DIR/packaging/macos/scripts/lib/root-ca-trust.sh"
CURL_CA_LIB="$ROOT_DIR/packaging/macos/scripts/lib/curl-ca-bundle.sh"
NODE_CA_LIB="$ROOT_DIR/packaging/macos/scripts/lib/node-extra-ca.sh"
UPGRADE_DB_BACKUP_LIB="$ROOT_DIR/packaging/macos/scripts/lib/upgrade-db-backup.sh"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "postinstall CA reinstall test requires macOS" >&2
    exit 0
fi

fail() {
    echo "$1" >&2
    exit 1
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-postinstall-test.XXXXXX")"
KEYCHAIN="$WORK/test.keychain-db"
if [[ "${KEEP_WORK:-false}" == "true" ]]; then
    trap 'security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true; echo "kept: $WORK" >&2' EXIT
else
    trap 'security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
fi

mkdir -p \
    "$WORK/scripts" \
    "$WORK/usr/local/agenticguard/bin" \
    "$WORK/usr/local/agenticguard/config/certs" \
    "$WORK/app-support" \
    "$WORK/launch-daemons" \
    "$WORK/sudoers.d" \
    "$WORK/var-tmp" \
    "$WORK/fakebin"

security create-keychain -p test-password "$KEYCHAIN"
security unlock-keychain -p test-password "$KEYCHAIN"

make_ca() {
    local certificate="$1"
    local key="$2"
    local common_name="$3"
    openssl req -x509 \
        -newkey rsa:2048 \
        -nodes -keyout "$key" -out "$certificate" -days 1 \
        -subj "/O=AgenticGuard/CN=$common_name" >/dev/null 2>&1
}

MITM_NAME="AgenticGuard MITM Root CA"
TRANSPORT_NAME="AgenticGuard Transport Root CA"
MITM_CA="$WORK/mitm-ca.crt"
TRANSPORT_CA="$WORK/transport-ca.crt"
TRANSPORT_CA_2="$WORK/transport-ca-2.crt"
make_ca "$MITM_CA" "$WORK/mitm-ca.key" "$MITM_NAME"
make_ca "$TRANSPORT_CA" "$WORK/transport-ca.key" "$TRANSPORT_NAME"
make_ca "$TRANSPORT_CA_2" "$WORK/transport-ca-2.key" "$TRANSPORT_NAME"

# shellcheck source=../lib/root-ca-trust.sh
source "$ROOT_CA_LIB"
MITM_SHA256="$(agenticguard_certificate_sha256 "$MITM_CA")"
TRANSPORT_SHA256="$(agenticguard_certificate_sha256 "$TRANSPORT_CA")"
TRANSPORT_2_SHA256="$(agenticguard_certificate_sha256 "$TRANSPORT_CA_2")"
T1_SHA1="$(agenticguard_certificate_sha1 "$TRANSPORT_CA")"
T2_SHA1="$(agenticguard_certificate_sha1 "$TRANSPORT_CA_2")"

# Fake binaries used only inside the sandboxed postinstall copy.
SECURITY_LOG="$WORK/security.log"
GUARD_LOG="$WORK/guard.log"
GUARD_MITM_SHA_LOG="$WORK/guard-mitm-sha.log"
NODE_CA_LOG="$WORK/node-ca.log"

cp "$ROOT_CA_LIB" "$WORK/scripts/root-ca-trust.sh"
cp "$CURL_CA_LIB" "$WORK/scripts/curl-ca-bundle.sh"
cp "$UPGRADE_DB_BACKUP_LIB" "$WORK/scripts/upgrade-db-backup.sh"
cp "$ROOT_DIR/packaging/macos/scripts/lib/user-root-ca-trust.sh" \
    "$WORK/scripts/user-root-ca-trust.sh"
cat >"$WORK/scripts/node-extra-ca.sh" <<EOF
agenticguard_install_node_extra_ca() {
    printf '%s\n' "\${1:-}" >"$NODE_CA_LOG"
}
EOF

cat >"$WORK/fakebin/security" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >>"$SECURITY_LOG"
if [[ "\${1:-}" == "find-certificate" && "\${FAKE_CONSOLE_MISSING:-false}" == "true" ]]; then
    # Simulate empty user login keychain (status 44) when called without explicit keychain.
    has_keychain=false
    for arg in "\$@"; do
        if [[ "\$arg" == "$KEYCHAIN" ]]; then
            has_keychain=true
        fi
    done
    if [[ "\$has_keychain" == "false" ]]; then
        exit 44
    fi
fi
if [[ "\${1:-}" == "add-trusted-cert" ]]; then
    system_trust=false
    for arg in "\$@"; do
        [[ "\$arg" == "-d" ]] && system_trust=true
    done
    if [[ "\$system_trust" == "true" &&
        "\${FAKE_SYSTEM_TRUST_FAIL:-false}" == "true" ]]; then
        # PackageKit has no foreground authorization context on current
        # macOS releases and can reject admin TrustSettings changes.
        echo "SecTrustSettingsSetTrustSettings: authorization denied" >&2
        exit 1
    fi
    # Import without touching real trust settings: SecTrustSettingsSetTrustSettings
    # can wait for SecurityAgent in non-interactive test sessions.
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
    printf '%s\n' "\$fingerprint" >>"$WORK/trust.marker"
    exit 0
fi
if [[ "\${1:-}" == "verify-cert" ]]; then
    cert="\${3:-}"
    [[ -n "\$cert" && -f "\$cert" ]] || exit 1
    fingerprint="\$(/usr/bin/openssl x509 -in "\$cert" -noout -fingerprint -sha256 |
        /usr/bin/sed -n 's/^[^=]*=//p' | /usr/bin/tr -d ':' |
        /usr/bin/tr '[:lower:]' '[:upper:]')"
    /usr/bin/grep -Fxq "\$fingerprint" "$WORK/trust.marker" 2>/dev/null
    exit \$?
fi
if [[ "\${1:-}" == "delete-certificate" ]]; then
    fingerprint="\${3:-}"
    /usr/bin/security "\$@" >/dev/null 2>&1 || true
    if [[ -f "$WORK/trust.marker" && -n "\$fingerprint" ]]; then
        /usr/bin/grep -Fvx "\$fingerprint" "$WORK/trust.marker" >"$WORK/trust.marker.tmp" || true
        /bin/mv "$WORK/trust.marker.tmp" "$WORK/trust.marker"
    fi
    exit 0
fi
exec /usr/bin/security "\$@"
EOF

cat >"$WORK/fakebin/launchctl" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "asuser" ]]; then
    shift 2
    exec "$@"
fi
if [[ "${1:-}" == "print" && "${2:-}" == gui/* ]]; then
    [[ "${FAKE_GRAPHICAL_SESSION:-true}" == "true" ]] || exit 1
fi
exit 0
EOF

cat >"$WORK/fakebin/visudo" <<'EOF'
#!/bin/bash
exit 0
EOF

cat >"$WORK/fakebin/install" <<'EOF'
#!/bin/bash
# Strip -o/-g ownership flags so non-root test runs succeed.
args=()
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        -o|-g) shift 2 ;;
        *) args+=("$1"); shift ;;
    esac
done
exec /usr/bin/install "${args[@]}"
EOF

cat >"$WORK/fakebin/chown" <<'EOF'
#!/bin/bash
exit 0
EOF

cat >"$WORK/fakebin/logger" <<'EOF'
#!/bin/bash
exit 0
EOF

OPEN_LOG="$WORK/open.log"
USER_TMPDIR="$WORK/user-tmpdir"
EXPECTED_OPEN_ARGS="--env AGENTICGUARD_DEFER_USER_SCAN=1 -a $WORK/Applications/AgenticGuard.app"
EXPECTED_UPGRADE_ARGS="-a $WORK/Applications/AgenticGuard.app"
mkdir -p "$WORK/Applications/AgenticGuard.app" "$USER_TMPDIR"
mkdir -p "$WORK/PKInstallSandbox.TEST/tmp"

cat >"$WORK/fakebin/open" <<EOF
#!/bin/bash
printf 'TMPDIR=%s ARGS=%s\n' "\${TMPDIR:-<unset>}" "\$*" >>"$OPEN_LOG"
exit 0
EOF

cat >"$WORK/fakebin/sudo" <<'EOF'
#!/bin/bash
while [[ $# -gt 0 ]]; do
    case "$1" in
        -n) shift ;;
        -u) shift 2 ;;
        *) break ;;
    esac
done
exec "$@"
EOF

cat >"$WORK/fakebin/getconf" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "DARWIN_USER_TEMP_DIR" ]]; then
    if [[ "\${FAKE_GETCONF_FAIL:-false}" == "true" ]]; then
        exit 1
    fi
    printf '%s\n' "\${FAKE_GETCONF_OUT:-$USER_TMPDIR}"
    exit 0
fi
exec /usr/bin/getconf "\$@"
EOF

CONSOLE_TEST_USER="$(/usr/bin/id -un)"
if [[ -z "$CONSOLE_TEST_USER" || "$CONSOLE_TEST_USER" == "root" ]]; then
    CONSOLE_TEST_USER="testconsole"
fi
cat >"$WORK/fakebin/stat" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "-f" && "\${3:-}" == "/dev/console" ]]; then
    case "\${2:-}" in
        %Su) printf '%s\n' "$CONSOLE_TEST_USER"; exit 0 ;;
        %u) printf '501\n'; exit 0 ;;
    esac
fi
if [[ "\${1:-}" == "-f" && "\${2:-}" == "%u" && "\${3:-}" == "$USER_TMPDIR" ]]; then
    printf '%s\n' "\${FAKE_USER_TMPDIR_UID:-501}"
    exit 0
fi
exec /usr/bin/stat "\$@"
EOF

cat >"$WORK/usr/local/agenticguard/bin/guard" <<EOF
#!/bin/bash
set -euo pipefail
printf '%s\n' "\$*" >>"$GUARD_LOG"
if [[ "\${1:-}" == "local-mitm" && "\${2:-}" == "init" ]]; then
    dir=""
    while [[ "\$#" -gt 0 ]]; do
        if [[ "\$1" == "--dir" ]]; then
            dir="\${2:-}"
            shift 2
        else
            shift
        fi
    done
    [[ -n "\$dir" && -n "\${FAKE_LOCAL_MITM_CA:-}" ]] || exit 2
    /bin/mkdir -p "\$dir"
    /bin/cp "\$FAKE_LOCAL_MITM_CA" "\$dir/local-mitm-ca.crt"
    exit 0
fi
if [[ "\${1:-}" == "install" ]]; then
    prev=""
    for arg in "\$@"; do
        if [[ "\$prev" == "--mitm-ca" ]]; then
            /usr/bin/openssl x509 -in "\$arg" -noout -fingerprint -sha256 |
                /usr/bin/sed -n 's/^[^=]*=//p' |
                /usr/bin/tr -d ':' |
                /usr/bin/tr '[:lower:]' '[:upper:]' >"$GUARD_MITM_SHA_LOG"
        fi
        prev="\$arg"
    done
    if [[ "\${FAKE_GUARD_INSTALL_FAIL:-false}" == "true" ]]; then
        exit 1
    fi
fi
exit 0
EOF

cat >"$WORK/usr/local/agenticguard/bin/agenticguard-control" <<'EOF'
#!/bin/bash
exit 0
EOF

chmod 0755 \
    "$WORK/fakebin/security" \
    "$WORK/fakebin/launchctl" \
    "$WORK/fakebin/visudo" \
    "$WORK/fakebin/install" \
    "$WORK/fakebin/chown" \
    "$WORK/fakebin/logger" \
    "$WORK/fakebin/open" \
    "$WORK/fakebin/sudo" \
    "$WORK/fakebin/getconf" \
    "$WORK/fakebin/stat" \
    "$WORK/usr/local/agenticguard/bin/guard" \
    "$WORK/usr/local/agenticguard/bin/agenticguard-control"

export AGENTICGUARD_CONSOLE_UID=501
export AGENTICGUARD_CONSOLE_HOME="$WORK/home"
export AGENTICGUARD_CONSOLE_KEYCHAIN="$KEYCHAIN"
export AGENTICGUARD_LAUNCHCTL_BIN="$WORK/fakebin/launchctl"
export AGENTICGUARD_CONSOLE_SECURITY_BIN="$WORK/fakebin/security"
export AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security"
export AGENTICGUARD_CURL_CA_BUNDLE="$WORK/etc-ssl/cert.pem"
export AGENTICGUARD_CA_BACKUP_DIR="$WORK/ca-backups"
export AGENTICGUARD_SKIP_USER_CA_LAUNCH_AGENT=true
mkdir -p "$(dirname "$AGENTICGUARD_CURL_CA_BUNDLE")"
cp /etc/ssl/cert.pem "$AGENTICGUARD_CURL_CA_BUNDLE"

# Create sandboxed copy of the real postinstall script targeting only $WORK.
sed \
    -e "s|^BIN=.*|BIN=\"$WORK/usr/local/agenticguard/bin/guard\"|" \
    -e "s|^CONTROL=.*|CONTROL=\"$WORK/usr/local/agenticguard/bin/agenticguard-control\"|" \
    -e "s|^ENV_FILE=.*|ENV_FILE=\"$WORK/usr/local/agenticguard/config/install.env\"|" \
    -e "s|^STATE_FILE=.*|STATE_FILE=\"$WORK/app-support/guard-state.json\"|" \
    -e "s|^LAUNCH_DIR=.*|LAUNCH_DIR=\"$WORK/launch-daemons\"|" \
    -e "s|^USER_CA_PLIST=.*|USER_CA_PLIST=\"$WORK/user-ca-plist\"|" \
    -e "s|^SUDOERS_FILE=.*|SUDOERS_FILE=\"$WORK/sudoers.d/agenticguard\"|" \
    -e "s|^ACCESS_PENDING_FILE=.*|ACCESS_PENDING_FILE=\"$WORK/app-support/tcc-onboarding-pending\"|" \
    -e "s|^ACCESS_ACK_FILE=.*|ACCESS_ACK_FILE=\"$WORK/app-support/tcc-onboarding-complete\"|" \
    -e "s|^SYSTEM_KEYCHAIN=.*|SYSTEM_KEYCHAIN=\"$KEYCHAIN\"|" \
    -e "s|/var/tmp/agenticguard-|$WORK/var-tmp/agenticguard-|g" \
    -e "s|/usr/bin/security|$WORK/fakebin/security|g" \
    -e "s|/bin/launchctl|$WORK/fakebin/launchctl|g" \
    -e "s|/usr/sbin/visudo|$WORK/fakebin/visudo|g" \
    -e "s|/usr/bin/install|$WORK/fakebin/install|g" \
    -e "s|/usr/bin/open|$WORK/fakebin/open|g" \
    -e "s|/usr/bin/sudo|$WORK/fakebin/sudo|g" \
    -e "s|/usr/bin/getconf|$WORK/fakebin/getconf|g" \
    -e "s|/usr/bin/stat|$WORK/fakebin/stat|g" \
    -e "s|/Applications/AgenticGuard.app|$WORK/Applications/AgenticGuard.app|g" \
    "$POSTINSTALL" >"$WORK/scripts/postinstall"
chmod 0755 "$WORK/scripts/postinstall"

# Seed mTLS file and install.env matching packaging/macos/build-pkg.sh (both
# GUARD_TRANSPORT_CA and GUARD_MITM_CA pointing to combined ca.pem).
touch "$WORK/usr/local/agenticguard/config/certs/mtls.pem"
cat >"$WORK/usr/local/agenticguard/config/install.env" <<EOF
GUARD_LISTEN='127.0.0.1:18080'
GUARD_UI_LISTEN='127.0.0.1:18081'
GUARD_BRIDGE_SOCKET='$WORK/app-support/guard.sock'
GUARD_GATEWAY='127.0.0.1:8443'
GUARD_GATEWAY_SERVER_NAME='localhost'
GUARD_TRANSPORT_CA='$WORK/usr/local/agenticguard/config/certs/ca.pem'
GUARD_CLIENT_CERT='$WORK/usr/local/agenticguard/config/certs/mtls.pem'
GUARD_CLIENT_KEY='$WORK/usr/local/agenticguard/config/certs/mtls.pem'
GUARD_MITM_CA='$WORK/usr/local/agenticguard/config/certs/ca.pem'
GUARD_APP_ID='com.openai.codex'
GUARD_TEAM_ID=''
GUARD_PROCESS_PATH=''
GUARD_INSTALL_CA='true'
GUARD_HEARTBEAT_INTERVAL='5s'
GUARD_HEARTBEAT_TIMEOUT='10s'
GUARD_HEARTBEAT_FAILURES='3'
GUARD_GATEWAY_CONNECT_RETRIES='2'
GUARD_ASSET_DISCOVERY='true'
GUARD_ASSET_INTERVAL='30s'
GUARD_ASSET_FULL_INTERVAL='15m'
GUARD_ASSET_TIMEOUT='5m'
GUARD_ASSET_CPU_BUDGET='5'
GUARD_STATE_DB='$WORK/app-support/guard.db'
GUARD_DB_MAX_BYTES='805306368'
GUARD_DB_RETENTION='168h'
GUARD_DB_RETAIN_SESSIONS='0'
EOF

# Pre-install both MITM CA and Transport CA into the test keychain (simulating
# a machine that already imported .agcred before reinstalling .pkg).
agenticguard_install_root_ca "$MITM_CA" "$MITM_NAME" "$KEYCHAIN"
agenticguard_install_root_ca "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN"

assert_no_leaked_temp_files() {
    local leaked
    leaked="$(find "$WORK/var-tmp" -mindepth 1 2>/dev/null || true)"
    [[ -z "$leaked" ]] || fail "postinstall leaked temp files: $leaked"
}

# Case 1 & 2: Reinstall succeeds in BOTH PEM orders (MITM-first and Transport-
# first), skips security add-trusted-cert, passes single MITM CA to guard
# install, tolerates status 44 from console keychain, and cleans temp files.
for order in mitm-first transport-first; do
    : >"$SECURITY_LOG"
    : >"$GUARD_LOG"
    : >"$GUARD_MITM_SHA_LOG"
    : >"$NODE_CA_LOG"
    : >"$OPEN_LOG"
    if [[ "$order" == "mitm-first" ]]; then
        cat "$MITM_CA" "$TRANSPORT_CA" >"$WORK/usr/local/agenticguard/config/certs/ca.pem"
    else
        cat "$TRANSPORT_CA" "$MITM_CA" >"$WORK/usr/local/agenticguard/config/certs/ca.pem"
    fi
    TMPDIR="/private/tmp/PKInstallSandbox.TEST/tmp" \
        PATH="$WORK/fakebin:$PATH" \
        AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
        FAKE_CONSOLE_MISSING=true \
        /bin/bash "$WORK/scripts/postinstall"

    grep -q '^add-trusted-cert ' "$SECURITY_LOG" &&
        fail "postinstall unexpectedly called add-trusted-cert on $order reinstall"
    grep -q -- '--install-ca=false' "$GUARD_LOG" ||
        fail "postinstall did not reuse preexisting MITM CA on $order reinstall"
    grep -q -- '--start-at-load=false' "$GUARD_LOG" ||
        fail "postinstall bypassed watchdog-controlled Guard boot recovery on $order reinstall"
    [[ "$(plutil -extract AbandonProcessGroup raw -o - "$WORK/launch-daemons/com.agenticguard.network-safety.plist")" == "true" ]] ||
        fail "postinstall did not preserve Guard children started by network-safety"
    [[ "$(cat "$GUARD_MITM_SHA_LOG")" == "$MITM_SHA256" ]] ||
        fail "guard install did not receive extracted MITM CA on $order reinstall"
    [[ "$(cat "$NODE_CA_LOG")" == "$WORK/usr/local/agenticguard/config/certs/ca.pem" ]] ||
        fail "node-extra-ca did not receive full ca.pem bundle on $order reinstall (got: $(cat "$NODE_CA_LOG"))"
    grep -Fqx "TMPDIR=$USER_TMPDIR ARGS=$EXPECTED_OPEN_ARGS" "$OPEN_LOG" ||
        fail "postinstall did not restore console user TMPDIR when launching Desktop app on $order reinstall: $(cat "$OPEN_LOG")"
    grep -q 'PKInstallSandbox' "$OPEN_LOG" &&
        fail "postinstall leaked PKInstallSandbox TMPDIR to open on $order reinstall: $(cat "$OPEN_LOG")"
    assert_no_leaked_temp_files
done

# Case 3: Single-cert MITM-only ca.pem must abort before calling add-trusted-cert
# and clean up MITM_CA_TEMP via cleanup_failure.
: >"$SECURITY_LOG"
cp "$MITM_CA" "$WORK/usr/local/agenticguard/config/certs/ca.pem"
if PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"; then
    fail "postinstall unexpectedly succeeded with MITM-only ca.pem"
fi
grep -q '^add-trusted-cert ' "$SECURITY_LOG" &&
    fail "postinstall called add-trusted-cert for missing Transport CA in single-cert ca.pem"
assert_no_leaked_temp_files

# Case 4: CA rotation (T1 pre-existing, T2 newly added) followed by a later
# postinstall failure must roll back ONLY T2 while preserving pre-existing T1.
: >"$SECURITY_LOG"
: >"$GUARD_LOG"
cat "$MITM_CA" "$TRANSPORT_CA" "$TRANSPORT_CA_2" >"$WORK/usr/local/agenticguard/config/certs/ca.pem"
if PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    FAKE_GUARD_INSTALL_FAIL=true \
    /bin/bash "$WORK/scripts/postinstall"; then
    fail "postinstall unexpectedly succeeded when guard install failed"
fi
[[ -s "$GUARD_LOG" ]] ||
    fail "guard install was not invoked in Case 4 (rollback path not exercised)"
grep -q '^add-trusted-cert ' "$SECURITY_LOG" ||
    fail "Case 4 did not add T2 before guard install failure"
grep -q "^delete-certificate -Z $T2_SHA1 " "$SECURITY_LOG" ||
    fail "Case 4 rollback did not delete newly added T2 ($T2_SHA1)"
grep -q "^delete-certificate -Z $T1_SHA1 " "$SECURITY_LOG" &&
    fail "Case 4 rollback unexpectedly attempted to delete pre-existing T1 ($T1_SHA1)"
agenticguard_certificate_present "$TRANSPORT_CA" "$TRANSPORT_NAME" "$KEYCHAIN" ||
    fail "postinstall rollback deleted pre-existing T1"
agenticguard_certificate_present "$TRANSPORT_CA_2" "$TRANSPORT_NAME" "$KEYCHAIN" &&
    fail "postinstall rollback failed to remove newly added T2"
assert_no_leaked_temp_files
[[ ! -e "$WORK/launch-daemons/com.agenticguard.network-safety.plist" ]] ||
    fail "postinstall rollback left the network-safety daemon plist"
[[ ! -e "$WORK/launch-daemons/com.agenticguard.network-fence.plist" ]] ||
    fail "postinstall rollback left the network-fence daemon plist"
[[ ! -e "$WORK/user-ca-plist" ]] ||
    fail "postinstall rollback left the user CA LaunchAgent"

# Case 4b: A clean standalone install must not fail when PackageKit cannot
# change administrator TrustSettings without foreground authorization. Guard
# still starts and performs its own fail-open trust verification.
cp -p "$WORK/usr/local/agenticguard/config/install.env" "$WORK/install.env.saved"
cat >>"$WORK/usr/local/agenticguard/config/install.env" <<EOF
GUARD_LOCAL_MITM_DIR='$WORK/local-mitm'
GUARD_MITM_CA='$WORK/local-mitm/local-mitm-ca.crt'
EOF
rm -f "$WORK/usr/local/agenticguard/config/certs/ca.pem"
LOCAL_MITM_CA="$WORK/local-mitm-source.crt"
make_ca "$LOCAL_MITM_CA" "$WORK/local-mitm-source.key" "$MITM_NAME"
: >"$SECURITY_LOG"
: >"$GUARD_LOG"
: >"$OPEN_LOG"
: >"$NODE_CA_LOG"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    FAKE_LOCAL_MITM_CA="$LOCAL_MITM_CA" \
    FAKE_SYSTEM_TRUST_FAIL=true \
    /bin/bash "$WORK/scripts/postinstall"
grep -q '^add-trusted-cert .* -d .*' "$SECURITY_LOG" ||
    fail "clean standalone install did not attempt system CA trust"
grep -q -- 'local-mitm init ' "$GUARD_LOG" ||
    fail "clean standalone install did not initialize the local MITM CA"
[[ "$(cat "$NODE_CA_LOG")" == "$WORK/local-mitm/local-mitm-ca.crt" ]] ||
    fail "clean standalone install did not configure the local Codex/Node CA environment"
assert_no_leaked_temp_files
cp -p "$WORK/install.env.saved" "$WORK/usr/local/agenticguard/config/install.env"

# Case 5: Pending CA/mTLS first-install path must restore console user TMPDIR
# when DARWIN_USER_TEMP_DIR is valid, and fall back to unsetting TMPDIR when
# lookup fails or returns a root-owned directory (Issue #14).
: >"$OPEN_LOG"
rm -f "$WORK/usr/local/agenticguard/config/certs/ca.pem"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"
grep -Fqx "TMPDIR=$USER_TMPDIR ARGS=$EXPECTED_OPEN_ARGS" "$OPEN_LOG" ||
    fail "pending onboarding path did not restore console user TMPDIR when launching Desktop app: $(cat "$OPEN_LOG")"
grep -q 'PKInstallSandbox' "$OPEN_LOG" &&
    fail "pending onboarding path leaked PKInstallSandbox TMPDIR to open: $(cat "$OPEN_LOG")"
assert_no_leaked_temp_files

: >"$OPEN_LOG"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    FAKE_GETCONF_FAIL=true \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"
grep -Fqx "TMPDIR=<unset> ARGS=$EXPECTED_OPEN_ARGS" "$OPEN_LOG" ||
    fail "pending onboarding fallback did not unset TMPDIR when getconf failed: $(cat "$OPEN_LOG")"
grep -q 'PKInstallSandbox' "$OPEN_LOG" &&
    fail "pending onboarding fallback leaked PKInstallSandbox TMPDIR: $(cat "$OPEN_LOG")"
assert_no_leaked_temp_files

: >"$OPEN_LOG"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    FAKE_USER_TMPDIR_UID=0 \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"
grep -Fqx "TMPDIR=<unset> ARGS=$EXPECTED_OPEN_ARGS" "$OPEN_LOG" ||
    fail "pending onboarding did not reject root-owned DARWIN_USER_TEMP_DIR: $(cat "$OPEN_LOG")"
grep -q 'PKInstallSandbox' "$OPEN_LOG" &&
    fail "pending onboarding leaked PKInstallSandbox TMPDIR on root-owned fallback: $(cat "$OPEN_LOG")"
assert_no_leaked_temp_files

# A non-root console owner without an Aqua launchd domain is still headless.
# Installation must keep Guard and daemons running without opening a GUI.
: >"$OPEN_LOG"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    FAKE_GRAPHICAL_SESSION=false \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"
[[ ! -s "$OPEN_LOG" ]] ||
    fail "postinstall launched Desktop without a graphical console session: $(cat "$OPEN_LOG")"
assert_no_leaked_temp_files

# An authorized installation that is upgraded must keep the existing privacy
# grant and resume scanning immediately instead of inheriting the first-install
# defer flag forever.
printf '%s\n' "macos-full-disk-access-v3" \
    >"$WORK/app-support/tcc-onboarding-complete"
: >"$OPEN_LOG"
TMPDIR="$WORK/PKInstallSandbox.TEST/tmp" \
    PATH="$WORK/fakebin:$PATH" \
    AGENTICGUARD_SECURITY_BIN="$WORK/fakebin/security" \
    /bin/bash "$WORK/scripts/postinstall"
grep -Fqx "TMPDIR=$USER_TMPDIR ARGS=$EXPECTED_UPGRADE_ARGS" "$OPEN_LOG" ||
    fail "authorized upgrade did not resume Desktop scanning: $(cat "$OPEN_LOG")"
assert_no_leaked_temp_files

echo "postinstall CA reinstall tests passed"
