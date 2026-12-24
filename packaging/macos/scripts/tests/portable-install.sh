#!/bin/bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "skip: portable-install.sh tests require macOS"
    exit 0
fi

REPO_ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
PORTABLE_INSTALL="$REPO_ROOT/packaging/macos/portable/install.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-portable-install-test.XXXXXX")"
chmod 0755 "$WORK"

cleanup() {
    chmod -R u+w "$WORK" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

mkdir -p \
    "$WORK/fakebin" \
    "$WORK/pkgdir" \
    "$WORK/Applications/AgenticGuard.app" \
    "$WORK/config" \
    "$WORK/user-tmpdir" \
    "$WORK/valid-custom-tmpdir" \
    "$WORK/unwritable-tmpdir" \
    "$WORK/root-owned-tmpdir"

chmod 0500 "$WORK/unwritable-tmpdir"
touch "$WORK/pkgdir/AgenticGuard-0.1.0.pkg"
touch "$WORK/config/credentials.pending"

OPEN_LOG="$WORK/open.log"
LAUNCHCTL_LOG="$WORK/launchctl.log"

cat >"$WORK/fakebin/id" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "-u" ]]; then
    printf '%s\n' "${FAKE_UID:-501}"
    exit 0
fi
exec /usr/bin/id "$@"
EOF

cat >"$WORK/fakebin/installer" <<'EOF'
#!/bin/bash
exit 0
EOF

cat >"$WORK/fakebin/osascript" <<'EOF'
#!/bin/bash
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

cat >"$WORK/fakebin/launchctl" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "asuser" ]]; then
    printf 'ASUSER=%s\n' "\$2" >>"$LAUNCHCTL_LOG"
    shift 2
    exec "\$@"
fi
if [[ "\${1:-}" == "print" && "\${2:-}" == gui/* ]]; then
    [[ "\${FAKE_GRAPHICAL_SESSION:-true}" == "true" ]] || exit 1
fi
exit 0
EOF

cat >"$WORK/fakebin/open" <<EOF
#!/bin/bash
printf 'TMPDIR=%s ARGS=%s\n' "\${TMPDIR:-<unset>}" "\$*" >>"$OPEN_LOG"
exit 0
EOF

cat >"$WORK/fakebin/pgrep" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "-x" && "${2:-}" == "agenticguard-desktop" ]]; then
    [[ "${FAKE_DESKTOP_RUNNING:-false}" == "true" ]]
    exit $?
fi
exec /usr/bin/pgrep "$@"
EOF

cat >"$WORK/fakebin/getconf" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "DARWIN_USER_TEMP_DIR" ]]; then
    if [[ "\${FAKE_GETCONF_FAIL:-false}" == "true" ]]; then
        exit 1
    fi
    printf '%s\n' "\${FAKE_GETCONF_OUT:-$WORK/user-tmpdir}"
    exit 0
fi
exec /usr/bin/getconf "\$@"
EOF

cat >"$WORK/fakebin/stat" <<EOF
#!/bin/bash
if [[ "\${1:-}" == "-f" && "\${2:-}" == "%u" ]]; then
    case "\${3:-}" in
        /dev/console)
            printf '%s\n' "\${FAKE_CONSOLE_UID:-501}"
            exit 0
            ;;
        "$WORK/user-tmpdir")
            printf '%s\n' "\${FAKE_USER_TMPDIR_UID:-501}"
            exit 0
            ;;
        "$WORK/valid-custom-tmpdir")
            printf '501\n'
            exit 0
            ;;
        "$WORK/unwritable-tmpdir")
            printf '501\n'
            exit 0
            ;;
        "$WORK/root-owned-tmpdir")
            printf '0\n'
            exit 0
            ;;
    esac
fi
exec /usr/bin/stat "\$@"
EOF

chmod 0755 \
    "$WORK/fakebin/id" \
    "$WORK/fakebin/installer" \
    "$WORK/fakebin/osascript" \
    "$WORK/fakebin/sudo" \
    "$WORK/fakebin/launchctl" \
    "$WORK/fakebin/open" \
    "$WORK/fakebin/pgrep" \
    "$WORK/fakebin/getconf" \
    "$WORK/fakebin/stat"

sed \
    -e "s|/usr/bin/id|$WORK/fakebin/id|g" \
    -e "s|/usr/sbin/installer|$WORK/fakebin/installer|g" \
    -e "s|/usr/bin/osascript|$WORK/fakebin/osascript|g" \
    -e "s|/usr/bin/sudo|$WORK/fakebin/sudo|g" \
    -e "s|/bin/launchctl|$WORK/fakebin/launchctl|g" \
    -e "s|/usr/bin/open|$WORK/fakebin/open|g" \
    -e "s|/usr/bin/pgrep|$WORK/fakebin/pgrep|g" \
    -e "s|/usr/bin/getconf|$WORK/fakebin/getconf|g" \
    -e "s|/usr/bin/stat|$WORK/fakebin/stat|g" \
    -e "s|/Applications/AgenticGuard.app|$WORK/Applications/AgenticGuard.app|g" \
    -e "s|/usr/local/agenticguard/config/credentials.pending|$WORK/config/credentials.pending|g" \
    "$PORTABLE_INSTALL" >"$WORK/pkgdir/install.sh"
chmod 0755 "$WORK/pkgdir/install.sh"

# Case 1: Running as root with PKInstallSandbox TMPDIR must switch to console
# UID via launchctl asuser and restore console user's DARWIN_USER_TEMP_DIR.
: >"$OPEN_LOG"
: >"$LAUNCHCTL_LOG"
FAKE_UID=0 \
    FAKE_CONSOLE_UID=501 \
    TMPDIR="/private/tmp/PKInstallSandbox.TEST/tmp" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
grep -Fqx "ASUSER=501" "$LAUNCHCTL_LOG" ||
    fail "root run did not launch via launchctl asuser 501: $(cat "$LAUNCHCTL_LOG")"
grep -Fqx "TMPDIR=$WORK/user-tmpdir ARGS=-a $WORK/Applications/AgenticGuard.app" "$OPEN_LOG" ||
    fail "root run did not restore console user TMPDIR: $(cat "$OPEN_LOG")"

# Case 2: Running as root when getconf returns a root-owned directory must
# reject it and fall back to TMPDIR=<unset> under launchctl asuser.
: >"$OPEN_LOG"
: >"$LAUNCHCTL_LOG"
FAKE_UID=0 \
    FAKE_CONSOLE_UID=501 \
    FAKE_GETCONF_OUT="$WORK/root-owned-tmpdir" \
    TMPDIR="/private/tmp/PKInstallSandbox.TEST/tmp" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
grep -Fqx "ASUSER=501" "$LAUNCHCTL_LOG" ||
    fail "root fallback run did not use launchctl asuser 501"
grep -Fqx "TMPDIR=<unset> ARGS=-a $WORK/Applications/AgenticGuard.app" "$OPEN_LOG" ||
    fail "root run did not reject root-owned DARWIN_USER_TEMP_DIR: $(cat "$OPEN_LOG")"

# Case 3: Running as root with no non-root console user skips GUI launch.
: >"$OPEN_LOG"
: >"$LAUNCHCTL_LOG"
FAKE_UID=0 \
    FAKE_CONSOLE_UID=0 \
    TMPDIR="/private/tmp/PKInstallSandbox.TEST/tmp" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
[[ ! -s "$OPEN_LOG" ]] ||
    fail "root run unexpectedly launched GUI app when console UID is 0: $(cat "$OPEN_LOG")"

# Case 4: Non-root run with unwritable or root-owned TMPDIR restores user's
# writable DARWIN_USER_TEMP_DIR.
for bad_tmp in "$WORK/unwritable-tmpdir" "$WORK/root-owned-tmpdir" "/private/tmp/PKInstallSandbox.TEST/tmp"; do
    : >"$OPEN_LOG"
    FAKE_UID=501 \
        TMPDIR="$bad_tmp" \
        /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
    grep -Fqx "TMPDIR=$WORK/user-tmpdir ARGS=-a $WORK/Applications/AgenticGuard.app" "$OPEN_LOG" ||
        fail "non-root run did not replace bad TMPDIR ($bad_tmp): $(cat "$OPEN_LOG")"
done

# Case 5: Non-root run with valid writable user-owned TMPDIR preserves it.
: >"$OPEN_LOG"
FAKE_UID=501 \
    TMPDIR="$WORK/valid-custom-tmpdir" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
grep -Fqx "TMPDIR=$WORK/valid-custom-tmpdir ARGS=-a $WORK/Applications/AgenticGuard.app" "$OPEN_LOG" ||
    fail "non-root run did not preserve valid writable TMPDIR: $(cat "$OPEN_LOG")"

# Case 6: An SSH/headless install has no GUI launchd domain and must not create
# a hidden Desktop process.
: >"$OPEN_LOG"
FAKE_UID=501 \
    FAKE_GRAPHICAL_SESSION=false \
    TMPDIR="$WORK/valid-custom-tmpdir" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
[[ ! -s "$OPEN_LOG" ]] ||
    fail "portable install launched Desktop without a graphical session: $(cat "$OPEN_LOG")"

# Case 7: postinstall already launched the replacement Desktop. The portable
# wrapper must not open a second instance and race Tauri's instance handoff.
: >"$OPEN_LOG"
: >"$LAUNCHCTL_LOG"
FAKE_UID=501 \
    FAKE_DESKTOP_RUNNING=true \
    TMPDIR="$WORK/valid-custom-tmpdir" \
    /bin/bash "$WORK/pkgdir/install.sh" >/dev/null
[[ ! -s "$OPEN_LOG" && ! -s "$LAUNCHCTL_LOG" ]] ||
    fail "portable install opened a second Desktop instance: open=$(cat "$OPEN_LOG") launchctl=$(cat "$LAUNCHCTL_LOG")"

echo "portable install tests passed"
