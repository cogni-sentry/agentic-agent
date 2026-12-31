#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
FENCE="$ROOT_DIR/packaging/macos/bin/agenticguard-network-fence"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-network-fence.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/curl" <<'EOF'
#!/bin/bash
[[ "${AGENTICGUARD_FAKE_FENCE_HEALTHY:-true}" == "true" ]]
EOF
cat >"$WORK/sleep" <<'EOF'
#!/bin/bash
exit 0
EOF
cat >"$WORK/networksetup" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_FENCE_NETWORK_LOG:?}"
if [[ "${1:-}" == "-listallnetworkservices" ]]; then
    printf 'An asterisk (*) denotes that a network service is disabled.\n'
    printf 'Wi-Fi\n'
elif [[ "${1:-}" == -get*proxy ]]; then
    cat <<PROXY
Enabled: Yes
Server: 127.0.0.1
Port: 18080
PROXY
fi
EOF
cat >"$WORK/pgrep" <<'EOF'
#!/bin/bash
printf '%s\n' "${AGENTICGUARD_FAKE_FENCE_PID-424242}"
EOF
cat >"$WORK/kill" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_FENCE_KILL_LOG:?}"
if [[ "$1" == "-0" ]]; then
    exit 1
fi
exit 0
EOF
cat >"$WORK/pfctl" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_FENCE_PF_LOG:?}"
echo "No ALTQ support in kernel"
echo "ALTQ related functions disabled"
if [[ "$*" == *"-sr"* && -e "${AGENTICGUARD_FAKE_FENCE_ACTIVE:?}" ]]; then
    echo "block drop quick all"
    exit 0
fi
if [[ "$*" == *"-sn"* && -e "${AGENTICGUARD_FAKE_FENCE_NAT_ACTIVE:?}" ]]; then
    echo "rdr pass on lo0 inet proto tcp from any to any -> 127.0.0.2 port 18082"
    exit 0
fi
if [[ "$*" == *"-F all"* ]]; then
    if [[ "${AGENTICGUARD_FAKE_FENCE_FAIL_FIRST:-false}" == "true" &&
        ! -e "${AGENTICGUARD_FAKE_FENCE_FAILED_ONCE:?}" ]]; then
        touch "${AGENTICGUARD_FAKE_FENCE_FAILED_ONCE:?}"
        exit 1
    fi
    rm -f "${AGENTICGUARD_FAKE_FENCE_ACTIVE:?}"
    rm -f "${AGENTICGUARD_FAKE_FENCE_NAT_ACTIVE:?}"
fi
exit 0
EOF
cat >"$WORK/ifconfig" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_FENCE_IFCONFIG_LOG:?}"
exit 0
EOF
chmod 0755 "$WORK/curl" "$WORK/sleep" "$WORK/pfctl" \
    "$WORK/networksetup" "$WORK/pgrep" "$WORK/kill" "$WORK/ifconfig"

export AGENTICGUARD_FENCE_CURL="$WORK/curl"
export AGENTICGUARD_FENCE_PFCTL="$WORK/pfctl"
export AGENTICGUARD_FENCE_IFCONFIG="$WORK/ifconfig"
export AGENTICGUARD_FENCE_SLEEP="$WORK/sleep"
export AGENTICGUARD_FENCE_NETWORKSETUP="$WORK/networksetup"
export AGENTICGUARD_FENCE_PGREP="$WORK/pgrep"
export AGENTICGUARD_FENCE_KILL="$WORK/kill"
export AGENTICGUARD_FENCE_NEW_GUARD_GRACE_SECONDS=0
export AGENTICGUARD_FENCE_LOCK_DIR="$WORK/runtime/fence.lock"
export AGENTICGUARD_FENCE_ANCHOR_FILE="$WORK/runtime/pf-anchor"
export AGENTICGUARD_FENCE_SYSTEM_PROXY_STATE_FILE="$WORK/runtime/managed-system-proxy.tsv"
export AGENTICGUARD_FENCE_STARTUP_MARKER="$WORK/runtime/guard-startup"
mkdir -p "$WORK/runtime"
printf '%s\n' 'com.apple/agenticguard-0123456789abcdef' >"$AGENTICGUARD_FENCE_ANCHOR_FILE"
export AGENTICGUARD_FAKE_FENCE_PF_LOG="$WORK/pfctl.log"
export AGENTICGUARD_FAKE_FENCE_ACTIVE="$WORK/pf-active"
export AGENTICGUARD_FAKE_FENCE_NAT_ACTIVE="$WORK/pf-nat-active"
export AGENTICGUARD_FAKE_FENCE_FAILED_ONCE="$WORK/failed-once"
export AGENTICGUARD_FAKE_FENCE_KILL_LOG="$WORK/kill.log"
export AGENTICGUARD_FAKE_FENCE_NETWORK_LOG="$WORK/networksetup.log"
export AGENTICGUARD_FAKE_FENCE_IFCONFIG_LOG="$WORK/ifconfig.log"

: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=true "$FENCE"
[[ ! -s "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ]] ||
    { echo "healthy local Guard triggered emergency cleanup" >&2; exit 1; }

touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE"
grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" \
    "$AGENTICGUARD_FAKE_FENCE_PF_LOG"
if grep -Fq -- "-a com.apple/agenticguard -F all" "$AGENTICGUARD_FAKE_FENCE_PF_LOG"; then
    echo "fence touched the legacy shared AgenticGuard anchor" >&2
    exit 1
fi
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "unhealthy local Guard left PF anchors active" >&2; exit 1; }

# A manually reopened Guard has no lifecycle-controller marker. Once the
# observer sees a new PID, it must allow the bounded startup window even when
# PF has already been installed, then still fail open after that window.
: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FENCE_NEW_GUARD_GRACE_SECONDS=45 \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=1 \
    AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE" --observe
if grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" \
    "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ||
    [[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]]; then
    { echo "observer cleared PF during a newly started Guard grace window" >&2; exit 1; }
fi

# A partially cleared anchor can retain rdr while filter rules are empty.
# The emergency fence must still detect and remove that redirection table.
touch "$AGENTICGUARD_FAKE_FENCE_NAT_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE"
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_NAT_ACTIVE" ]] ||
    { echo "unhealthy local Guard left PF redirection rules active" >&2; exit 1; }

# An isolated instance can use its own loopback alias. The configured address
# must be cleared without touching the production 127.0.0.2 listener.
: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FENCE_REDIRECT_IP=127.0.0.3 \
    AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE"
grep -Fq -- "-k 0.0.0.0/0 -k 127.0.0.3" "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ||
    { echo "fence did not clear the configured isolated redirect address" >&2; exit 1; }
if grep -Fq -- "127.0.0.2" "$AGENTICGUARD_FAKE_FENCE_PF_LOG"; then
    echo "isolated fence touched the production redirect address" >&2
    exit 1
fi

: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FAKE_FENCE_FAIL_FIRST=true "$FENCE"
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "emergency fence did not retry a failed PF cleanup" >&2; exit 1; }

# A stale lock must not permanently disable the emergency path.
mkdir -p "$AGENTICGUARD_FENCE_LOCK_DIR"
printf '999999\n' >"$AGENTICGUARD_FENCE_LOCK_DIR/owner"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE"
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "stale fence lock disabled emergency cleanup" >&2; exit 1; }

# Without a valid current-terminal lease the observer must not guess at
# ownership or terminate loopback states. It simply has no managed rules to
# clean up.
rm -f "$AGENTICGUARD_FENCE_ANCHOR_FILE"
: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
: >"$AGENTICGUARD_FAKE_FENCE_IFCONFIG_LOG"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FAKE_FENCE_PID='' "$FENCE"
[[ ! -s "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ]] ||
    { echo "fence touched PF without a current-terminal anchor lease" >&2; exit 1; }
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FAKE_FENCE_PID='' \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=1 "$FENCE" --observe
[[ ! -s "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ]] ||
    { echo "observer touched PF without a current-terminal anchor lease" >&2; exit 1; }
if grep -Fq -- "lo0 -alias 127.0.0.2" "$AGENTICGUARD_FAKE_FENCE_IFCONFIG_LOG"; then
    echo "observer removed a shared loopback alias without owning a PF lease" >&2
    exit 1
fi

# A live lifecycle controller performing a bounded Guard/PF handoff owns the
# startup window. The observer must not cancel the new Guard halfway through.
printf '%s %s\n' "$$" "$(date +%s)" >"$AGENTICGUARD_FENCE_STARTUP_MARKER"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=3 "$FENCE" --observe
[[ -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "observer cancelled a live Guard startup handoff" >&2; exit 1; }
rm -f "$AGENTICGUARD_FENCE_STARTUP_MARKER"

# One or two missed health probes must not trigger a PF teardown/rebuild loop.
printf '%s\n' 'com.apple/agenticguard-0123456789abcdef' >"$AGENTICGUARD_FENCE_ANCHOR_FILE"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=2 "$FENCE" --observe
[[ -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "observer cleared PF after a transient health miss" >&2; exit 1; }
if grep -Fq -- "-F all" "$AGENTICGUARD_FAKE_FENCE_PF_LOG"; then
    echo "observer issued PF cleanup after a transient health miss" >&2
    exit 1
fi
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=3 "$FENCE" --observe
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "observer did not clear PF after sustained health failure" >&2; exit 1; }

# Once Guard is gone there is no capture process left to preserve. The first
# failed health probe must clear the leased PF state without waiting for more
# transient-failure samples; a controller-owned startup takes the separate
# grace path tested above.
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
: >"$AGENTICGUARD_FAKE_FENCE_PF_LOG"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FAKE_FENCE_PID='' \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=1 "$FENCE" --observe
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "observer waited for repeated probes after Guard had exited" >&2; exit 1; }
grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" \
    "$AGENTICGUARD_FAKE_FENCE_PF_LOG" ||
    { echo "observer did not clear leased PF state after Guard exited" >&2; exit 1; }

# The independently scheduled observer must keep checking after an outage and
# clear newly installed rules on a later observation interval.
printf '%s\n' 'com.apple/agenticguard-0123456789abcdef' >"$AGENTICGUARD_FENCE_ANCHOR_FILE"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false \
    AGENTICGUARD_FENCE_UNRESPONSIVE_THRESHOLD=8 \
    AGENTICGUARD_FENCE_MAX_ITERATIONS=9 "$FENCE" --observe
[[ ! -e "$AGENTICGUARD_FAKE_FENCE_ACTIVE" ]] ||
    { echo "persistent network observer did not clear PF anchors" >&2; exit 1; }
grep -Fq -- "-TERM 424242" "$AGENTICGUARD_FAKE_FENCE_KILL_LOG" ||
    { echo "persistent network observer did not terminate an unresponsive Guard" >&2; exit 1; }
grep -Fq -- "-setwebproxystate Wi-Fi off" "$AGENTICGUARD_FAKE_FENCE_NETWORK_LOG" ||
    { echo "persistent network observer did not restore the managed system proxy" >&2; exit 1; }

# When an original system proxy was saved, emergency cleanup restores that
# exact upstream instead of merely disabling the Guard-owned proxy entry.
printf 'Wi-Fi\twebproxy\t127.0.0.1\t7890\n' >"$AGENTICGUARD_FENCE_SYSTEM_PROXY_STATE_FILE"
: >"$AGENTICGUARD_FAKE_FENCE_NETWORK_LOG"
touch "$AGENTICGUARD_FAKE_FENCE_ACTIVE"
AGENTICGUARD_FAKE_FENCE_HEALTHY=false "$FENCE"
grep -Fq -- "-setwebproxy Wi-Fi 127.0.0.1 7890" "$AGENTICGUARD_FAKE_FENCE_NETWORK_LOG" ||
    { echo "network fence disabled the original proxy instead of restoring it" >&2; exit 1; }
grep -Fq -- "-setwebproxystate Wi-Fi on" "$AGENTICGUARD_FAKE_FENCE_NETWORK_LOG" ||
    { echo "network fence did not re-enable the restored original proxy" >&2; exit 1; }
[[ ! -e "$AGENTICGUARD_FENCE_SYSTEM_PROXY_STATE_FILE" ]] ||
    { echo "network fence retained restored system proxy state" >&2; exit 1; }

echo "network fence tests passed"
