#!/bin/bash
set -Eeuo pipefail

# This suite exercises the macOS PF lifecycle matrix.

ROOT_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"
CONTROL="$ROOT_DIR/packaging/macos/bin/agenticguard-control"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-control-test.XXXXXX")"
if [[ "${KEEP_WORK:-false}" == "true" ]]; then
    trap 'echo "kept: $WORK" >&2' EXIT
else
    trap 'rm -rf "$WORK"' EXIT
fi

mkdir -p "$WORK/runtime" "$WORK/logs" "$WORK/src"

assert_default_network_intercept() {
    if grep -Eq -- '^--network-intercept=(true|false)$' "$WORK/guard.args"; then
        echo "Guard must use its default network interception without an explicit override" >&2
        exit 1
    fi
}

cat >"$WORK/src/main.go" <<'EOF'
package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	arguments := strings.Join(os.Args[1:], "\n")
	if path := os.Getenv("AGENTICGUARD_FAKE_ARGS"); path != "" {
		_ = os.WriteFile(path, []byte(arguments), 0o600)
	}
	if strings.Contains(arguments, "--network-intercept-capture=true") {
		if path := os.Getenv("AGENTICGUARD_FAKE_PF_ACTIVE_FILE"); path != "" {
			_ = os.WriteFile(path, []byte("active\n"), 0o600)
		}
	}
	if runtime := os.Getenv("AGENTICGUARD_RUNTIME_DIR"); runtime != "" {
		_ = os.MkdirAll(runtime, 0o700)
		_ = os.WriteFile(
			filepath.Join(runtime, "pf-anchor"),
			[]byte("com.apple/agenticguard-0123456789abcdef\n"),
			0o600,
		)
	}
	for {
		time.Sleep(time.Second)
	}
}
EOF
(
    cd "$WORK/src"
    GO111MODULE=off go build -o "$WORK/fake-guard" .
)

cat >"$WORK/fake-curl" <<'EOF'
#!/bin/bash
if [[ -n "${AGENTICGUARD_FAKE_CURL_LOG:-}" ]]; then
    printf '%s\n' "$*" >>"$AGENTICGUARD_FAKE_CURL_LOG"
fi
if [[ "$*" == *"/api/control-status"* ]]; then
    if grep -Fxq -- "--network-intercept-capture=true" "${AGENTICGUARD_FAKE_ARGS:-/dev/null}"; then
        printf '{"network_intercept_configured":true,"network_intercept_ready":true}\n'
    else
        printf '{"network_intercept_configured":false,"network_intercept_ready":false}\n'
    fi
    exit 0
fi
if [[ "$*" == *"--proxy"* && "$*" == *"https://"* ]]; then
    if [[ "$*" == *"--proxy http://127.0.0.1:18080"* ]]; then
        [[ "${AGENTICGUARD_FAKE_DATA_PATH_READY:-true}" == "true" ]]
    else
        [[ "${AGENTICGUARD_FAKE_SYSTEM_PROXY_PATH_READY:-true}" == "true" ]]
    fi
    exit
fi
if [[ "$*" == *"https://"* && "$*" != *"/healthz"* ]]; then
    if [[ "${AGENTICGUARD_DIRECT_BASELINE_PROBE:-}" == "1" ]]; then
        if [[ -n "${AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE:-}" ]]; then
            index=0
            if [[ -r "${AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE_FILE:?}" ]]; then
                IFS= read -r index <"${AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE_FILE}"
            fi
            [[ "$index" =~ ^[0-9]+$ ]] || index=0
            read -r -a outcomes <<<"${AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE}"
            outcome="${outcomes[$((index % ${#outcomes[@]}))]}"
            printf '%s\n' "$((index + 1))" \
                >"${AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE_FILE:?}"
            [[ "$outcome" == "true" ]]
            exit
        fi
        [[ "${AGENTICGUARD_FAKE_DIRECT_BASELINE_READY:-true}" == "true" ]]
        exit
    fi
        if [[ -n "${AGENTICGUARD_FAKE_TRANSPARENT_CALL_COUNT_FILE:-}" ]]; then
            calls=0
            if [[ -r "$AGENTICGUARD_FAKE_TRANSPARENT_CALL_COUNT_FILE" ]]; then
                calls="$(cat "$AGENTICGUARD_FAKE_TRANSPARENT_CALL_COUNT_FILE")"
            fi
            calls=$((calls + 1))
            printf '%s\n' "$calls" \
                >"$AGENTICGUARD_FAKE_TRANSPARENT_CALL_COUNT_FILE"
            if [[ "${AGENTICGUARD_FAKE_TRANSPARENT_FAIL_CALLS:-}" =~ ^([0-9]+):([0-9]+)$ ]] &&
                ((calls >= BASH_REMATCH[1] && calls <= BASH_REMATCH[2])); then
                exit 1
            fi
        fi
    [[ "${AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY:-true}" == "true" ]]
    exit
fi
if [[ "$*" == *"https://"* && "$*" == *"/healthz"* ]]; then
    [[ "${AGENTICGUARD_FAKE_UPSTREAM_READY:-true}" == "true" ]]
    exit
fi
if [[ "$*" == *"/readyz"* ]]; then
    pid_file="${AGENTICGUARD_RUNTIME_DIR}/guard.pid"
    [[ -r "$pid_file" ]] || exit 7
    pid="$(tr -d '[:space:]' <"$pid_file")"
    kill -0 "$pid" 2>/dev/null || exit 7
    [[ "${AGENTICGUARD_FAKE_PLATFORM_READY:-true}" == "true" ]]
    exit
fi
pid_file="${AGENTICGUARD_RUNTIME_DIR}/guard.pid"
[[ -r "$pid_file" ]] || exit 7
pid="$(tr -d '[:space:]' <"$pid_file")"
kill -0 "$pid" 2>/dev/null || exit 7
state="$(ps -p "$pid" -o stat= 2>/dev/null || true)"
[[ "$state" != *Z* ]] || exit 7
if [[ "${AGENTICGUARD_FAKE_READY:-true}" != "true" && "$*" == *"/healthz"* ]]; then
    exit 22
fi
EOF

cat >"$WORK/fake-pgrep" <<'EOF'
#!/bin/bash
if [[ "${AGENTICGUARD_FAKE_DESKTOP_RUNNING:-}" == "false" &&
    "${1:-}" == "-x" && "${2:-}" == "agenticguard-desktop" ]]; then
    exit 1
fi
exec /usr/bin/pgrep "$@"
EOF
cat >"$WORK/fake-networksetup" <<'EOF'
#!/bin/bash
set -u
state_dir="${AGENTICGUARD_FAKE_NETWORKSETUP_DIR:?}"
mkdir -p "$state_dir"
case "${1:-}" in
    -listallnetworkservices)
        printf 'An asterisk (*) denotes that a network service is disabled.\n'
        printf 'Wi-Fi\n'
        ;;
    -getwebproxy|-getsecurewebproxy)
        kind="${1#-get}"
        file="$state_dir/$kind"
        state="off"
        server=""
        port="0"
        if [[ -r "$file" ]]; then
            { IFS= read -r state; IFS= read -r server; IFS= read -r port; } <"$file"
        fi
        printf 'Enabled: %s\nServer: %s\nPort: %s\nAuthenticated Proxy Enabled: 0\n' \
            "$([[ "$state" == "on" ]] && printf Yes || printf No)" "$server" "$port"
        ;;
    -setwebproxy|-setsecurewebproxy)
        kind="${1#-set}"
        printf 'on\n%s\n%s\n' "$3" "$4" >"$state_dir/$kind"
        printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_NETWORKSETUP_LOG:?}"
        ;;
    -setwebproxystate|-setsecurewebproxystate)
        kind="${1#-set}"
        kind="${kind%state}"
        file="$state_dir/$kind"
        if [[ -r "$file" ]]; then
            { IFS= read -r _state; IFS= read -r server; IFS= read -r port; } <"$file"
        else
            server=""
            port="0"
        fi
        printf '%s\n%s\n%s\n' "$([[ "$3" == "on" ]] && printf on || printf off)" \
            "$server" "$port" >"$file"
        printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_NETWORKSETUP_LOG:?}"
        ;;
esac
EOF
cat >"$WORK/fake-scutil" <<'EOF'
#!/bin/bash
if [[ "${1:-}" == "--proxy" ]]; then
    if [[ "${AGENTICGUARD_FAKE_SCUTIL_USE_NETWORK_STATE:-false}" == "true" ]]; then
        state_dir="${AGENTICGUARD_FAKE_NETWORKSETUP_DIR:?}"
        value() {
            local file="$state_dir/$1" state server port
            if [[ -r "$file" ]]; then
                { IFS= read -r state; IFS= read -r server; IFS= read -r port; } <"$file"
                if [[ "$state" == "on" ]]; then
                    printf '%s %s\n' "$server" "$port"
                    return
                fi
            fi
            printf '0 0\n'
        }
        read -r web_host web_port <<<"$(value webproxy)"
        read -r secure_host secure_port <<<"$(value securewebproxy)"
        cat <<PROXY
<dictionary> {
  HTTPEnable : $([[ "$web_host" != "0" ]] && printf 1 || printf 0)
  HTTPProxy : $web_host
  HTTPPort : $web_port
  HTTPSEnable : $([[ "$secure_host" != "0" ]] && printf 1 || printf 0)
  HTTPSProxy : $secure_host
  HTTPSPort : $secure_port
}
PROXY
        exit 0
    fi
    cat <<PROXY
<dictionary> {
  HTTPEnable : ${AGENTICGUARD_FAKE_SYSTEM_PROXY_ENABLED:-0}
  HTTPProxy : 127.0.0.1
  HTTPPort : 7890
  HTTPSEnable : ${AGENTICGUARD_FAKE_SYSTEM_PROXY_ENABLED:-0}
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7890
}
PROXY
fi
EOF
cat >"$WORK/fake-lsof" <<'EOF'
#!/bin/bash
if [[ "$*" == *"-iTCP"* ]]; then
    cat <<'LISTENERS'
COMMAND     PID     USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
unrelated  1111 testuser   10u  IPv4 0x0000000000000000      0t0  TCP 127.0.0.1:18473 (LISTEN)
unrelated  1111 testuser   11u  IPv4 0x0000000000000000      0t0  TCP 127.0.0.1:19001 (LISTEN)
LISTENERS
fi
EOF
cat >"$WORK/fake-nc" <<'EOF'
#!/bin/bash
port="${!#}"
if [[ "$port" == "18473" ]]; then
    printf 'HTTP/1.1 200 Connection Established\r\n\r\n'
fi
EOF
cat >"$WORK/fake-launchctl" <<'EOF'
#!/bin/bash
if [[ "${AGENTICGUARD_FAKE_LAUNCHCTL_LOG:-}" != "" ]]; then
    printf '%s\n' "$*" >>"$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
fi
if [[ "${1:-}" == "print" ]]; then
    case "${2:-}" in
        "system/com.agenticguard.network-safety")
            [[ "${AGENTICGUARD_FAKE_NETWORK_SAFETY_READY:-true}" == "true" ]]
            exit
            ;;
        "system/com.agenticguard.network-fence")
            [[ "${AGENTICGUARD_FAKE_NETWORK_FENCE_READY:-true}" == "true" ]]
            exit
            ;;
    esac
fi
exit 0
EOF
chmod 0755 "$WORK/fake-curl" "$WORK/fake-pgrep" "$WORK/fake-networksetup" \
    "$WORK/fake-scutil" "$WORK/fake-lsof" "$WORK/fake-nc" "$WORK/fake-launchctl"
cat >"$WORK/fake-pfctl" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_PF_LOG:?}"
if [[ ( "$*" == *"-sr"* || "$*" == *"-sn"* ) && -e "${AGENTICGUARD_FAKE_PF_ACTIVE_FILE:?}" ]]; then
    echo "block drop quick all"
elif [[ "$*" == *"-F all"* && "${AGENTICGUARD_FAKE_PF_CLEAR_FAILS:-false}" != "true" ]]; then
    rm -f "${AGENTICGUARD_FAKE_PF_ACTIVE_FILE:?}"
fi
EOF
chmod 0755 "$WORK/fake-pfctl"
cat >"$WORK/fake-ifconfig" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod 0755 "$WORK/fake-ifconfig"

cat >"$WORK/install.env" <<EOF
GUARD_LISTEN='127.0.0.1:18080'
GUARD_UI_LISTEN='127.0.0.1:18081'
GUARD_GATEWAY='127.0.0.1:8443'
GUARD_GATEWAY_SERVER_NAME=''
GUARD_TRANSPORT_CA='$WORK/transport-ca.crt'
GUARD_CLIENT_CERT='$WORK/guard-client.crt'
GUARD_CLIENT_KEY='$WORK/guard-client.key'
GUARD_APP_ID='com.example.test'
GUARD_TEAM_ID=''
GUARD_PROCESS_PATH=''
GUARD_STATE_FILE='$WORK/guard-state.json'
GUARD_STATE_DB='$WORK/guard.db'
GUARD_DB_MAX_BYTES='1073741824'
GUARD_DB_RETENTION='168h'
GUARD_DB_RETAIN_SESSIONS='0'
GUARD_BRIDGE_SOCKET='$WORK/guard.sock'
GUARD_HEARTBEAT_INTERVAL='5s'
GUARD_HEARTBEAT_TIMEOUT='10s'
GUARD_HEARTBEAT_FAILURES='3'
GUARD_GATEWAY_CONNECT_RETRIES='2'
GUARD_NETWORK_INTERCEPT='true'
GUARD_RUNTIME_CAPTURE='false'
GUARD_ASSET_DISCOVERY='true'
GUARD_ASSET_FULL_SCAN='true'
GUARD_ASSET_INTERVAL='30s'
GUARD_ASSET_FULL_INTERVAL='15m'
GUARD_ASSET_TIMEOUT='5m'
GUARD_ASSET_CPU_BUDGET='5'
GUARD_ORIGIN_RELAY_ENABLED='false'
GUARD_ORIGIN_RELAY_DOMAINS=''
GUARD_ORIGIN_RELAY_PROXY_AUTO='true'
GUARD_ORIGIN_RELAY_ALL_PORTS='false'
EOF

export AGENTICGUARD_BIN="$WORK/fake-guard"
export AGENTICGUARD_ENV_FILE="$WORK/install.env"
export AGENTICGUARD_RUNTIME_DIR="$WORK/runtime"
export AGENTICGUARD_LOG_DIR="$WORK/logs"
export AGENTICGUARD_CURL="$WORK/fake-curl"
export AGENTICGUARD_FAKE_CURL_LOG="$WORK/curl.log"
export AGENTICGUARD_PGREP="$WORK/fake-pgrep"
export AGENTICGUARD_NETWORKSETUP="$WORK/fake-networksetup"
export AGENTICGUARD_FAKE_NETWORKSETUP_DIR="$WORK/networksetup-state"
export AGENTICGUARD_FAKE_NETWORKSETUP_LOG="$WORK/networksetup.log"
export AGENTICGUARD_SCUTIL="$WORK/fake-scutil"
export AGENTICGUARD_LSOF="$WORK/fake-lsof"
export AGENTICGUARD_NC="$WORK/fake-nc"
export AGENTICGUARD_LAUNCHCTL="$WORK/fake-launchctl"
export AGENTICGUARD_NETWORK_SAFETY_PLIST="$WORK/com.agenticguard.network-safety.plist"
export AGENTICGUARD_NETWORK_FENCE_PLIST="$WORK/com.agenticguard.network-fence.plist"
export AGENTICGUARD_FAKE_LAUNCHCTL_LOG="$WORK/launchctl.log"
export AGENTICGUARD_CONTROL_ALLOW_NONROOT=true
export AGENTICGUARD_GUARD_HEALTH_FAILURE_THRESHOLD=1
export AGENTICGUARD_RESTART_LOOP_WINDOW_SECONDS=0
export AGENTICGUARD_FAKE_DESKTOP_RUNNING=false
export AGENTICGUARD_PFCTL="$WORK/fake-pfctl"
export AGENTICGUARD_IFCONFIG="$WORK/fake-ifconfig"
export AGENTICGUARD_FAKE_PF_LOG="$WORK/pfctl.log"
export AGENTICGUARD_FAKE_PF_ACTIVE_FILE="$WORK/pf-active"
export AGENTICGUARD_FAKE_ARGS="$WORK/guard.args"
export AGENTICGUARD_GUARD_TMP_DIR="$WORK/runtime/guard-tmp"
export AGENTICGUARD_ACCESS_PENDING_FILE="$WORK/tcc-onboarding-pending"
export AGENTICGUARD_ACCESS_ACK_FILE="$WORK/tcc-onboarding-complete"
export AGENTICGUARD_ACCESS_PROBE_HOME="$WORK/home"
export AGENTICGUARD_ACCESS_FDA_PROBE_FILE="$WORK/fda-probe"
export AGENTICGUARD_STARTUP_CANARY_RETRY_SECONDS=0
export AGENTICGUARD_DESKTOP_APP="$WORK/Applications/AgenticGuard.app"
export AGENTICGUARD_UNINSTALL_HELPER="$WORK/agenticguard-uninstall"
export AGENTICGUARD_AUTO_UNINSTALL_PLIST="$WORK/auto-uninstall.plist"
export AGENTICGUARD_AUTO_CLEANUP_GRACE_SECONDS=0
export TMPDIR="$WORK/removed-installer-sandbox"

mkdir -p "$WORK/home/Desktop" "$WORK/home/Documents" "$WORK/home/Downloads"
mkdir -p "$AGENTICGUARD_DESKTOP_APP"
cat >"$AGENTICGUARD_UNINSTALL_HELPER" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >>"$WORK/auto-uninstall.log"
EOF
chmod 0755 "$AGENTICGUARD_UNINSTALL_HELPER"
touch "$AGENTICGUARD_NETWORK_SAFETY_PLIST"
touch "$AGENTICGUARD_NETWORK_FENCE_PLIST"
printf 'probe\n' >"$AGENTICGUARD_ACCESS_FDA_PROBE_FILE"
touch "$AGENTICGUARD_ACCESS_PENDING_FILE"

remove_env_key() {
    local key="$1" temporary="$WORK/install.env.removed"
    awk -v prefix="$key=" 'index($0, prefix) != 1' "$WORK/install.env" >"$temporary"
    mv -f "$temporary" "$WORK/install.env"
}

# Before CA/mTLS credentials are imported, certificate-dependent actions must
# still exit 2 while macOS Full Disk Access onboarding and Desktop quit/restart
# succeed cleanly.
set +e
pending_start_err="$("$CONTROL" start 2>&1 >/dev/null)"
pending_start_status=$?
pending_configure_err="$("$CONTROL" configure --gateway 127.0.0.1:9443 --server-name gateway.test 2>&1 >/dev/null)"
pending_configure_status=$?
set -e
if [[ "$pending_start_status" -ne 0 ]]; then
    echo "standalone start without credentials exited with $pending_start_status instead of 0" >&2
    exit 1
fi
if [[ "$pending_start_err" != *"continuing in local-only terminal mode"* ]]; then
    echo "start without credentials did not report local-only mode" >&2
    exit 1
fi
if [[ "$pending_configure_status" -ne 2 ]]; then
    echo "configure without credentials exited with $pending_configure_status instead of 2" >&2
    exit 1
fi
if [[ "$pending_configure_err" != *"CA/mTLS credentials are pending"* ]]; then
    echo "configure without credentials did not report pending credentials" >&2
    exit 1
fi

onboarding_stderr="$WORK/onboarding.stderr"
onboarding_stdout="$WORK/onboarding.stdout"
"$CONTROL" complete-access-onboarding --desktop-verified >"$onboarding_stdout" 2>"$onboarding_stderr"
if [[ -s "$onboarding_stderr" ]]; then
    echo "complete-access-onboarding without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi
[[ ! -e "$AGENTICGUARD_ACCESS_PENDING_FILE" ]]
[[ -e "$AGENTICGUARD_ACCESS_ACK_FILE" ]]
grep -Fxq "macos-full-disk-access-v3" "$AGENTICGUARD_ACCESS_ACK_FILE"

# Repeating complete-access-onboarding without credentials must remain
# idempotent and quiet on stderr.
"$CONTROL" complete-access-onboarding --desktop-verified >"$onboarding_stdout" 2>"$onboarding_stderr"
if [[ -s "$onboarding_stderr" ]]; then
    echo "idempotent complete-access-onboarding without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi
grep -Fq "already complete" "$onboarding_stdout"
[[ ! -e "$AGENTICGUARD_ACCESS_PENDING_FILE" ]]
grep -Fxq "macos-full-disk-access-v3" "$AGENTICGUARD_ACCESS_ACK_FILE"

# Without --desktop-verified, verify_home_folder_access must still enforce the
# FDA probe and succeed cleanly without credentials once the probe is readable.
rm -f "$AGENTICGUARD_ACCESS_ACK_FILE"
touch "$AGENTICGUARD_ACCESS_PENDING_FILE"
set +e
AGENTICGUARD_ACCESS_FDA_PROBE_FILE="$WORK/missing-fda-probe" \
    "$CONTROL" complete-access-onboarding >/dev/null 2>"$onboarding_stderr"
missing_probe_status=$?
set -e
if [[ "$missing_probe_status" -ne 1 ]]; then
    echo "complete-access-onboarding with unreadable FDA probe exited with $missing_probe_status instead of 1" >&2
    exit 1
fi
[[ -e "$AGENTICGUARD_ACCESS_PENDING_FILE" ]]
[[ ! -e "$AGENTICGUARD_ACCESS_ACK_FILE" ]]

"$CONTROL" complete-access-onboarding >"$onboarding_stdout" 2>"$onboarding_stderr"
if [[ -s "$onboarding_stderr" ]]; then
    echo "complete-access-onboarding (probe path) without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi
[[ ! -e "$AGENTICGUARD_ACCESS_PENDING_FILE" ]]
grep -Fxq "macos-full-disk-access-v3" "$AGENTICGUARD_ACCESS_ACK_FILE"

"$CONTROL" quit >/dev/null 2>"$onboarding_stderr"
if [[ -s "$onboarding_stderr" ]]; then
    echo "quit without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi

"$CONTROL" stop >/dev/null 2>"$onboarding_stderr"
if [[ -s "$onboarding_stderr" ]]; then
    echo "stop without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi

set +e
"$CONTROL" status >/dev/null 2>"$onboarding_stderr"
pending_status_code=$?
set -e
if [[ "$pending_status_code" -eq 0 || "$pending_status_code" -eq 2 ]]; then
    echo "status without credentials exited with unexpected status $pending_status_code" >&2
    exit 1
fi
if [[ -s "$onboarding_stderr" ]]; then
    echo "status without credentials wrote unexpected stderr: $(cat "$onboarding_stderr")" >&2
    exit 1
fi

# macOS uses group wheel (gid 0), not group root, and `id -g <name>` expects a
# username rather than a group name. Keep root ownership portable via `-- 0:0`
# across both root-written files.
if grep -Eq 'id -g wheel|chown root:root' "$CONTROL"; then
    echo "agenticguard-control uses invalid macOS root group ownership logic" >&2
    exit 1
fi
grep -Fq '/usr/sbin/chown -- 0:0 "$target"' "$CONTROL"
grep -Fq 'chown -- 0:0 "$target"' "$CONTROL"
grep -Fq 'chown_root_owned "$ACCESS_ACK_FILE"' "$CONTROL"
grep -Fq 'chown_root_owned "$temporary"' "$CONTROL"

# Reset onboarding markers so the post-credential test below still verifies
# onboarding completion while root Guard is running.
rm -f "$AGENTICGUARD_ACCESS_ACK_FILE"
touch "$AGENTICGUARD_ACCESS_PENDING_FILE"

printf 'test-ca\n' >"$WORK/transport-ca.crt"
printf 'test-client\n' >"$WORK/guard-client.crt"
printf 'test-key\n' >"$WORK/guard-client.key"
mkdir "$WORK/runtime/control.lock"
printf '%s\n' "$$" >"$WORK/runtime/control.lock/owner"
set +e
"$CONTROL" recover-network >/dev/null 2>"$WORK/lock.stderr"
lock_status=$?
set -e
[[ "$lock_status" -eq 0 ]]
if grep -Fq "another AgenticGuard lifecycle operation is active" "$WORK/lock.stderr"; then
    echo "recovery watchdog interfered with an active lifecycle operation" >&2
    exit 1
fi
find "$WORK/runtime/control.lock" -depth -delete
"$CONTROL" start
"$CONTROL" status
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"

# A system network-setting update can discard macOS child anchors without
# making Guard's local HTTP endpoint unhealthy. The recovery watchdog must
# detect the missing kernel rules and recreate the managed data plane.
rm -f "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"
"$CONTROL" recover-network
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
"$CONTROL" recover-network
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
"$CONTROL" recover-network
recovered_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
[[ "$recovered_pid" != "$guard_pid" ]]
kill -0 "$recovered_pid"
[[ -e "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE" ]]
guard_pid="$recovered_pid"

# Repeated PF drift shortly after a Guard restart must back off instead of
# killing a healthy Guard every few minutes. The 2-second watchdog can observe
# a flapping anchor faster than a full filesystem scan or VPN transition settles.
rm -f "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE" \
    "$WORK/runtime/network-promotion-backoff" \
    "$WORK/runtime/network-promotion-failures"
for _ in 1 2 3; do
    AGENTICGUARD_RESTART_LOOP_WINDOW_SECONDS=600 "$CONTROL" recover-network \
        >"$WORK/restart-loop-backoff.log" 2>&1
done
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
[[ -e "$WORK/runtime/network-promotion-backoff" ]]
grep -Fq "backing off" "$WORK/restart-loop-backoff.log"
rm -f "$WORK/runtime/network-promotion-backoff" \
    "$WORK/runtime/network-promotion-failures"
touch "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"

# Platform reachability is not local data-plane health. An outage must leave
# autonomous local MITM interception and its PF rules in place.
: >"$AGENTICGUARD_FAKE_PF_LOG"
touch "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"
AGENTICGUARD_FAKE_PLATFORM_READY=false "$CONTROL" recover-network
if grep -Fq -- "-F all" "$AGENTICGUARD_FAKE_PF_LOG"; then
    echo "platform outage unexpectedly disabled autonomous terminal interception" >&2
    exit 1
fi
kill -0 "$guard_pid"

# Unexpected Guard absence must be repaired by the network-safety daemon for a
# persisted desired-running lease on both GUI and headless hosts. Reproduce
# the observable state directly to avoid waiting on macOS zombie reaping for
# the test fixture.
"$CONTROL" stop
mkdir -p "$WORK/runtime"
printf '1\n' >"$WORK/runtime/desired-running"
printf '999999\n' >"$WORK/runtime/guard.pid"
rm -f "$WORK/guard.args"
AGENTICGUARD_DESKTOP_APP_RUNNING=false "$CONTROL" recover-network \
    >"$WORK/headless-recovery.log" 2>&1
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
[[ -e "$WORK/runtime/desired-running" ]]
for _ in {1..40}; do
    if grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
grep -Fq "Guard data path is verified; enabling network-wide interception" \
    "$WORK/headless-recovery.log" ||
    { echo "headless watchdog recovery bypassed the explicit-probe phase" >&2; exit 1; }
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args" ||
    { echo "headless watchdog recovery skipped network interception" >&2; exit 1; }

# A single slow health response must not restart a healthy Guard. Recovery
# requires three complete failed passes before clearing the managed PF path.
rm -f "$WORK/runtime/guard-health-failures"
for failure in 1 2; do
    AGENTICGUARD_GUARD_HEALTH_FAILURE_THRESHOLD=3 \
        AGENTICGUARD_FAKE_READY=false "$CONTROL" recover-network
    kill -0 "$guard_pid"
    [[ "$(tr -d '[:space:]' <"$WORK/runtime/guard-health-failures")" == "$failure" ]]
done
rm -f "$WORK/runtime/guard-health-failures"

: >"$AGENTICGUARD_FAKE_PF_LOG"
touch "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"
AGENTICGUARD_FAKE_READY=false \
    AGENTICGUARD_RESTART_LOOP_WINDOW_SECONDS=60 \
    "$CONTROL" recover-network
grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" "$AGENTICGUARD_FAKE_PF_LOG"
if grep -Fq -- "-a com.apple/agenticguard -F all" "$AGENTICGUARD_FAKE_PF_LOG"; then
    echo "controller touched a shared PF anchor while cleaning one terminal" >&2
    exit 1
fi
touch "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"
for _ in {1..5}; do
    AGENTICGUARD_FAKE_READY=false \
        AGENTICGUARD_FAKE_PF_CLEAR_FAILS=true \
        "$CONTROL" recover-network
done
if kill -0 "$guard_pid" 2>/dev/null; then
    echo "repeated failed network recovery did not stop wedged Guard" >&2
    exit 1
fi
"$CONTROL" stop

# A missing/untrusted MITM root must disable PF instead of routing every TCP
# connection into an HTTPS path that clients will reject.
cat >"$WORK/untrusted-ca.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
O = AgenticGuard Test
CN = AgenticGuard Untrusted Test CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$WORK/untrusted-ca.key" -out "$WORK/untrusted-ca.crt" \
    -days 1 -config "$WORK/untrusted-ca.cnf" >/dev/null 2>&1
rm -f "$WORK/guard.args"
GUARD_MITM_CA="$WORK/untrusted-ca.crt" "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
"$CONTROL" stop
: >"$AGENTICGUARD_FAKE_CURL_LOG"
AGENTICGUARD_FAKE_SYSTEM_PROXY_ENABLED=1 "$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
grep -Fxq -- "--asset-discovery=true" "$WORK/guard.args"
grep -Fxq -- "--runtime-capture=false" "$WORK/guard.args"
grep -Fxq -- "--asset-full-scan=false" "$WORK/guard.args"
grep -Fxq -- "--pass-through-tcp-ports" "$WORK/guard.args"
grep -Fxq -- "22,3389" "$WORK/guard.args"
grep -Fxq -- "--network-intercept-ports" "$WORK/guard.args"
grep -Fxq -- "1:65535" "$WORK/guard.args"
grep -Eq -- '--head .*--proxy http://127\.0\.0\.1:7890' "$AGENTICGUARD_FAKE_CURL_LOG"
# Local origin proxy discovery belongs to Guard at runtime. The lifecycle
# controller must not freeze a system/VPN proxy into Guard arguments while the
# optional origin relay is disabled.
if grep -Fxq -- "--origin-relay-egress-proxy" "$WORK/guard.args"; then
    echo "lifecycle controller froze a local proxy in Guard arguments" >&2
    exit 1
fi
guard_environment="$(ps eww -p "$guard_pid")"
if [[ "$guard_environment" != *"TMPDIR=$AGENTICGUARD_GUARD_TMP_DIR"* ]]; then
    echo "Guard inherited an unsafe installer temporary directory" >&2
    exit 1
fi
if sed -n '/^start_guard()/,/^}/p' "$CONTROL" | grep -Fq '/usr/bin/nohup'; then
    echo "Guard startup must not depend on nohup in a terminal-less PackageKit script" >&2
    exit 1
fi
kill -HUP "$guard_pid"
for _ in {1..20}; do
    kill -0 "$guard_pid" 2>/dev/null && break
    sleep 0.05
done
if ! kill -0 "$guard_pid" 2>/dev/null; then
    echo "Guard did not inherit ignored SIGHUP" >&2
    exit 1
fi
if stat --version >/dev/null 2>&1; then
    guard_tmp_mode="$(stat -c %a "$AGENTICGUARD_GUARD_TMP_DIR")"
else
    guard_tmp_mode="$(stat -f %Lp "$AGENTICGUARD_GUARD_TMP_DIR")"
fi
if [[ "$guard_tmp_mode" != "700" ]]; then
    echo "Guard temporary directory is not private" >&2
    exit 1
fi
if [[ -e "$WORK/runtime/transparent.pid" ]]; then
    echo "macOS lifecycle unexpectedly created a legacy transparent pid" >&2
    exit 1
fi

"$CONTROL" stop
[[ ! -e "$WORK/runtime/desired-running" ]]
if kill -0 "$guard_pid" 2>/dev/null; then
    echo "lifecycle test left Guard processes running" >&2
    exit 1
fi

# A successful process handoff must not inherit failure counts from the Guard
# generation it replaced. Otherwise one transient failure can consume an
# already-full threshold and immediately undo a healthy PF promotion.
rm -f "$WORK/guard.args"
printf '3\n' >"$WORK/runtime/network-recovery-failures"
"$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"
[[ ! -e "$WORK/runtime/network-recovery-failures" ]]
"$CONTROL" stop

# A reachable Gateway is not proof that the terminal's explicit proxy data path
# works. The preflight uses the same system trust and tunnel users depend on;
# failure must retain direct routing instead of installing PF interception.
rm -f "$WORK/guard.args"
AGENTICGUARD_FAKE_DATA_PATH_READY=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
grep -Fxq -- "--network-intercept-capture=false" "$WORK/guard.args"
grep -Fxq -- "--network-intercept-probe=true" "$WORK/guard.args"
if grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"; then
    echo "failed data-path preflight unexpectedly enabled network interception" >&2
    exit 1
fi
"$CONTROL" stop

# A failed or interrupted package transaction can leave no independent network
# safety service behind. In that state PF capture must stay disabled.
rm -f "$WORK/guard.args"
: >"$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
AGENTICGUARD_FAKE_NETWORK_SAFETY_READY=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
grep -Fq "bootstrap system $AGENTICGUARD_NETWORK_SAFETY_PLIST" \
    "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
grep -Fq "kickstart -k system/com.agenticguard.network-safety" \
    "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
"$CONTROL" stop

# The independent emergency fence is part of the same launch contract. If it
# cannot be restored, Guard may retain local classification but must not keep
# PF capture enabled.
rm -f "$WORK/guard.args"
: >"$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
AGENTICGUARD_FAKE_NETWORK_FENCE_READY=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
grep -Fq "bootstrap system $AGENTICGUARD_NETWORK_FENCE_PLIST" \
    "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
grep -Fq "kickstart -k system/com.agenticguard.network-fence" \
    "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
"$CONTROL" stop

# An explicit automation override must win over the persisted package default,
# otherwise requesting safe direct mode can reinstall PF unexpectedly.
rm -f "$WORK/guard.args"
AGENTICGUARD_NETWORK_INTERCEPT=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
"$CONTROL" stop

# A clean install can race trustd's negative cache: the first transparent
# canary fails after PF is ready, while the complete retry succeeds. Retry
# once instead of requiring a manual stop/start after installation.
rm -f "$WORK/guard.args" "$WORK/transparent-canary-calls"
AGENTICGUARD_FAKE_TRANSPARENT_CALL_COUNT_FILE="$WORK/transparent-canary-calls" \
    AGENTICGUARD_FAKE_TRANSPARENT_FAIL_CALLS="2:4" \
    "$CONTROL" start
for _ in {1..80}; do
    if grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"
[[ "$(cat "$WORK/transparent-canary-calls")" -ge 5 ]]
[[ ! -e "$WORK/runtime/network-promotion-backoff" ]]
[[ ! -e "$WORK/runtime/network-promotion-blocked" ]]
"$CONTROL" stop

# The post-PF canary must catch failures that only exist on the transparent
# path. A failed canary restores direct routing and records an exponential
# backoff so the 2-second watchdog does not restart Guard repeatedly.
rm -f "$WORK/guard.args"
AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
[[ -e "$WORK/runtime/network-promotion-backoff" ]]
[[ "$(tr -d '[:space:]' <"$WORK/runtime/network-promotion-failures")" == "1" ]]
[[ ! -e "$WORK/runtime/network-promotion-blocked" ]]
backoff_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
"$CONTROL" recover-network
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$backoff_pid" ]]
# After the backoff expires, a recovered data path is automatically promoted.
# This prevents a transient startup proxy/VPN condition from leaving the
# terminal in direct mode until a manual restart.
AGENTICGUARD_PROMOTION_BACKOFF_SECONDS=0 \
    AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=true \
    "$CONTROL" recover-network
for _ in {1..40}; do
    if grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" != "$backoff_pid" ]]
[[ ! -e "$WORK/runtime/network-promotion-backoff" ]]
[[ ! -e "$WORK/runtime/network-promotion-failures" ]]
"$CONTROL" stop

# An unreachable external probe target is not a Guard failure. When the same
# target also fails outside interception, keep the already-ready PF path.
rm -f "$WORK/guard.args"
AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false \
    AGENTICGUARD_FAKE_DIRECT_BASELINE_READY=false \
    "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
[[ ! -e "$WORK/runtime/network-promotion-backoff" ]]
"$CONTROL" stop

# A system-wide loopback proxy can create a redirect loop even when a direct
# canary succeeds. Probe that path before keeping PF active.
rm -f "$WORK/guard.args"
AGENTICGUARD_FAKE_SYSTEM_PROXY_ENABLED=1 \
    AGENTICGUARD_FAKE_SYSTEM_PROXY_PATH_READY=false \
    "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
[[ -e "$WORK/runtime/network-promotion-backoff" ]]
"$CONTROL" stop
[[ ! -e "$WORK/runtime/network-promotion-backoff" ]]

# A user-managed third-party proxy is not part of Guard's PF data plane.
# Its upstream outage must not cause periodic recovery to tear down Guard/PF.
AGENTICGUARD_FAKE_SYSTEM_PROXY_ENABLED=1 "$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
: >"$AGENTICGUARD_FAKE_PF_LOG"
touch "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE"
for _ in 1 2 3 4; do
    AGENTICGUARD_NETWORK_PATH_PROBE_INTERVAL_SECONDS=0 \
        AGENTICGUARD_RESTART_STABILITY_SECONDS=0 \
        AGENTICGUARD_FAKE_SYSTEM_PROXY_PATH_READY=false \
        "$CONTROL" recover-network
    [[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
done
if grep -Fq -- "-F all" "$AGENTICGUARD_FAKE_PF_LOG"; then
    echo "third-party proxy outage cleared Guard PF rules" >&2
    exit 1
fi
"$CONTROL" stop

# Periodic recovery checks must not flood the real upstream with path probes.
# A recent successful canary suppresses another probe during its interval.
"$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
rm -f "$WORK/runtime/network-path-probe-success" \
    "$WORK/runtime/network-recovery-failures"
"$CONTROL" recover-network
[[ -e "$WORK/runtime/network-path-probe-success" ]]
AGENTICGUARD_NETWORK_PATH_PROBE_INTERVAL_SECONDS=60 \
    AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false \
    "$CONTROL" recover-network
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
[[ ! -e "$WORK/runtime/network-recovery-failures" ]]

# A failed external target outside interception is an upstream/network outage,
# not evidence that Guard broke the data path. Recovery must leave PF in place.
rm -f "$WORK/runtime/network-path-probe-success" \
    "$WORK/runtime/network-recovery-failures"
AGENTICGUARD_NETWORK_PATH_PROBE_INTERVAL_SECONDS=0 \
    AGENTICGUARD_RESTART_STABILITY_SECONDS=0 \
    AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false \
    AGENTICGUARD_FAKE_DIRECT_BASELINE_READY=false \
    "$CONTROL" recover-network
[[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
[[ ! -e "$WORK/runtime/network-recovery-failures" ]]

# Intermittent direct-baseline success during an upstream outage is not proof
# that Guard broke the transparent path. The old single-success comparison
# restarted Guard, removed PF briefly, and amplified every external packet-loss
# episode. Keep Guard and PF stable when the baseline itself is intermittent.
rm -f "$WORK/runtime/network-path-probe-success" \
    "$WORK/runtime/network-recovery-failures" \
    "$WORK/direct-baseline-sequence"
for _ in 1 2 3; do
    AGENTICGUARD_NETWORK_PATH_PROBE_INTERVAL_SECONDS=0 \
        AGENTICGUARD_RESTART_STABILITY_SECONDS=0 \
        AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false \
        AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE="false false true false false true false false true false false true false false true" \
        AGENTICGUARD_FAKE_DIRECT_BASELINE_SEQUENCE_FILE="$WORK/direct-baseline-sequence" \
        "$CONTROL" recover-network
    [[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
    [[ -f "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE" ]]
done

# A cold proxy or transient public target can exceed a single short canary.
# Periodic recovery must keep a healthy local Guard/PF path even after repeated
# external-probe failures; HTTP health and PF ownership remain authoritative.
rm -f "$WORK/runtime/network-path-probe-success" \
    "$WORK/runtime/network-recovery-failures"
: >"$AGENTICGUARD_FAKE_PF_LOG"
for _ in 1 2 3; do
    AGENTICGUARD_NETWORK_PATH_PROBE_INTERVAL_SECONDS=0 \
        AGENTICGUARD_RESTART_STABILITY_SECONDS=0 \
        AGENTICGUARD_FAKE_TRANSPARENT_PATH_READY=false \
        "$CONTROL" recover-network
    [[ "$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")" == "$guard_pid" ]]
    [[ -e "$AGENTICGUARD_FAKE_PF_ACTIVE_FILE" ]]
done
if grep -Fq -- "-F all" "$AGENTICGUARD_FAKE_PF_LOG"; then
    echo "periodic external-probe failure cleared a healthy PF path" >&2
    exit 1
fi
"$CONTROL" stop
[[ ! -e "$WORK/runtime/network-promotion-backoff" ]]

"$CONTROL" recover-network
if "$CONTROL" status; then
    echo "lifecycle test still reports ready after stop" >&2
    exit 1
fi
"$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
AGENTICGUARD_DESKTOP_APP_RUNNING=true \
    "$CONTROL" quit --desktop-exited
kill -0 "$guard_pid"
"$CONTROL" status
"$CONTROL" stop

sleep 30 &
desktop_pid="$!"
AGENTICGUARD_DESKTOP_PID="$desktop_pid" "$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
kill "$desktop_pid"
wait "$desktop_pid" 2>/dev/null || true
for _ in {1..40}; do
    kill -0 "$guard_pid" 2>/dev/null || break
    sleep 0.25
done
if kill -0 "$guard_pid" 2>/dev/null; then
    echo "desktop watchdog did not quit Guard after desktop exit" >&2
    exit 1
fi
if [[ -e "$WORK/runtime/desktop-watchdog.pid" ]]; then
    echo "desktop watchdog pid file was not cleaned" >&2
    exit 1
fi

"$CONTROL" start
"$CONTROL" status
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
"$WORK/fake-guard" run --duplicate &
duplicate_pid="$!"
duplicate_count=0
for _ in {1..40}; do
    duplicate_count="$("$AGENTICGUARD_PGREP" -f "^$AGENTICGUARD_BIN run( |$)" 2>/dev/null | wc -l | tr -d ' ')"
    [[ "$duplicate_count" -ge 2 ]] && break
    sleep 0.05
done
[[ "$duplicate_count" -ge 2 ]] || { echo "duplicate Guard fixture did not start" >&2; exit 1; }
"$CONTROL" stop
if kill -0 "$guard_pid" 2>/dev/null || kill -0 "$duplicate_pid" 2>/dev/null; then
    echo "stop left duplicate managed Guard processes running" >&2
    exit 1
fi
"$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
if [[ -e "$WORK/runtime/transparent.pid" ]]; then
    echo "macOS lifecycle unexpectedly started a legacy transparent process" >&2
    exit 1
fi

old_guard_pid="$guard_pid"
sleep 60 &
onboarding_desktop_pid="$!"
AGENTICGUARD_DESKTOP_PID="$onboarding_desktop_pid" "$CONTROL" start
[[ -s "$WORK/runtime/desktop-watchdog.pid" ]]
"$CONTROL" complete-access-onboarding --desktop-verified
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
if [[ "$guard_pid" != "$old_guard_pid" ]]; then
    echo "access onboarding unnecessarily restarted root Guard" >&2
    exit 1
fi
if [[ -e "$WORK/runtime/desktop-watchdog.pid" ]]; then
    echo "access onboarding left the pre-restart Desktop watchdog active" >&2
    exit 1
fi
kill "$onboarding_desktop_pid" 2>/dev/null || true
wait "$onboarding_desktop_pid" 2>/dev/null || true
[[ ! -e "$AGENTICGUARD_ACCESS_PENDING_FILE" ]]
[[ -e "$AGENTICGUARD_ACCESS_ACK_FILE" ]]
grep -Fxq "macos-full-disk-access-v3" "$AGENTICGUARD_ACCESS_ACK_FILE"
if ! grep -Fxq -- "--asset-full-scan=false" "$WORK/guard.args"; then
    echo "root Guard unexpectedly enabled TCC-sensitive filesystem discovery" >&2
    exit 1
fi

old_guard_pid="$guard_pid"
"$CONTROL" configure --gateway 127.0.0.1:9443 --server-name gateway.test
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$guard_pid"
if [[ "$guard_pid" == "$old_guard_pid" ]]; then
    echo "upstream configuration did not restart Guard" >&2
    exit 1
fi
grep -Fq "GUARD_GATEWAY='127.0.0.1:9443'" "$WORK/install.env"
grep -Fq "GUARD_GATEWAY_SERVER_NAME='gateway.test'" "$WORK/install.env"
grep -Fxq -- "--gateway" "$WORK/guard.args"
grep -Fxq -- "127.0.0.1:9443" "$WORK/guard.args"
grep -Fxq -- "--gateway-server-name" "$WORK/guard.args"
grep -Fxq -- "gateway.test" "$WORK/guard.args"

if "$CONTROL" configure --gateway invalid --server-name gateway.test; then
    echo "invalid upstream configuration was accepted" >&2
    exit 1
fi
kill -0 "$guard_pid"
grep -Fq "GUARD_GATEWAY='127.0.0.1:9443'" "$WORK/install.env"

# write_upstream_environment is called on the LHS of `|| return 1`, where
# bash disables errexit. Verify a rollback-backup failure aborts cleanly,
# cleans up the temporary env file, and leaves install.env + Guard untouched.
mkdir -p "$WORK/runtime/install.env.rollback/install.env"
if "$CONTROL" configure --gateway 127.0.0.1:9555 --server-name broken.test 2>/dev/null; then
    echo "configure unexpectedly succeeded when rollback backup failed" >&2
    exit 1
fi
rm -rf "$WORK/runtime/install.env.rollback"
kill -0 "$guard_pid"
grep -Fq "GUARD_GATEWAY='127.0.0.1:9443'" "$WORK/install.env"
if compgen -G "$WORK/install.env.*" >/dev/null; then
    echo "failed write_upstream_environment leaked temporary env file" >&2
    exit 1
fi

"$CONTROL" stop
if kill -0 "$guard_pid" 2>/dev/null; then
    echo "PF lifecycle test left Guard running" >&2
    exit 1
fi

# A direct-routing probe must keep retrying the control plane when the gateway
# is unavailable. The network safety service should clear stale PF state but
# must not terminate the probe in this mode.
printf "GUARD_NETWORK_INTERCEPT='false'\n" >>"$WORK/install.env"
"$CONTROL" start
guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
"$CONTROL" start
kill -0 "$guard_pid"
: >"$AGENTICGUARD_FAKE_PF_LOG"
AGENTICGUARD_FAKE_READY=false \
    AGENTICGUARD_RESTART_LOOP_WINDOW_SECONDS=60 \
    "$CONTROL" recover-network
kill -0 "$guard_pid"
grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" "$AGENTICGUARD_FAKE_PF_LOG"
"$CONTROL" stop

# During an online upgrade the replacement binary and controller are already
# active while the old process can still own the loopback listener. A start
# from the upgrade helper must retire that process rather than treating its
# health response as successful startup of the candidate.
"$CONTROL" start
old_guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
mkdir -p "$WORK/legacy"
cp "$WORK/fake-guard" "$WORK/legacy/guard"
"$WORK/legacy/guard" run --terminal-id legacy >/dev/null 2>&1 &
legacy_guard_pid="$!"
remove_env_key GUARD_NETWORK_INTERCEPT
printf "GUARD_NETWORK_INTERCEPT='true'\n" >>"$WORK/install.env"
printf '{"status":"restarting","phase":"health_check"}\n' \
    >"$WORK/guard-state.json.upgrade.json"
"$CONTROL" start
new_guard_pid="$(tr -d '[:space:]' <"$WORK/runtime/guard.pid")"
kill -0 "$new_guard_pid"
if [[ "$new_guard_pid" == "$old_guard_pid" ]] ||
    kill -0 "$old_guard_pid" 2>/dev/null ||
    kill -0 "$legacy_guard_pid" 2>/dev/null; then
    echo "upgrade start retained the previous Guard process" >&2
    exit 1
fi
assert_default_network_intercept
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"
rm -f "$WORK/guard-state.json.upgrade.json"
"$CONTROL" stop

# When interception is requested and the management plane is unavailable,
# start autonomous local interception. Local MITM must still classify traffic
# and send AI directly to its origin until the platform becomes reachable.
remove_env_key GUARD_NETWORK_INTERCEPT
printf "GUARD_NETWORK_INTERCEPT='true'\n" >>"$WORK/install.env"
rm -f "$WORK/guard.args"
AGENTICGUARD_FAKE_UPSTREAM_READY=false "$CONTROL" start
for _ in {1..40}; do
    [[ -s "$WORK/guard.args" ]] && break
    sleep 0.05
done
assert_default_network_intercept
grep -Fxq -- "--network-intercept-capture=true" "$WORK/guard.args"
"$CONTROL" stop

# System-proxy ownership is transferred only when the original enabled proxy
# matches Guard's selected loopback upstream. Stop and health fail-open must
# restore the exact original settings; unrelated/disabled services are skipped.
remove_env_key GUARD_ORIGIN_RELAY_EGRESS_PROXY
remove_env_key GUARD_MANAGE_SYSTEM_PROXY
remove_env_key GUARD_ORIGIN_RELAY_ENABLED
printf "GUARD_ORIGIN_RELAY_EGRESS_PROXY='http://127.0.0.1:7890'\n" >>"$WORK/install.env"
printf "GUARD_MANAGE_SYSTEM_PROXY='true'\n" >>"$WORK/install.env"
printf "GUARD_ORIGIN_RELAY_ENABLED='true'\n" >>"$WORK/install.env"
rm -rf "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR"
mkdir -p "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR"
printf 'on\n127.0.0.1\n7890\n' >"$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/webproxy"
printf 'on\n127.0.0.1\n7890\n' >"$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/securewebproxy"
: >"$AGENTICGUARD_FAKE_NETWORKSETUP_LOG"
AGENTICGUARD_FAKE_SCUTIL_USE_NETWORK_STATE=true "$CONTROL" start
[[ -s "$AGENTICGUARD_RUNTIME_DIR/managed-system-proxy.tsv" ]]
grep -Fq -- "-setwebproxy Wi-Fi 127.0.0.1 18080" "$AGENTICGUARD_FAKE_NETWORKSETUP_LOG"
grep -Fq -- "-setsecurewebproxy Wi-Fi 127.0.0.1 18080" "$AGENTICGUARD_FAKE_NETWORKSETUP_LOG"
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/webproxy" | tr '\n' ':')" == "127.0.0.1:18080:" ]]
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/securewebproxy" | tr '\n' ':')" == "127.0.0.1:18080:" ]]
AGENTICGUARD_FAKE_SCUTIL_USE_NETWORK_STATE=true AGENTICGUARD_FAKE_READY=false \
    AGENTICGUARD_RESTART_LOOP_WINDOW_SECONDS=60 \
    "$CONTROL" recover-network
[[ ! -e "$AGENTICGUARD_RUNTIME_DIR/managed-system-proxy.tsv" ]]
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/webproxy" | tr '\n' ':')" == "127.0.0.1:7890:" ]]
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/securewebproxy" | tr '\n' ':')" == "127.0.0.1:7890:" ]]
"$CONTROL" stop

AGENTICGUARD_FAKE_SCUTIL_USE_NETWORK_STATE=true "$CONTROL" start
[[ -s "$AGENTICGUARD_RUNTIME_DIR/managed-system-proxy.tsv" ]]
AGENTICGUARD_FAKE_SCUTIL_USE_NETWORK_STATE=true "$CONTROL" stop
[[ ! -e "$AGENTICGUARD_RUNTIME_DIR/managed-system-proxy.tsv" ]]
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/webproxy" | tr '\n' ':')" == "127.0.0.1:7890:" ]]
[[ "$(sed -n '2p;3p' "$AGENTICGUARD_FAKE_NETWORKSETUP_DIR/securewebproxy" | tr '\n' ':')" == "127.0.0.1:7890:" ]]
remove_env_key GUARD_ORIGIN_RELAY_ENABLED
printf "GUARD_ORIGIN_RELAY_ENABLED='false'\n" >>"$WORK/install.env"

# Any controller-internal error must clear managed PF state before exiting.
broken_control="$WORK/broken-control"
awk '
    /^        start_guard \|\| exit 1$/ {
        print "        command_that_must_fail"
        found = 1
        next
    }
    { print }
    END { if (!found) exit 1 }
' "$CONTROL" >"$broken_control"
chmod 0755 "$broken_control"
: >"$AGENTICGUARD_FAKE_PF_LOG"
if "$broken_control" start >/dev/null 2>&1; then
    echo "controller internal failure unexpectedly succeeded" >&2
    exit 1
fi
grep -Fq -- "-a com.apple/agenticguard-0123456789abcdef -F all" "$AGENTICGUARD_FAKE_PF_LOG"

# Explicit cleanup without a valid terminal lease must not call PF at all.
rm -f "$AGENTICGUARD_RUNTIME_DIR/pf-anchor"
: >"$AGENTICGUARD_FAKE_PF_LOG"
"$CONTROL" clear-network
[[ ! -s "$AGENTICGUARD_FAKE_PF_LOG" ]] ||
    { echo "controller touched PF without a current-terminal anchor lease" >&2; exit 1; }

# Finder/Launchpad removal deletes the app bundle without invoking package
# scripts. The safety job must hand off to the installed purge helper once the
# bundle is gone, while normal recovery with the app present must not.
: >"$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"
rm -rf "$AGENTICGUARD_DESKTOP_APP"
AGENTICGUARD_AUTO_CLEANUP_GRACE_SECONDS=15 "$CONTROL" recover-network
if grep -Fq "bootstrap system $AGENTICGUARD_AUTO_UNINSTALL_PLIST" "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG"; then
    echo "recover-network scheduled uninstall during the grace interval" >&2
    exit 1
fi
[[ -s "$AGENTICGUARD_RUNTIME_DIR/app-uninstall-observed" ]]
AGENTICGUARD_AUTO_CLEANUP_GRACE_SECONDS=0 "$CONTROL" recover-network
grep -Fq "bootstrap system $AGENTICGUARD_AUTO_UNINSTALL_PLIST" "$AGENTICGUARD_FAKE_LAUNCHCTL_LOG" ||
    { echo "recover-network did not start automatic uninstall" >&2; exit 1; }
grep -Fq -- "--automatic" "$AGENTICGUARD_AUTO_UNINSTALL_PLIST" ||
    { echo "automatic uninstall job did not target the purge helper" >&2; exit 1; }

echo "LIFECYCLE_CONTROL_TEST_OK"
