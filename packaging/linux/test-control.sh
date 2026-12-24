#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
CONTROL="$ROOT_DIR/packaging/linux/agenticguard-control"
raw_work="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-linux-control.XXXXXX")"
WORK="$(cd "$raw_work" && pwd -P)"
cleanup() {
    for pid_file in "$WORK/runtime/guard.pid" "$WORK/runtime/network-watch.pid"; do
        if [ -r "$pid_file" ]; then
            pid="$(tr -d '[:space:]' <"$pid_file")"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$WORK/runtime" "$WORK/logs"

mkdir -p "$WORK/guard-src"
cat >"$WORK/guard-src/main.go" <<'EOF'
package main

import (
	"os"
	"strings"
	"time"
)

func main() {
	if path := os.Getenv("AGENTICGUARD_FAKE_ARGS"); path != "" {
		_ = os.WriteFile(path, []byte(strings.Join(os.Args[1:], "\n")), 0o600)
	}
	for {
		time.Sleep(time.Second)
	}
}
EOF
(
    cd "$WORK/guard-src"
    GO111MODULE=off go build -o "$WORK/fake-guard" .
)

cat >"$WORK/fake-curl" <<'EOF'
#!/bin/sh
case " $* " in
    *" https://"*)
        exit "${AGENTICGUARD_FAKE_PREFLIGHT_OK:-0}"
        ;;
esac
pid_file="${AGENTICGUARD_RUNTIME_DIR:?}/guard.pid"
if [ "${AGENTICGUARD_FAKE_LEGACY_SYSTEMD:-false}" = "true" ] &&
    [ -e "${AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE:?}" ]; then
    exit 0
fi
[ -r "$pid_file" ] || exit 7
pid="$(tr -d '[:space:]' <"$pid_file")"
kill -0 "$pid" 2>/dev/null || exit 7
[ "${AGENTICGUARD_FAKE_LOCAL_HEALTH:-true}" = "true" ]
EOF

cat >"$WORK/fake-systemctl" <<'EOF'
#!/bin/sh
if [ "${AGENTICGUARD_FAKE_LEGACY_SYSTEMD:-false}" = "true" ]; then
    active_file="${AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE:?}"
    case "${1:-} ${2:-}" in
        "cat agenticguard-guard.service") exit 0 ;;
        "is-active --quiet")
            [ "${3:-}" = "agenticguard-guard.service" ] && [ -e "$active_file" ] && exit 0
            ;;
        "start agenticguard-guard.service")
            : >"$active_file"
            exit 0
            ;;
        "stop agenticguard-guard.service")
            rm -f "$active_file"
            exit 0
            ;;
    esac
fi
exit 1
EOF

cat >"$WORK/fake-nft" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"${AGENTICGUARD_FAKE_NFT_LOG:?}"
EOF
cat >"$WORK/fake-cgroup-release" <<'EOF'
#!/bin/sh
printf '%s\n' released >>"${AGENTICGUARD_FAKE_CGROUP_RELEASE_LOG:?}"
EOF

chmod 0755 "$WORK/fake-guard" "$WORK/fake-curl" "$WORK/fake-systemctl" \
    "$WORK/fake-nft" "$WORK/fake-cgroup-release"

printf 'test-ca\n' >"$WORK/ca.pem"
printf 'test-client\n' >"$WORK/mtls.pem"
cat >"$WORK/install.env" <<EOF
GUARD_LISTEN='127.0.0.1:18080'
GUARD_UI_LISTEN='127.0.0.1:18081'
GUARD_GATEWAY='10.0.0.1:8443'
GUARD_GATEWAY_SERVER_NAME='gateway'
GUARD_TRANSPORT_CA='$WORK/ca.pem'
GUARD_CLIENT_CERT='$WORK/mtls.pem'
GUARD_CLIENT_KEY='$WORK/mtls.pem'
GUARD_APP_ID='com.example.test'
GUARD_STATE_FILE='$WORK/runtime/guard-state.json'
GUARD_STATE_DB='$WORK/runtime/guard.db'
GUARD_BRIDGE_SOCKET='$WORK/runtime/guard.sock'
GUARD_HEARTBEAT_INTERVAL='5s'
GUARD_HEARTBEAT_TIMEOUT='10s'
GUARD_HEARTBEAT_FAILURES='3'
GUARD_GATEWAY_CONNECT_RETRIES='2'
GUARD_ASSET_DISCOVERY='false'
GUARD_ASSET_INTERVAL='30s'
GUARD_ASSET_FULL_INTERVAL='15m'
GUARD_ASSET_TIMEOUT='5m'
GUARD_ASSET_CPU_BUDGET='10'
GUARD_ASSET_INCLUDE_DEFAULT_HOMES='false'
GUARD_ORIGIN_RELAY_ENABLED='false'
GUARD_ORIGIN_RELAY_PROXY_AUTO='false'
GUARD_NETWORK_INTERCEPT='true'
GUARD_NETWORK_INTERCEPT_MODE='auto'
GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup'
GUARD_ADR_ENABLED='false'
GUARD_PASS_THROUGH_TCP_PORTS='22,3389'
EOF

export AGENTICGUARD_BIN="$WORK/fake-guard"
export AGENTICGUARD_CONTROL_BIN="$CONTROL"
export AGENTICGUARD_ENV_FILE="$WORK/install.env"
export AGENTICGUARD_RUNTIME_DIR="$WORK/runtime"
export AGENTICGUARD_LOG_FILE="$WORK/logs/guard.log"
export AGENTICGUARD_SYSTEMD_UNIT="agenticguard-test.service"
export AGENTICGUARD_CURL="$WORK/fake-curl"
export AGENTICGUARD_NFT="$WORK/fake-nft"
export AGENTICGUARD_SYSTEMCTL="$WORK/fake-systemctl"
export AGENTICGUARD_HEALTH_ATTEMPTS=4
export AGENTICGUARD_NETWORK_WATCH=false
export AGENTICGUARD_CONTROL_ALLOW_NONROOT=true
export AGENTICGUARD_FAKE_ARGS="$WORK/guard.args"
export AGENTICGUARD_FAKE_NFT_LOG="$WORK/nft.log"
export AGENTICGUARD_CGROUP_RELEASE="$WORK/fake-cgroup-release"
export AGENTICGUARD_FAKE_CGROUP_RELEASE_LOG="$WORK/cgroup-release.log"

export AGENTICGUARD_FAKE_PREFLIGHT_OK=1
"$CONTROL" start >"$WORK/start.log" 2>&1
for _ in {1..40}; do
    [ -s "$AGENTICGUARD_FAKE_ARGS" ] && break
    sleep 0.05
done
grep -Fxq -- "--network-intercept=true" "$AGENTICGUARD_FAKE_ARGS"
grep -Fxq -- "--network-intercept-cgroup" "$AGENTICGUARD_FAKE_ARGS"
grep -Fxq -- "/sys/fs/cgroup" "$AGENTICGUARD_FAKE_ARGS"
if grep -Fq "Gateway mTLS preflight failed" "$WORK/start.log"; then
    echo "management outage incorrectly disabled autonomous Linux interception" >&2
    exit 1
fi
export AGENTICGUARD_FAKE_LEGACY_SYSTEMD=true
export AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE="$WORK/mixed-systemd-active"
: >"$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE"
"$CONTROL" stop
[ ! -e "$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE" ]
grep -Fxq released "$WORK/cgroup-release.log"
unset AGENTICGUARD_FAKE_LEGACY_SYSTEMD AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE

export AGENTICGUARD_FAKE_PREFLIGHT_OK=1
export AGENTICGUARD_FAKE_LOCAL_HEALTH=false
: >"$AGENTICGUARD_FAKE_NFT_LOG"
if "$CONTROL" start >/dev/null 2>&1; then
    echo "failed direct startup unexpectedly succeeded" >&2
    exit 1
fi
if [ -s "$WORK/runtime/guard.pid" ]; then
    echo "failed Guard startup left a pid file" >&2
    exit 1
fi
grep -Fq "delete table inet agenticguard_guard" "$AGENTICGUARD_FAKE_NFT_LOG"

export AGENTICGUARD_FAKE_LEGACY_SYSTEMD=true
export AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE="$WORK/legacy-systemd-active"
: >"$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE"
"$CONTROL" status
"$CONTROL" start
[ -e "$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE" ]
"$CONTROL" stop
[ ! -e "$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE" ]
"$CONTROL" start
[ -e "$AGENTICGUARD_FAKE_SYSTEMD_ACTIVE_FILE" ]
"$CONTROL" status

echo "[control] Verify terminal service does not start a separate watchdog unit"
"$CONTROL" stop
rm -f "$WORK/systemctl.log"
"$CONTROL" start
if grep -Eq 'start .*network-watch' "$WORK/systemctl.log" 2>/dev/null; then
    echo "lifecycle controller started a separate watchdog service" >&2
    exit 1
fi
"$CONTROL" stop

echo "LINUX_CONTROL_TEST_OK"
