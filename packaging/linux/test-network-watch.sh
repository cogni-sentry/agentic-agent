#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
WATCH="$ROOT_DIR/packaging/linux/agenticguard-network-watch"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-linux-watch.XXXXXX")"
GUARD_PID=""
WATCH_PID=""
cleanup() {
    for pid in "$WATCH_PID" "$GUARD_PID"; do
        [[ "$pid" =~ ^[0-9]+$ ]] && kill -KILL "$pid" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$WORK/guard"
cat >"$WORK/guard/main.go" <<'EOF'
package main

import "time"

func main() {
	for {
		time.Sleep(time.Hour)
	}
}
EOF
(
    cd "$WORK/guard"
    GO111MODULE=off go build -o "$WORK/fake-guard" .
)
mkdir -p "$WORK/busy-guard"
cat >"$WORK/busy-guard/main.go" <<'EOF'
package main

import "os"

func main() {
	for {
		_, _ = os.ReadFile("/proc/self/stat")
	}
}
EOF
(
    cd "$WORK/busy-guard"
    GO111MODULE=off go build -o "$WORK/busy-guard-bin" .
)

cat >"$WORK/unhealthy-curl" <<'EOF'
#!/bin/sh
exit 22
EOF
cat >"$WORK/fake-systemctl" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "show" ]; then
    printf '%s\n' "${AGENTICGUARD_TEST_MAIN_PID:?}"
    exit 0
fi
exit 1
EOF
cat >"$WORK/fake-nft" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"${AGENTICGUARD_TEST_NFT_LOG:?}"
EOF
chmod 0755 "$WORK/unhealthy-curl" "$WORK/fake-systemctl" "$WORK/fake-nft"

"$WORK/fake-guard" &
GUARD_PID=$!
kill -STOP "$GUARD_PID"

export AGENTICGUARD_TEST_MAIN_PID="$GUARD_PID"
export AGENTICGUARD_TEST_NFT_LOG="$WORK/nft.log"
AGENTICGUARD_WATCH_CURL="$WORK/unhealthy-curl" \
AGENTICGUARD_WATCH_SYSTEMCTL="$WORK/fake-systemctl" \
AGENTICGUARD_WATCH_NFT="$WORK/fake-nft" \
AGENTICGUARD_WATCH_SERVICE="agenticguard-test.service" \
AGENTICGUARD_WATCH_FAILURES=2 \
AGENTICGUARD_WATCH_INTERVAL=1 \
AGENTICGUARD_WATCH_GRACE_SECONDS=2 \
AGENTICGUARD_WATCH_STARTUP_GRACE_SECONDS=0 \
    "$WATCH" >"$WORK/watch.log" 2>&1 &
WATCH_PID=$!

exited=false
for _ in {1..20}; do
    if ! kill -0 "$GUARD_PID" 2>/dev/null; then
        exited=true
        break
    fi
    sleep 0.25
done
[[ "$exited" == true ]] || {
    echo "watchdog did not terminate the frozen Guard PID" >&2
    exit 1
}
grep -Fq "delete table inet agenticguard_guard" "$AGENTICGUARD_TEST_NFT_LOG"
grep -Fq "circuit-breaking pid=$GUARD_PID" "$WORK/watch.log"
kill -TERM "$WATCH_PID" 2>/dev/null || true
wait "$WATCH_PID" 2>/dev/null || true
WATCH_PID=""

"$WORK/fake-guard" &
GUARD_PID=$!
export AGENTICGUARD_TEST_MAIN_PID="$GUARD_PID"
AGENTICGUARD_WATCH_CURL="$WORK/unhealthy-curl" \
AGENTICGUARD_WATCH_SYSTEMCTL="$WORK/fake-systemctl" \
AGENTICGUARD_WATCH_NFT="$WORK/fake-nft" \
AGENTICGUARD_WATCH_SERVICE="agenticguard-test.service" \
AGENTICGUARD_WATCH_FAILURES=1 \
AGENTICGUARD_WATCH_INTERVAL=1 \
AGENTICGUARD_WATCH_GRACE_SECONDS=1 \
AGENTICGUARD_WATCH_STARTUP_GRACE_SECONDS=3 \
    "$WATCH" >"$WORK/watch-startup.log" 2>&1 &
WATCH_PID=$!
sleep 2
kill -0 "$GUARD_PID" 2>/dev/null || {
    echo "watchdog terminated Guard during its startup grace period" >&2
    exit 1
}
exited=false
for _ in {1..30}; do
    if ! kill -0 "$GUARD_PID" 2>/dev/null; then
        exited=true
        break
    fi
    sleep 0.25
done
[[ "$exited" == true ]] || {
    echo "watchdog did not terminate Guard after startup grace expired" >&2
    exit 1
}
grep -Fq "circuit-breaking pid=$GUARD_PID" "$WORK/watch-startup.log"
kill -TERM "$WATCH_PID" 2>/dev/null || true
wait "$WATCH_PID" 2>/dev/null || true
WATCH_PID=""

"$WORK/busy-guard-bin" &
GUARD_PID=$!
export AGENTICGUARD_TEST_MAIN_PID="$GUARD_PID"
AGENTICGUARD_WATCH_CURL="$WORK/unhealthy-curl" \
AGENTICGUARD_WATCH_SYSTEMCTL="$WORK/fake-systemctl" \
AGENTICGUARD_WATCH_NFT="$WORK/fake-nft" \
AGENTICGUARD_WATCH_SERVICE="agenticguard-test.service" \
AGENTICGUARD_WATCH_FAILURES=1 \
AGENTICGUARD_WATCH_INTERVAL=1 \
AGENTICGUARD_WATCH_GRACE_SECONDS=1 \
AGENTICGUARD_WATCH_STARTUP_GRACE_SECONDS=0 \
AGENTICGUARD_WATCH_CPU_ACTIVE_GRACE_SECONDS=5 \
    "$WATCH" >"$WORK/watch-active.log" 2>&1 &
WATCH_PID=$!

sleep 2
kill -0 "$GUARD_PID" 2>/dev/null || {
    echo "watchdog terminated a CPU-active Guard during its active-work grace period" >&2
    exit 1
}
kill -STOP "$GUARD_PID" 2>/dev/null || true
exited=false
for _ in {1..20}; do
    if ! kill -0 "$GUARD_PID" 2>/dev/null; then
        exited=true
        break
    fi
    sleep 0.25
done
kill -KILL "$GUARD_PID" 2>/dev/null || true
[[ "$exited" == true ]] || {
    echo "watchdog did not terminate Guard after CPU activity stopped" >&2
    exit 1
}
kill -TERM "$WATCH_PID" 2>/dev/null || true
wait "$WATCH_PID" 2>/dev/null || true
WATCH_PID=""

echo "[watch] Verify in-service pid-file supervision"
"$WORK/fake-guard" &
GUARD_PID=$!
kill -STOP "$GUARD_PID"
printf '%s\n' "$GUARD_PID" >"$WORK/guard.pid"
AGENTICGUARD_WATCH_CURL="$WORK/unhealthy-curl" \
AGENTICGUARD_WATCH_PID_FILE="$WORK/guard.pid" \
AGENTICGUARD_WATCH_NFT="$WORK/fake-nft" \
AGENTICGUARD_WATCH_FAILURES=1 \
AGENTICGUARD_WATCH_INTERVAL=1 \
AGENTICGUARD_WATCH_GRACE_SECONDS=1 \
AGENTICGUARD_WATCH_STARTUP_GRACE_SECONDS=0 \
    "$WATCH" >"$WORK/watch-pid-file.log" 2>&1 &
WATCH_PID=$!
for _ in {1..20}; do
    [[ -e "$WORK/watch-pid-file.log" ]] && break
    sleep 0.05
done
[[ -e "$WORK/watch-pid-file.log" ]] ||
    { echo "pid-file watchdog did not start" >&2; exit 1; }
exited=false
for _ in {1..20}; do
    if ! kill -0 "$GUARD_PID" 2>/dev/null; then
        exited=true
        break
    fi
    sleep 0.25
done
[[ "$exited" == true ]] ||
    { echo "pid-file watchdog did not terminate Guard" >&2; exit 1; }
grep -Fq "circuit-breaking pid=$GUARD_PID" "$WORK/watch-pid-file.log"
kill -TERM "$WATCH_PID" 2>/dev/null || true
wait "$WATCH_PID" 2>/dev/null || true
WATCH_PID=""

echo "LINUX_NETWORK_WATCH_TEST_OK"
