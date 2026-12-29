#!/bin/bash
set -Eeuo pipefail

# Focused Linux nftables E2E for the runtime QUIC downgrade control. This can
# run in an isolated privileged container without installing the full package;
# proxy-circuit.sh remains the full lifecycle and mTLS audit matrix.
[[ "$(uname -s)" == "Linux" && "$(id -u)" -eq 0 ]] || {
    echo "Linux nftables QUIC smoke must run as root" >&2
    exit 77
}

BIN="${AGENTICGUARD_E2E_BIN:-./bin/guard-linux}"
LISTEN_PORT="${AGENTICGUARD_E2E_LISTEN_PORT:-28480}"
UI_PORT="${AGENTICGUARD_E2E_UI_PORT:-28481}"
LOCAL_IP="${AGENTICGUARD_E2E_LOCAL_IP:-$(python3 -c '
import socket

connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
connection.connect(("192.0.2.1", 443))
print(connection.getsockname()[0])
connection.close()
' 2>/dev/null || true)}"
[[ "$LOCAL_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    echo "non-loopback IPv4 address is required for the UDP/443 probe" >&2
    exit 1
}

WORK="$(mktemp -d /tmp/agenticguard-nftables-quic.XXXXXX)"
QUIC_PROBE_SOURCE="$(cd "$(dirname "$0")" && pwd)/quic-probe.py"
QUIC_PROBE="$(mktemp /tmp/agenticguard-quic-probe.XXXXXX)"
install -m 0644 "$QUIC_PROBE_SOURCE" "$QUIC_PROBE"
GUARD_PID=""
UDP_PID=""
cleanup() {
    status=$?
    set +e
    [[ -n "$UDP_PID" ]] && kill -KILL "$UDP_PID" 2>/dev/null
    [[ -n "$GUARD_PID" ]] && kill -TERM "$GUARD_PID" 2>/dev/null
    [[ -n "$GUARD_PID" ]] && wait "$GUARD_PID" 2>/dev/null
    rm -f -- "$QUIC_PROBE"
    rm -rf -- "$WORK"
    exit "$status"
}
trap cleanup EXIT HUP INT TERM

"$BIN" run \
    --listen "127.0.0.1:${LISTEN_PORT}" \
    --ui-listen "127.0.0.1:${UI_PORT}" \
    --state-file "$WORK/guard-state.json" \
    --state-db "$WORK/guard.db" \
    --bridge-socket "$WORK/guard.sock" \
    --local-mitm-dir "$WORK/local-mitm" \
    --app-id com.example.linux-nftables-e2e \
    --terminal-id linux-nftables-e2e \
    --network-intercept=true \
    --network-intercept-mode=nftables \
    --pass-through-tcp-ports 22,3389 \
    --asset-discovery=false \
    --runtime-capture=false \
    >"$WORK/guard.log" 2>&1 &
GUARD_PID=$!

status_url="http://127.0.0.1:${UI_PORT}/api/control-status"
ready=false
for _ in {1..100}; do
    if curl --noproxy '*' -fsS "$status_url" |
        python3 -c '
import json
import sys

status = json.load(sys.stdin)
raise SystemExit(0 if status.get("network_intercept_ready") else 1)
' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 0.1
done
[[ "$ready" == true ]] || {
    cat "$WORK/guard.log" >&2
    exit 1
}

ui_token() {
    curl --noproxy '*' -fsS "http://127.0.0.1:${UI_PORT}/" |
        python3 -c '
import re
import sys

match = re.search(
    r"<meta[^>]+name=\"guard-ui-token\"[^>]+content=\"([^\"]+)\"",
    sys.stdin.read(),
)
if not match:
    raise SystemExit("Guard UI token was not found")
print(match.group(1))
'
}

set_quic_downgrade() {
    curl --noproxy '*' -fsS -X PUT \
        -H "X-AgenticGuard-UI-Token: $(ui_token)" \
        -H 'Content-Type: application/json' \
        -d "{\"enabled\":$1}" \
        "http://127.0.0.1:${UI_PORT}/api/quic-downgrade" >/dev/null
}

wait_quic_downgrade() {
    expected="$1"
    for _ in {1..40}; do
        actual="$(curl --noproxy '*' -fsS "$status_url" |
            python3 -c 'import json,sys; print(str(json.load(sys.stdin).get("quic_downgrade_enabled")).lower())')"
        [[ "$actual" == "$expected" ]] && return 0
        sleep 0.25
    done
    echo "QUIC downgrade did not become $expected" >&2
    return 1
}

received="$WORK/received.txt"
ready_file="$WORK/udp-ready.txt"
python3 - "$received" "$ready_file" >"$WORK/udp-server.log" 2>&1 <<'PY' &
import socket
import sys
import time
from pathlib import Path

received = Path(sys.argv[1])
ready = Path(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("0.0.0.0", 443))
sock.settimeout(0.5)
ready.write_text("ready", encoding="utf-8")
count = 0
deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    try:
        sock.recvfrom(2048)
    except TimeoutError:
        continue
    count += 1
    received.write_text(str(count), encoding="utf-8")
sock.close()
PY
UDP_PID=$!
for _ in {1..40}; do
    [[ -r "$ready_file" ]] && break
    sleep 0.05
done
[[ -r "$ready_file" ]]

probe() {
    expect_refused="$1"
    mode=delivered
    [[ "$expect_refused" == "1" ]] && mode=refused
    su -s /bin/sh nobody -c "python3 '$QUIC_PROBE' '$LOCAL_IP' '$mode'"
}

pid_before="$(cat /proc/"$GUARD_PID"/stat 2>/dev/null || true)"
wait_quic_downgrade true
probe 1
[[ ! -e "$received" ]]

set_quic_downgrade false
wait_quic_downgrade false
sleep 6
probe 0
for _ in {1..30}; do
    [[ -r "$received" ]] && break
    sleep 0.1
done
[[ "$(cat "$received" 2>/dev/null || true)" == "1" ]]

set_quic_downgrade true
wait_quic_downgrade true
sleep 6
probe 1
kill -0 "$GUARD_PID"
[[ -n "$pid_before" ]]

echo "LINUX_NFTABLES_QUIC_E2E_OK pid=$GUARD_PID"
