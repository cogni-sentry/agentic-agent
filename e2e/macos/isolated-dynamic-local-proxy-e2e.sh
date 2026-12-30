#!/bin/bash
set -Eeuo pipefail

# Validate that a loopback system proxy discovered after Guard has installed PF
# enters both the transparent bridge and the PF local-proxy redirect rule. The
# scenario then moves the system proxy to a second port and verifies that PF
# removes the old port before the bridge stops recognizing it.
#
# The test only captures a documentation address that is not used elsewhere
# and restores the selected network service's original disabled proxy fields.
[[ "$(id -u)" -eq 0 ]] || {
    echo "isolated dynamic local-proxy e2e requires root" >&2
    exit 77
}

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="${AGENTICGUARD_E2E_GUARD:-$ROOT_DIR/bin/guard}"
PROXY_TEST="$ROOT_DIR/e2e/macos/isolated-connect-proxy.py"
LOCAL_MITM_DIR="${AGENTICGUARD_E2E_LOCAL_MITM_DIR:-/usr/local/agenticguard/config/certs/local-mitm}"
SERVICE="${AGENTICGUARD_E2E_SERVICE:-Wi-Fi}"
TARGET_USER="${AGENTICGUARD_TEST_USER:-${SUDO_USER:-}}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    TARGET_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
[[ -n "$TARGET_USER" && "$TARGET_USER" != "root" && -x "$GUARD" ]] || {
    echo "a non-root target user and built Guard binary are required" >&2
    exit 64
}
[[ -x "$PROXY_TEST" ]] || {
    echo "local CONNECT proxy fixture is unavailable: $PROXY_TEST" >&2
    exit 64
}
[[ -r "$LOCAL_MITM_DIR/local-mitm-ca.crt" ]] || {
    echo "a system-trusted local MITM directory is required: $LOCAL_MITM_DIR" >&2
    exit 64
}

PFCTL=/sbin/pfctl
IFCONFIG=/sbin/ifconfig
NETWORKSETUP=/usr/sbin/networksetup
ORIGIN_PORT=28444
PROXY_PORT_ONE=27901
PROXY_PORT_TWO=27902
TEST_PORT=28380
UI_PORT=28381
BRIDGE_PORT=28282
REDIRECT_IP=127.0.0.9
CAPTURE_HOST=192.0.2.250
ANCHOR_SCOPE="macos-dynamic-local-proxy-e2e-$$"
GUARD_SOURCE_PORT_MIN=33000
GUARD_SOURCE_PORT_MAX=37095
WORK="$(mktemp -d /tmp/agenticguard-dynamic-proxy-e2e.XXXXXX)"
chmod 0755 "$WORK"
ANCHOR_FILE="$WORK/runtime/pf-anchor"
GUARD_PID=""
ORIGIN_PID=""
PROXY_ONE_PID=""
PROXY_TWO_PID=""
WEB_PROXY_BEFORE=""
SECURE_PROXY_BEFORE=""

proxy_field() {
    local output="$1"
    local name="$2"
    printf '%s\n' "$output" |
        /usr/bin/awk -F': ' -v name="$name" '$1 == name { print $2; exit }'
}

restore_network_proxy() {
    local kind="$1"
    local output="$2"
    local enabled server port
    enabled="$(proxy_field "$output" Enabled)"
    server="$(proxy_field "$output" Server)"
    port="$(proxy_field "$output" Port)"
    [[ -n "$server" && "$port" =~ ^[0-9]+$ ]] || return 1
    "$NETWORKSETUP" -set"$kind" "$SERVICE" "$server" "$port"
    if [[ "$enabled" == "Yes" ]]; then
        "$NETWORKSETUP" -set"$kind"state "$SERVICE" on
    else
        "$NETWORKSETUP" -set"$kind"state "$SERVICE" off
    fi
}

managed_anchor() {
    [[ -r "$ANCHOR_FILE" ]] || return 1
    local anchor
    anchor="$(/usr/bin/tr -d '[:space:]' <"$ANCHOR_FILE" 2>/dev/null || true)"
    [[ "$anchor" =~ ^com\.apple/agenticguard-[0-9a-f]{16}$ ]] || return 1
    printf '%s\n' "$anchor"
}

cleanup() {
    local exit_code=$?
    set +e
    [[ -n "$GUARD_PID" ]] && kill -KILL "$GUARD_PID" 2>/dev/null
    [[ -n "$ORIGIN_PID" ]] && kill -KILL "$ORIGIN_PID" 2>/dev/null
    [[ -n "$PROXY_ONE_PID" ]] && kill -KILL "$PROXY_ONE_PID" 2>/dev/null
    [[ -n "$PROXY_TWO_PID" ]] && kill -KILL "$PROXY_TWO_PID" 2>/dev/null
    [[ -n "$GUARD_PID" ]] && wait "$GUARD_PID" 2>/dev/null
    [[ -n "$ORIGIN_PID" ]] && wait "$ORIGIN_PID" 2>/dev/null
    [[ -n "$PROXY_ONE_PID" ]] && wait "$PROXY_ONE_PID" 2>/dev/null
    [[ -n "$PROXY_TWO_PID" ]] && wait "$PROXY_TWO_PID" 2>/dev/null
    [[ -n "$WEB_PROXY_BEFORE" ]] &&
        restore_network_proxy webproxy "$WEB_PROXY_BEFORE" >/dev/null 2>&1
    [[ -n "$SECURE_PROXY_BEFORE" ]] &&
        restore_network_proxy securewebproxy "$SECURE_PROXY_BEFORE" >/dev/null 2>&1
    anchor="$(managed_anchor 2>/dev/null || true)"
    [[ -n "$anchor" ]] && "$PFCTL" -a "$anchor" -F all >/dev/null 2>&1
    "$PFCTL" -k 0.0.0.0/0 -k "$REDIRECT_IP" >/dev/null 2>&1
    "$IFCONFIG" lo0 -alias "$REDIRECT_IP" >/dev/null 2>&1
    if [[ "$exit_code" -eq 0 && "${AGENTICGUARD_E2E_KEEP_WORK:-false}" != "true" ]]; then
        rm -rf "$WORK"
    else
        echo "dynamic local-proxy e2e work directory preserved at $WORK" >&2
    fi
}
trap cleanup EXIT

WEB_PROXY_BEFORE="$("$NETWORKSETUP" -getwebproxy "$SERVICE")"
SECURE_PROXY_BEFORE="$("$NETWORKSETUP" -getsecurewebproxy "$SERVICE")"
if [[ "$(proxy_field "$WEB_PROXY_BEFORE" Enabled)" != "No" ||
    "$(proxy_field "$SECURE_PROXY_BEFORE" Enabled)" != "No" ||
    "$("$NETWORKSETUP" -getautoproxyurl "$SERVICE")" == *"Enabled: Yes"* ]]; then
    echo "$SERVICE already has an enabled proxy or PAC; refusing to disturb it" >&2
    exit 64
fi

mkdir -p "$WORK/runtime"
CA_KEY="$WORK/ca.key"
CA_CERT="$WORK/ca.pem"
ORIGIN_KEY="$WORK/origin.key"
ORIGIN_CSR="$WORK/origin.csr"
ORIGIN_CERT="$WORK/origin.pem"
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CA_KEY" -out "$CA_CERT" -days 1 \
    -subj '/CN=AgenticGuard Dynamic Proxy E2E CA' >/dev/null 2>&1
/usr/bin/openssl req -newkey rsa:2048 -nodes \
    -keyout "$ORIGIN_KEY" -out "$ORIGIN_CSR" \
    -subj '/CN=localhost' >/dev/null 2>&1
/usr/bin/openssl x509 -req -in "$ORIGIN_CSR" \
    -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$WORK/ca.srl" \
    -out "$ORIGIN_CERT" -days 1 \
    -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') \
    >/dev/null 2>&1

/usr/bin/openssl s_server -quiet -accept "$ORIGIN_PORT" \
    -cert "$ORIGIN_CERT" -key "$ORIGIN_KEY" -www \
    >"$WORK/origin.log" 2>&1 &
ORIGIN_PID=$!
python3 "$PROXY_TEST" --listen "127.0.0.1:$PROXY_PORT_ONE" \
    --log "$WORK/proxy-one.jsonl" >"$WORK/proxy-one.stdout" \
    2>"$WORK/proxy-one.stderr" &
PROXY_ONE_PID=$!
python3 "$PROXY_TEST" --listen "127.0.0.1:$PROXY_PORT_TWO" \
    --log "$WORK/proxy-two.jsonl" >"$WORK/proxy-two.stdout" \
    2>"$WORK/proxy-two.stderr" &
PROXY_TWO_PID=$!

wait_port() {
    local port="$1"
    local ready=false
    for _ in {1..50}; do
        if /usr/bin/nc -z 127.0.0.1 "$port" >/dev/null 2>&1; then
            ready=true
            break
        fi
        sleep 0.1
    done
    [[ "$ready" == true ]] || {
        echo "fixture on port $port did not start" >&2
        exit 1
    }
}
wait_port "$ORIGIN_PORT"
wait_port "$PROXY_PORT_ONE"
wait_port "$PROXY_PORT_TWO"

cat "$LOCAL_MITM_DIR/local-mitm-ca.crt" "$CA_CERT" >"$WORK/client-ca-bundle.pem"
chmod 0644 "$WORK/client-ca-bundle.pem"

"$GUARD" run \
    --listen "127.0.0.1:$TEST_PORT" --ui-listen "127.0.0.1:$UI_PORT" \
    --local-mitm-dir "$LOCAL_MITM_DIR" \
    --local-origin-ca "$CA_CERT" \
    --app-id com.openai.codex \
    --state-file "$WORK/state.json" --state-db "$WORK/guard.db" \
    --bridge-socket "$WORK/guard.sock" \
    --network-intercept=true --network-intercept-capture=true \
    --network-intercept-listen "$REDIRECT_IP:$BRIDGE_PORT" \
    --network-intercept-ipv6=false \
    --pf-anchor-scope "$ANCHOR_SCOPE" \
    --pf-anchor-file "$ANCHOR_FILE" \
    --network-intercept-hosts "$CAPTURE_HOST" \
    --network-intercept-ports 443 \
    --pass-through-tcp-ports 22,3389 \
    --asset-discovery=false --runtime-capture=false \
    --heartbeat-interval 1s --heartbeat-timeout 1s --heartbeat-failures 1 \
    >"$WORK/guard.log" 2>&1 &
GUARD_PID=$!

snapshot() {
    curl --noproxy '*' -fsS --max-time 1 \
        "http://127.0.0.1:$UI_PORT/api/snapshot"
}

ready=false
for _ in {1..120}; do
    if snapshot >"$WORK/snapshot.json" 2>/dev/null &&
        python3 - "$WORK/snapshot.json" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
raise SystemExit(0 if snapshot["network_intercept"]["ready"] else 1)
PY
    then
        ready=true
        break
    fi
    kill -0 "$GUARD_PID" 2>/dev/null || break
    sleep 0.1
done
[[ "$ready" == true ]] || {
    echo "dynamic-proxy Guard did not reach PF readiness" >&2
    tail -n 80 "$WORK/guard.log" >&2 || true
    exit 1
}

python3 - "$WORK/snapshot.json" "$PROXY_PORT_ONE" "$PROXY_PORT_TWO" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
ports = {int(value.rsplit(":", 1)[1]) for value in snapshot["network_intercept"].get("local_proxy_endpoints", [])}
forbidden = {int(sys.argv[2]), int(sys.argv[3])}
assert not ports & forbidden, f"proxy endpoint existed before it was configured: {ports}"
PY

run_client() {
    local port="$1"
    local path="$2"
    /usr/bin/sudo -u "$TARGET_USER" env \
        -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        curl --noproxy '' --proxy "http://127.0.0.1:$port" \
        --cacert "$WORK/client-ca-bundle.pem" \
        -sS --max-time 20 -o /dev/null -w '%{http_code}' \
        "https://localhost:$ORIGIN_PORT$path"
}

before_status="$(run_client "$PROXY_PORT_ONE" /before-dynamic)"
[[ "$before_status" == "200" ]]
python3 - "$WORK/proxy-one.jsonl" "$ORIGIN_PORT" \
    "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
matches = [
    record.get("event") == "connect" and
    record.get("target") == f"localhost:{sys.argv[2]}" and
    not int(sys.argv[3]) <= int(record.get("peer_port", 0)) <= int(sys.argv[4])
    for record in records
]
assert any(matches), records
PY

"$NETWORKSETUP" -setwebproxy "$SERVICE" 127.0.0.1 "$PROXY_PORT_ONE" >/dev/null
"$NETWORKSETUP" -setwebproxystate "$SERVICE" on >/dev/null
"$NETWORKSETUP" -setsecurewebproxy "$SERVICE" 127.0.0.1 "$PROXY_PORT_ONE" >/dev/null
"$NETWORKSETUP" -setsecurewebproxystate "$SERVICE" on >/dev/null

wait_endpoint() {
    local expected_port="$1"
    local found=false
    for _ in {1..80}; do
        if snapshot >"$WORK/snapshot.json" 2>/dev/null &&
            python3 - "$WORK/snapshot.json" "$expected_port" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
endpoints = snapshot["network_intercept"].get("local_proxy_endpoints", [])
raise SystemExit(0 if endpoints == [f"127.0.0.1:{sys.argv[2]}"] else 1)
PY
        then
            found=true
            break
        fi
        sleep 0.2
    done
    [[ "$found" == true ]] || {
        echo "Guard did not publish dynamic proxy port $expected_port" >&2
        snapshot >&2 || true
        exit 1
    }
}

wait_endpoint "$PROXY_PORT_ONE"
anchor="$(managed_anchor)"
rules="$("$PFCTL" -a "$anchor" -sn 2>/dev/null)"
printf '%s\n' "$rules" >"$WORK/pf-rules-port-one.txt"
if ! printf '%s\n' "$rules" |
    grep -Fq "to 127.0.0.1 port = $PROXY_PORT_ONE -> $REDIRECT_IP port $BRIDGE_PORT"; then
    echo "PF did not install the dynamic local proxy port $PROXY_PORT_ONE" >&2
    cat "$WORK/pf-rules-port-one.txt" >&2
    exit 1
fi

: >"$WORK/proxy-one.jsonl"
first_status="$(run_client "$PROXY_PORT_ONE" /first-dynamic)"
[[ "$first_status" == "200" ]]
python3 - "$WORK/proxy-one.jsonl" "$ORIGIN_PORT" \
    "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert any(
    record.get("event") == "connect" and
    record.get("target") == f"localhost:{sys.argv[2]}" and
    int(sys.argv[3]) <= int(record.get("peer_port", 0)) <= int(sys.argv[4])
    for record in records
), records
PY

"$NETWORKSETUP" -setwebproxy "$SERVICE" 127.0.0.1 "$PROXY_PORT_TWO" >/dev/null
"$NETWORKSETUP" -setsecurewebproxy "$SERVICE" 127.0.0.1 "$PROXY_PORT_TWO" >/dev/null
wait_endpoint "$PROXY_PORT_TWO"
anchor="$(managed_anchor)"
rules="$("$PFCTL" -a "$anchor" -sn 2>/dev/null)"
printf '%s\n' "$rules" >"$WORK/pf-rules-port-two.txt"
if ! printf '%s\n' "$rules" |
    grep -Fq "to 127.0.0.1 port = $PROXY_PORT_TWO -> $REDIRECT_IP port $BRIDGE_PORT"; then
    echo "PF did not install the replacement local proxy port $PROXY_PORT_TWO" >&2
    cat "$WORK/pf-rules-port-two.txt" >&2
    exit 1
fi
if printf '%s\n' "$rules" |
    grep -Fq "to 127.0.0.1 port = $PROXY_PORT_ONE -> $REDIRECT_IP port $BRIDGE_PORT"; then
    echo "PF retained the replaced local proxy port $PROXY_PORT_ONE" >&2
    exit 1
fi

: >"$WORK/proxy-two.jsonl"
second_status="$(run_client "$PROXY_PORT_TWO" /second-dynamic)"
[[ "$second_status" == "200" ]]
python3 - "$WORK/proxy-two.jsonl" "$ORIGIN_PORT" \
    "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert any(
    record.get("event") == "connect" and
    record.get("target") == f"localhost:{sys.argv[2]}" and
    int(sys.argv[3]) <= int(record.get("peer_port", 0)) <= int(sys.argv[4])
    for record in records
), records
PY

sleep 1
python3 - "$UI_PORT" <<'PY'
import json
import sys
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(
    f"http://127.0.0.1:{sys.argv[1]}/api/sessions?page=1&page_size=100",
    timeout=3,
) as response:
    items = json.load(response)["items"]
for path in ("/first-dynamic", "/second-dynamic"):
    assert any(
        item.get("host") == "localhost" and
        item.get("path") == path and
        item.get("route") == "local_direct" and
        item.get("traffic_class") == "non_ai"
        for item in items
    ), f"dynamic proxy request {path} was not inspected: {items[:20]}"
assert not any(item.get("path") == "/before-dynamic" for item in items)
PY

# After port two replaces port one, a direct client of port one must return to
# the original local proxy path without being intercepted by Guard.
: >"$WORK/proxy-one.jsonl"
removed_status="$(run_client "$PROXY_PORT_ONE" /after-replacement)"
[[ "$removed_status" == "200" ]]
python3 - "$WORK/proxy-one.jsonl" "$ORIGIN_PORT" \
    "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

records = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
assert any(
    record.get("event") == "connect" and
    record.get("target") == f"localhost:{sys.argv[2]}" and
    not int(sys.argv[3]) <= int(record.get("peer_port", 0)) <= int(sys.argv[4])
    for record in records
), records
PY

echo "ISOLATED_DYNAMIC_LOCAL_PROXY_E2E_OK"
