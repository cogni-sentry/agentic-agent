#!/bin/bash
set -Eeuo pipefail

# Real macOS system-proxy handoff path. Applications connect directly to Guard's
# local explicit proxy port, while an isolated local HTTP CONNECT proxy stands
# in for the original VPN/system-proxy upstream. PF never redirects that
# application-to-system-proxy loopback connection back into Guard.
[[ "$(id -u)" -eq 0 ]] || {
    echo "isolated system-proxy e2e requires root" >&2
    exit 77
}

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="${AGENTICGUARD_E2E_GUARD:-$ROOT_DIR/bin/guard}"
FENCE="$ROOT_DIR/packaging/macos/bin/agenticguard-network-fence"
PROXY_TEST="$ROOT_DIR/e2e/macos/isolated-connect-proxy.py"
LOCAL_MITM_DIR="${AGENTICGUARD_E2E_LOCAL_MITM_DIR:-/usr/local/agenticguard/config/certs/local-mitm}"
GATEWAY="${AGENTICGUARD_E2E_GATEWAY:-198.51.100.92:8443}"
SERVER_NAME="${AGENTICGUARD_E2E_SERVER_NAME:-gateway}"
CREDENTIALS="${AGENTICGUARD_CREDENTIALS_DIR:-/usr/local/agenticguard/config/certs}"
AI_HOST=httpbin.org
AI_MARKER="${AGENTICGUARD_E2E_AI_MARKER:-agenticguard-e2e-$$}"
ONLINE_AI_MARKER="${AI_MARKER}-online"
ONLINE_SOCKS_AI_MARKER="${AI_MARKER}-online-socks"
OFFLINE_AI_MARKER="${AI_MARKER}-offline"
OFFLINE_SOCKS_AI_MARKER="${AI_MARKER}-offline-socks"
TARGET_USER="${AGENTICGUARD_TEST_USER:-${SUDO_USER:-}}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    TARGET_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
[[ -n "$TARGET_USER" && "$TARGET_USER" != "root" && -x "$GUARD" ]] || {
    echo "a non-root target user and built Guard binary are required" >&2
    exit 64
}
[[ -r "$CREDENTIALS/ca.pem" && -r "$CREDENTIALS/mtls.pem" ]] || {
    echo "test deployment credentials are unavailable in $CREDENTIALS" >&2
    exit 64
}
[[ -r "$LOCAL_MITM_DIR/local-mitm-ca.crt" ]] || {
    echo "a system-trusted local MITM directory is required: $LOCAL_MITM_DIR" >&2
    exit 64
}

PFCTL=/sbin/pfctl
IFCONFIG=/sbin/ifconfig
PROXY_PORT=27890
TEST_PORT=28180
UI_PORT=28181
BRIDGE_PORT=28182
REDIRECT_IP=127.0.0.4
ANCHOR_SCOPE="macos-system-proxy-e2e-$$"
SENTINEL_ANCHOR="com.example.agenticguard-isolated-sentinel-$$"
# These are the two adjacent Guard-owned pools exported by
# internal/protocol/local_proxy.go. Traffic outside the union proves that the
# connection was not originated by Guard's captured or direct egress paths.
GUARD_SOURCE_PORT_MIN=33000
GUARD_SOURCE_PORT_MAX=37095
WORK="$(mktemp -d /tmp/agenticguard-system-proxy-e2e.XXXXXX)"
chmod 0755 "$WORK"
ANCHOR_FILE="$WORK/runtime/pf-anchor"
PROXY_LOG="$WORK/proxy.jsonl"
PROXY_PID=""
GUARD_PID=""
FENCE_PID=""

managed_anchor() {
    [[ -r "$ANCHOR_FILE" ]] || return 1
    local anchor
    anchor="$(/usr/bin/tr -d '[:space:]' <"$ANCHOR_FILE" 2>/dev/null || true)"
    [[ "$anchor" =~ ^com\.apple/agenticguard-[0-9a-f]{16}$ ]] || return 1
    printf '%s\n' "$anchor"
}

clear_current_network() {
    local anchor
    anchor="$(managed_anchor 2>/dev/null || true)"
    [[ -n "$anchor" ]] || return 0
    "$PFCTL" -a "$anchor" -F all >/dev/null 2>&1 || true
    "$PFCTL" -k 0.0.0.0/0 -k "$REDIRECT_IP" >/dev/null 2>&1 || true
    "$PFCTL" -k "$REDIRECT_IP" >/dev/null 2>&1 || true
}

cleanup() {
    local status=$?
    set +e
    [[ -n "$GUARD_PID" ]] && kill -KILL "$GUARD_PID" 2>/dev/null
    [[ -n "$FENCE_PID" ]] && kill -KILL "$FENCE_PID" 2>/dev/null
    [[ -n "$PROXY_PID" ]] && kill -KILL "$PROXY_PID" 2>/dev/null
    [[ -n "$GUARD_PID" ]] && wait "$GUARD_PID" 2>/dev/null
    [[ -n "$FENCE_PID" ]] && wait "$FENCE_PID" 2>/dev/null
    [[ -n "$PROXY_PID" ]] && wait "$PROXY_PID" 2>/dev/null
    clear_current_network
    "$PFCTL" -a "$SENTINEL_ANCHOR" -F all >/dev/null 2>&1
    "$IFCONFIG" lo0 -alias "$REDIRECT_IP" >/dev/null 2>&1
    if [[ "$status" -eq 0 && "${AGENTICGUARD_E2E_KEEP_WORK:-false}" != "true" ]]; then
        rm -rf "$WORK"
    else
        echo "isolated proxy E2E work directory preserved at $WORK" >&2
    fi
}
trap cleanup EXIT

resolve_ipv4() {
    python3 - "$1" <<'PY'
import socket
import sys

addresses = sorted({
    item[4][0]
    for item in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET, socket.SOCK_STREAM)
})
if not addresses:
    raise SystemExit("no IPv4 address")
print(addresses[0])
PY
}

python3 "$PROXY_TEST" --listen "127.0.0.1:$PROXY_PORT" --log "$PROXY_LOG" \
    >"$WORK/proxy.stdout" 2>"$WORK/proxy.stderr" &
PROXY_PID=$!
proxy_ready=false
for _ in {1..50}; do
    if /usr/bin/nc -z 127.0.0.1 "$PROXY_PORT" >/dev/null 2>&1; then
        proxy_ready=true
        break
    fi
    sleep 0.1
done
[[ "$proxy_ready" == true ]] || {
    echo "isolated CONNECT proxy did not start" >&2
    exit 1
}

/usr/sbin/networksetup -getwebproxy Wi-Fi >"$WORK/webproxy.before"
/usr/sbin/networksetup -getsecurewebproxy Wi-Fi >"$WORK/secureproxy.before"

AI_IP="$(resolve_ipv4 "$AI_HOST")"
cp "$LOCAL_MITM_DIR/local-mitm-ca.crt" "$WORK/mitm-ca.crt"
chmod 0644 "$WORK/mitm-ca.crt"
printf '%s\n' \
    'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' \
    >"$WORK/large-header"
{
    for _ in {1..640}; do
        cat "$WORK/large-header"
    done
} >"$WORK/large-body"

reset_proxy_log() {
    : >"$PROXY_LOG"
}

assert_reserved_proxy_use() {
    python3 - "$PROXY_LOG" "$AI_HOST" "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

path, host, minimum, maximum = sys.argv[1:]
minimum, maximum = int(minimum), int(maximum)
with open(path, encoding="utf-8") as source:
    records = [json.loads(line) for line in source if line.strip()]
connects = [record for record in records if record.get("event") == "connect"]
data = [
    record for record in records
    if record.get("event") in {"client_to_upstream", "upstream_to_client"}
]
if not connects and not data:
    raise AssertionError("Guard did not use the configured local proxy")
if connects and not any(record.get("target") == f"{host}:443" for record in connects):
    raise AssertionError(f"proxy did not receive CONNECT {host}:443: {connects}")
bad = [
    record for record in connects
    if not minimum <= int(record.get("peer_port", 0)) <= maximum
]
if bad:
    raise AssertionError(f"non-Guard traffic reached the isolated proxy: {bad}")
PY
}

assert_client_proxy_after_cleanup() {
    python3 - "$PROXY_LOG" "$GUARD_SOURCE_PORT_MIN" "$GUARD_SOURCE_PORT_MAX" <<'PY'
import json
import sys

path, minimum, maximum = sys.argv[1:]
minimum, maximum = int(minimum), int(maximum)
with open(path, encoding="utf-8") as source:
    records = [
        record for line in source
        if line.strip() and (record := json.loads(line)).get("event") == "connect"
    ]
if len(records) != 1 or minimum <= int(records[0].get("peer_port", 0)) <= maximum:
    raise AssertionError(f"client connection after cleanup was still intercepted: {records}")
PY
}

run_proxy_client() {
    /usr/bin/sudo -u "$TARGET_USER" env \
        -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        curl --noproxy '' --proxy "http://127.0.0.1:$TEST_PORT" \
        --cacert "$WORK/mitm-ca.crt" -sS --max-time 25 "$@"
}

proxy_http_status() {
    local attempt code
    local trace=()
    if [[ "${AGENTICGUARD_E2E_TRACE:-false}" == "true" ]]; then
        trace=(-v)
    fi
    for attempt in 1 2 3; do
        code="$(run_proxy_client ${trace[@]+"${trace[@]}"} \
            -o /dev/null -w '%{http_code}' "$@" || true)"
        if [[ "$code" =~ ^2[0-9][0-9]$ ]]; then
            printf '%s\n' "$code"
            return 0
        fi
        sleep 1
    done
    return 1
}

run_socks_client() {
    /usr/bin/sudo -u "$TARGET_USER" env \
        -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        curl --noproxy '' --socks5-hostname "127.0.0.1:$PROXY_PORT" \
        --cacert "$WORK/mitm-ca.crt" -sS --max-time 25 "$@"
}

socks_http_status() {
    local attempt code
    for attempt in 1 2 3; do
        code="$(run_socks_client -o /dev/null -w '%{http_code}' "$@" || true)"
        if [[ "$code" =~ ^2[0-9][0-9]$ ]]; then
            printf '%s\n' "$code"
            return 0
        fi
        sleep 1
    done
    return 1
}

find_session() {
    local host="$1"
    local path="$2"
    local route="$3"
    local class="$4"
    python3 - "$UI_PORT" "$host" "$path" "$route" "$class" <<'PY'
import json
import sys
import urllib.request

port, host, path, route, traffic_class = sys.argv[1:]
with urllib.request.urlopen(
    f"http://127.0.0.1:{port}/api/sessions?page=1&page_size=100",
    timeout=3,
) as response:
    items = json.load(response)["items"]
for item in items:
    if (item.get("host") == host and item.get("path") == path and
            item.get("route") == route and item.get("traffic_class") == traffic_class):
        print(f"{route}/{traffic_class} verified for {host}{path}")
        raise SystemExit(0)
raise AssertionError(
    f"missing {route}/{traffic_class} for {host}{path}: "
    f"{[(x.get('host'), x.get('path'), x.get('route'), x.get('traffic_class')) for x in items[:20]]}"
)
PY
}

find_network_asset() {
    local host="$1"
    python3 - "$UI_PORT" "$host" <<'PY'
import json
import sys
import urllib.request

port, host = sys.argv[1:]
with urllib.request.urlopen(
    f"http://127.0.0.1:{port}/api/snapshot",
    timeout=3,
) as response:
    assets = json.load(response).get("assets", [])
for asset in assets:
    details = asset.get("details") or {}
    evidence = asset.get("evidence_details") or []
    if (asset.get("discovery_source") == "terminal_network" and
            details.get("discovery_method") == "local_mitm_ai_session" and
            details.get("host") == host and
            any(item.get("channel") == "network" and
                item.get("source") == "local_mitm_ai_session" for item in evidence)):
        print(f"terminal_network/local_mitm_ai_session asset verified for {host}")
        raise SystemExit(0)
raise AssertionError(
    f"missing terminal network AI asset for {host}: "
    f"{[(a.get('discovery_source'), a.get('details')) for a in assets[:10]]}"
)
PY
}

start_guard() {
    local phase="$1"
    local gateway="$2"
    local phase_dir="$WORK/$phase"
    mkdir -p "$phase_dir"
    ANCHOR_FILE="$phase_dir/runtime/pf-anchor"
    "$GUARD" run \
        --listen "127.0.0.1:$TEST_PORT" --ui-listen "127.0.0.1:$UI_PORT" \
        --gateway "$gateway" --gateway-server-name "$SERVER_NAME" \
        --gateway-ca "$CREDENTIALS/ca.pem" \
        --client-cert "$CREDENTIALS/mtls.pem" --client-key "$CREDENTIALS/mtls.pem" \
        --local-mitm-dir "$LOCAL_MITM_DIR" \
        --app-id com.openai.codex \
        --state-file "$phase_dir/state.json" --state-db "$phase_dir/guard.db" \
        --bridge-socket "$phase_dir/guard.sock" \
        --network-intercept=true --network-intercept-capture=true \
        --network-intercept-listen "$REDIRECT_IP:$BRIDGE_PORT" \
        --network-intercept-ipv6=false --pf-anchor-scope "$ANCHOR_SCOPE" \
        --pf-anchor-file "$ANCHOR_FILE" \
        --network-intercept-hosts "$AI_IP" --network-intercept-ports 443 \
        --disable-local-proxy-discovery \
        --network-intercept-local-proxy "http://127.0.0.1:$PROXY_PORT" \
        --pass-through-tcp-ports 22,3389 \
        --asset-discovery=false --runtime-capture=false \
        --origin-relay-egress-proxy "http://127.0.0.1:$PROXY_PORT" \
        --heartbeat-interval 1s --heartbeat-timeout 1s --heartbeat-failures 1 \
        >"$phase_dir/guard.log" 2>&1 &
    GUARD_PID=$!
    local expected_platform="$3"
    local ready=false
    for _ in {1..120}; do
        if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$UI_PORT/api/snapshot" \
            >"$phase_dir/snapshot.json" 2>/dev/null &&
            python3 - "$phase_dir/snapshot.json" "$expected_platform" "$PROXY_PORT" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
platform_expected = sys.argv[2] == "online"
expected_local_proxy = f"127.0.0.1:{sys.argv[3]}"
healthy = bool(snapshot.get("heartbeat", {}).get("healthy"))
network = snapshot.get("network_intercept", {})
ready = bool(network.get("ready"))
local_proxy_redirects = network.get("local_proxy_endpoints") or []
raise SystemExit(
    0 if ready and healthy == platform_expected and
    local_proxy_redirects == [expected_local_proxy] else 1
)
PY
        then
            ready=true
            break
        fi
        sleep 0.1
    done
    [[ "$ready" == true ]] || {
        echo "Guard $phase phase did not become ready" >&2
        cat "$phase_dir/guard.log" >&2 || true
        exit 1
    }
}

kill_guard_and_verify_fence() {
    local phase="$1"
    local mode="$2"
    local phase_dir="$WORK/$phase"
    if [[ "$mode" == "freeze" ]]; then
        kill -STOP "$GUARD_PID"
    else
        kill -KILL "$GUARD_PID"
        wait "$GUARD_PID" 2>/dev/null || true
        GUARD_PID=""
    fi
    AGENTICGUARD_FENCE_HEALTH_URL="http://127.0.0.1:$TEST_PORT/healthz" \
    AGENTICGUARD_FENCE_LOCK_DIR="$phase_dir/fence.lock" \
    AGENTICGUARD_FENCE_ANCHOR_FILE="$ANCHOR_FILE" \
    AGENTICGUARD_FENCE_REDIRECT_IP="$REDIRECT_IP" \
    AGENTICGUARD_FENCE_STARTUP_MARKER="$phase_dir/guard-startup" \
    AGENTICGUARD_FENCE_SYSTEM_PROXY_STATE_FILE="$phase_dir/system-proxy-state.tsv" \
        "$FENCE" --observe >"$phase_dir/fence.log" 2>&1 &
    FENCE_PID=$!
    local clean=false
    for _ in {1..24}; do
        local anchor rules states alias
        anchor="$(managed_anchor 2>/dev/null || true)"
        rules=0
        [[ -n "$anchor" ]] &&
            rules="$("$PFCTL" -a "$anchor" -sr 2>/dev/null | wc -l | tr -d ' ')"
        states="$("$PFCTL" -ss 2>/dev/null | grep -c "$REDIRECT_IP:$BRIDGE_PORT" || true)"
        alias="$("$IFCONFIG" lo0 | grep -c "$REDIRECT_IP" || true)"
        if [[ "$rules" == 0 && "$states" == 0 && "$alias" == 0 ]]; then
            clean=true
            break
        fi
        sleep 0.5
    done
    [[ "$clean" == true ]] || {
        echo "independent fence did not clear $phase rules/states/alias" >&2
        exit 1
    }
    if [[ "$mode" == "freeze" ]]; then
        # Cleanup must already be complete while the unresponsive Guard process
        # still exists; the script then terminates that exact test PID.
        kill -0 "$GUARD_PID"
        kill -KILL "$GUARD_PID"
        wait "$GUARD_PID" 2>/dev/null || true
        GUARD_PID=""
    fi
    kill -KILL "$FENCE_PID" 2>/dev/null || true
    wait "$FENCE_PID" 2>/dev/null || true
    FENCE_PID=""
    "$PFCTL" -a "$SENTINEL_ANCHOR" -sr | grep -Fq "65534"
}

start_guard online "$GATEWAY" online
sleep 1

# A harmless unrelated anchor proves that emergency cleanup works by lease and
# does not enumerate or flush every PF anchor. PF is active only after Guard
# has installed the isolated current-terminal rules.
printf 'pass in quick on lo0 proto tcp from any to any port 65534\n' |
    "$PFCTL" -a "$SENTINEL_ANCHOR" -f - >/dev/null
"$PFCTL" -a "$SENTINEL_ANCHOR" -sr | grep -Fq "65534"
sleep 1

reset_proxy_log
online_ai_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$ONLINE_AI_MARKER" "$ONLINE_AI_MARKER"
)"
ai_status="$(proxy_http_status \
    -H 'Content-Type: application/json' \
    -d "$online_ai_payload" \
    "https://$AI_HOST/anything")"
[[ "$ai_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/anything" local_ai_gateway ai
find_network_asset "$AI_HOST"

reset_proxy_log
non_ai_status="$(proxy_http_status "https://$AI_HOST/get")"
[[ "$non_ai_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/get" local_direct non_ai

reset_proxy_log
online_socks_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$ONLINE_SOCKS_AI_MARKER" "$ONLINE_SOCKS_AI_MARKER"
)"
online_socks_status="$(socks_http_status \
    -H 'Content-Type: application/json' \
    -d "$online_socks_payload" \
    "https://$AI_HOST/anything/$ONLINE_SOCKS_AI_MARKER")"
[[ "$online_socks_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/anything/$ONLINE_SOCKS_AI_MARKER" local_ai_gateway ai

reset_proxy_log
bounded_non_ai_status="$(proxy_http_status \
    -H 'Content-Type: application/octet-stream' --data-binary "@$WORK/large-body" \
    "https://$AI_HOST/status/200")"
[[ "$bounded_non_ai_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/status/200" local_direct non_ai

kill_guard_and_verify_fence online crash

# With the management address unreachable, PF remains active and confirmed AI
# uses the same local proxy/VPN egress instead of waiting for Gateway.
start_guard offline 127.0.0.1:1 offline
reset_proxy_log
offline_ai_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$OFFLINE_AI_MARKER" "$OFFLINE_AI_MARKER"
)"
offline_ai_status="$(proxy_http_status \
    -H 'Content-Type: application/json' \
    -d "$offline_ai_payload" \
    "https://$AI_HOST/anything")"
[[ "$offline_ai_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/anything" local_ai_fallback ai

reset_proxy_log
offline_non_ai_status="$(proxy_http_status "https://$AI_HOST/get")"
[[ "$offline_non_ai_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/get" local_direct non_ai

reset_proxy_log
offline_socks_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$OFFLINE_SOCKS_AI_MARKER" "$OFFLINE_SOCKS_AI_MARKER"
)"
offline_socks_status="$(socks_http_status \
    -H 'Content-Type: application/json' \
    -d "$offline_socks_payload" \
    "https://$AI_HOST/anything/$OFFLINE_SOCKS_AI_MARKER")"
[[ "$offline_socks_status" =~ ^2[0-9][0-9]$ ]]
sleep 1
assert_reserved_proxy_use
find_session "$AI_HOST" "/anything/$OFFLINE_SOCKS_AI_MARKER" local_ai_fallback ai

kill_guard_and_verify_fence offline freeze

# Once capture is gone, a direct client must reach the test proxy without the
# reserved Guard source port. The user's real system proxy configuration must
# also remain unchanged.
reset_proxy_log
/usr/bin/sudo -u "$TARGET_USER" env \
    -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
    curl --noproxy '' --proxy "http://127.0.0.1:$PROXY_PORT" \
    -fsS --max-time 15 -o /dev/null "https://$AI_HOST/get"
sleep 0.2
assert_client_proxy_after_cleanup
curl --noproxy '*' -fsS --max-time 10 -o /dev/null https://www.apple.com/
if /usr/bin/nc -z 127.0.0.1 7890 >/dev/null 2>&1; then
    curl --noproxy '' --proxy http://127.0.0.1:7890 \
        -fsS --max-time 10 -o /dev/null https://www.apple.com/
else
    echo "no pre-existing proxy on 127.0.0.1:7890; isolated proxy preservation was already verified"
fi
/usr/sbin/networksetup -getwebproxy Wi-Fi >"$WORK/webproxy.after"
/usr/sbin/networksetup -getsecurewebproxy Wi-Fi >"$WORK/secureproxy.after"
cmp -s "$WORK/webproxy.before" "$WORK/webproxy.after"
cmp -s "$WORK/secureproxy.before" "$WORK/secureproxy.after"

echo "ISOLATED_SYSTEM_PROXY_E2E_OK"
printf 'ONLINE_AI_MARKER=%s\n' "$ONLINE_AI_MARKER"
