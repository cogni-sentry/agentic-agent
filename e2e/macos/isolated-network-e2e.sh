#!/bin/bash
set -Eeuo pipefail

# Validate the real macOS PF -> local MITM -> Gateway -> terminal relay path
# without capturing the user's general traffic or loopback proxy endpoints.
# PF is restricted to the resolved address of one unauthenticated AI endpoint;
# no Authorization header is sent. Three-state routing is covered by the
# terminal unit/regression tests and the installed Linux nftables end-to-end test.
[[ "$(id -u)" -eq 0 ]] || {
    echo "isolated network e2e requires root" >&2
    exit 77
}

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="${AGENTICGUARD_E2E_GUARD:-$ROOT_DIR/bin/guard}"
FENCE="$ROOT_DIR/packaging/macos/bin/agenticguard-network-fence"
LOCAL_MITM_DIR="${AGENTICGUARD_E2E_LOCAL_MITM_DIR:-/usr/local/agenticguard/config/certs/local-mitm}"
GATEWAY="${AGENTICGUARD_E2E_GATEWAY:-198.51.100.92:8443}"
SERVER_NAME="${AGENTICGUARD_E2E_SERVER_NAME:-gateway}"
CREDENTIALS="${AGENTICGUARD_CREDENTIALS_DIR:-/usr/local/agenticguard/config/certs}"
ORIGIN_EGRESS_PROXY="${AGENTICGUARD_E2E_ORIGIN_EGRESS_PROXY:-}"
TEST_PORT=28080
UI_PORT=28081
BRIDGE_PORT=28082
REDIRECT_IP=127.0.0.3
TEST_TERMINAL_ID="macos-isolated-e2e-$$"
AI_HOST=httpbin.org
TARGET_USER="${AGENTICGUARD_TEST_USER:-${SUDO_USER:-}}"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
    TARGET_USER="$(/usr/bin/stat -f '%Su' /dev/console)"
fi
[[ -n "$TARGET_USER" && "$TARGET_USER" != "root" && -x "$GUARD" ]] || {
    echo "a non-root target user and built Guard binary are required" >&2
    exit 64
}
[[ -r "$LOCAL_MITM_DIR/local-mitm-ca.crt" ]] || {
    echo "a system-trusted local MITM directory is required: $LOCAL_MITM_DIR" >&2
    exit 64
}

PFCTL=/sbin/pfctl
IFCONFIG=/sbin/ifconfig
sleep 0.1

WORK="$(mktemp -d /tmp/agenticguard-isolated-e2e.XXXXXX)"
chmod 0755 "$WORK"
ANCHOR_FILE="$WORK/runtime/pf-anchor"
GUARD_PID=""
FENCE_PID=""

managed_anchor() {
    [[ -r "$ANCHOR_FILE" ]] || return 1
    local anchor
    anchor="$(/usr/bin/tr -d '[:space:]' <"$ANCHOR_FILE" 2>/dev/null || true)"
    [[ "$anchor" =~ ^com\.apple/agenticguard-[0-9a-f]{16}$ ]] || return 1
    printf '%s\n' "$anchor"
}

clear_network() {
    local anchor
    anchor="$(managed_anchor 2>/dev/null || true)"
    [[ -n "$anchor" ]] || return 0
    "$PFCTL" -a "$anchor" -F all >/dev/null 2>&1 || true
    "$PFCTL" -k 0.0.0.0/0 -k "$REDIRECT_IP" >/dev/null 2>&1 || true
    "$PFCTL" -k "$REDIRECT_IP" >/dev/null 2>&1 || true
}

production_anchor_active() {
    local path="${AGENTICGUARD_E2E_PRODUCTION_ANCHOR_FILE:-/Library/Application Support/AgenticGuard/runtime/pf-anchor}"
    [[ -r "$path" ]] || return 1
    local anchor rules
    anchor="$(/usr/bin/tr -d '[:space:]' <"$path" 2>/dev/null || true)"
    [[ "$anchor" =~ ^com\.apple/agenticguard-[0-9a-f]{16}$ ]] || return 1
    rules="$("$PFCTL" -a "$anchor" -sr 2>/dev/null | /usr/bin/awk '
        /^No ALTQ support in kernel$/ { next }
        /^ALTQ related functions disabled$/ { next }
        length($0) { print; exit }
    ')"
    [[ -n "$rules" ]]
}

cleanup() {
    local status=$?
    set +e
    if [[ "${AGENTICGUARD_E2E_KEEP_RUNNING:-false}" == "true" ]]; then
        echo "AGENTICGUARD_E2E_KEEP_RUNNING=true: preserved $WORK with Guard PID $GUARD_PID and fence PID $FENCE_PID" >&2
        return
    fi
    [[ -n "$GUARD_PID" ]] && kill -KILL "$GUARD_PID" 2>/dev/null
    [[ -n "$FENCE_PID" ]] && kill -KILL "$FENCE_PID" 2>/dev/null
    wait "$GUARD_PID" 2>/dev/null
    wait "$FENCE_PID" 2>/dev/null
    clear_network
    "$IFCONFIG" lo0 -alias "$REDIRECT_IP" >/dev/null 2>&1
    if [[ "$status" -eq 0 && "${AGENTICGUARD_E2E_KEEP_WORK:-false}" != "true" ]]; then
        rm -rf "$WORK"
    else
        echo "isolated e2e work directory preserved at $WORK" >&2
    fi
}
trap cleanup EXIT

resolve_ipv4() {
    python3 - "$1" <<'PY'
import socket, sys
addresses = sorted({
    item[4][0]
    for item in socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET, socket.SOCK_STREAM)
})
print(addresses[0])
PY
}

AI_IP="$(resolve_ipv4 "$AI_HOST")"
SELECTOR="$AI_IP"
origin_egress_args=()
if [[ -n "$ORIGIN_EGRESS_PROXY" ]]; then
    origin_egress_args=(--origin-relay-egress-proxy "$ORIGIN_EGRESS_PROXY")
fi

production_anchor_active && {
    echo "production AgenticGuard PF rules are active; stop the installed Guard before running this isolated E2E" >&2
    exit 64
}

cp "$LOCAL_MITM_DIR/local-mitm-ca.crt" "$WORK/mitm-ca.crt"
chmod 0644 "$WORK/mitm-ca.crt"

"$GUARD" run \
    --listen "127.0.0.1:$TEST_PORT" --ui-listen "127.0.0.1:$UI_PORT" \
    --gateway "$GATEWAY" --gateway-server-name "$SERVER_NAME" \
    --gateway-ca "$CREDENTIALS/ca.pem" \
    --client-cert "$CREDENTIALS/mtls.pem" --client-key "$CREDENTIALS/mtls.pem" \
    --pf-anchor-scope "$TEST_TERMINAL_ID" \
    --local-mitm-dir "$LOCAL_MITM_DIR" \
    --app-id com.openai.codex --state-file "$WORK/state.json" \
    --state-db "$WORK/guard.db" --bridge-socket "$WORK/guard.sock" \
    --network-intercept=true --network-intercept-capture=true \
    --network-intercept-listen "$REDIRECT_IP:$BRIDGE_PORT" \
    --network-intercept-ipv6=false \
    --pf-anchor-file "$ANCHOR_FILE" \
    --network-intercept-hosts "$SELECTOR" --network-intercept-ports 443 \
    --disable-local-proxy-discovery --pass-through-tcp-ports 22,3389 \
    --asset-discovery=false --runtime-capture=false \
    --heartbeat-interval 1s --heartbeat-timeout 1s --heartbeat-failures 1 \
    ${origin_egress_args[@]+"${origin_egress_args[@]}"} \
    >"$WORK/guard.log" 2>&1 &
GUARD_PID=$!

ready=false
for _ in {1..100}; do
    if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$UI_PORT/api/snapshot" >"$WORK/snapshot.json" 2>/dev/null &&
        python3 - "$WORK/snapshot.json" <<'PY'
import json, sys
snapshot = json.load(open(sys.argv[1]))
raise SystemExit(0 if snapshot["network_intercept"]["ready"] and snapshot["heartbeat"]["healthy"] else 1)
PY
    then
        ready=true
        break
    fi
    sleep 0.1
done
[[ "$ready" == true ]] || {
    echo "isolated Guard did not reach PF readiness" >&2
    exit 1
}
pre_client_rules=0
for _ in {1..30}; do
    anchor="$(managed_anchor 2>/dev/null || true)"
    pre_client_rules=0
    [[ -n "$anchor" ]] &&
        pre_client_rules="$("$PFCTL" -a "$anchor" -sr 2>/dev/null | wc -l | tr -d ' ')"
    [[ "$pre_client_rules" != 0 ]] && break
    sleep 0.1
done
echo "isolated PF rules before requests: $pre_client_rules"
[[ "$pre_client_rules" != 0 ]] || {
    echo "isolated Guard reported ready without installed PF rules" >&2
    exit 1
}

run_client() {
    local host="$1"
    local ip="$2"
    shift 2
    /usr/bin/sudo -u "$TARGET_USER" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
        curl --noproxy '*' --cacert "$WORK/mitm-ca.crt" --resolve "$host:443:$ip" \
        -sS --max-time 20 "$@"
}

AI_STATUS=""
for _ in 1 2 3; do
    AI_STATUS="$(run_client "$AI_HOST" "$AI_IP" \
        -H 'Content-Type: application/json' -d '{"model":"gpt-4.1-mini","input":"hello"}' \
        -o /dev/null -w '%{http_code}' "https://$AI_HOST/v1/responses" || true)"
    [[ "$AI_STATUS" =~ ^[2345][0-9][0-9]$ ]] && break
    sleep 1
done
[[ "$AI_STATUS" =~ ^[2345][0-9][0-9]$ ]]

sleep 1
python3 - "$UI_PORT" "$AI_HOST" <<'PY'
import json, sys, urllib.request

port, ai_host = sys.argv[1:]
with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sessions?page=1&page_size=50", timeout=3) as response:
    items = json.load(response)["items"]

def find(host, path):
    for item in items:
        if item.get("host") == host and item.get("path") == path:
            return item
    raise AssertionError(f"missing session {host}{path}: {items}")

ai = find(ai_host, "/v1/responses")
assert ai["route"] == "local_ai_gateway" and ai["traffic_class"] == "ai", ai
print("isolated Gateway + terminal relay route verified")
PY

# PF keeps redirection and filter rules in separate tables. Removing only the
# NAT table is a fail-open signal from an independent safety component. Guard
# must stop claiming capture readiness and must not reinstall redirection
# until an explicit process restart; -sr staying non-empty is not evidence that
# traffic is still being redirected.
anchor="$(managed_anchor 2>/dev/null || true)"
[[ -n "$anchor" ]] || {
    echo "isolated Guard did not publish its PF anchor lease" >&2
    exit 1
}
"$PFCTL" -a "$anchor" -F nat >/dev/null 2>&1
direct_fail_open=false
for _ in {1..40}; do
    if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$UI_PORT/api/snapshot" >"$WORK/fail-open-snapshot.json" 2>/dev/null &&
        python3 - "$WORK/fail-open-snapshot.json" <<'PY'
import json, sys
snapshot = json.load(open(sys.argv[1]))
network = snapshot["network_intercept"]
message = str(network.get("message", "")).lower()
raise SystemExit(0 if not network.get("ready") and "independent safety" in message else 1)
PY
    then
        direct_fail_open=true
        break
    fi
    sleep 0.2
done
[[ "$direct_fail_open" == true ]] || {
    echo "isolated Guard did not enter direct fail-open after its NAT table was cleared" >&2
    exit 1
}
if "$PFCTL" -a "$anchor" -sn 2>/dev/null | grep -Fq "rdr pass"; then
    echo "isolated Guard reinstalled PF redirection after an independent safety clear" >&2
    exit 1
fi
echo "independent PF safety clear kept direct fail-open active"

# The independent observer must clear the system capture after Guard is killed.
kill -KILL "$GUARD_PID"
wait "$GUARD_PID" 2>/dev/null || true
GUARD_PID=""
AGENTICGUARD_FENCE_HEALTH_URL="http://127.0.0.1:$TEST_PORT/healthz" \
AGENTICGUARD_FENCE_LOCK_DIR="$WORK/fence.lock" \
AGENTICGUARD_FENCE_ANCHOR_FILE="$ANCHOR_FILE" \
AGENTICGUARD_FENCE_REDIRECT_IP="$REDIRECT_IP" \
AGENTICGUARD_FENCE_STARTUP_MARKER="$WORK/guard-startup" \
AGENTICGUARD_FENCE_SYSTEM_PROXY_STATE_FILE="$WORK/system-proxy-state.tsv" \
    "$FENCE" --observe >"$WORK/fence.log" 2>&1 &
FENCE_PID=$!
clean=false
for _ in {1..8}; do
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
    echo "independent fence did not clear rules/states/alias after Guard SIGKILL" >&2
    exit 1
}

curl --noproxy '*' -fsS --max-time 10 -o /dev/null https://www.apple.com/
echo "ISOLATED_NETWORK_E2E_OK"
