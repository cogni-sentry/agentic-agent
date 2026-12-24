#!/bin/bash
set -Eeuo pipefail

# Linux eBPF + local VPN upstream + Gateway bidirectional audit + platform
# fail-open + SIGSTOP circuit-break verification. The installed Guard unit is
# restored in the exit trap; the test Guard uses isolated ports/state/cgroup.
[[ "$(uname -s)" == "Linux" && "$(id -u)" -eq 0 ]] || {
    echo "Linux e2e must run as root" >&2
    exit 77
}

BIN="${AGENTICGUARD_E2E_BIN:-/usr/local/lib/agenticguard/guard}"
WATCH="${AGENTICGUARD_E2E_WATCH:-/usr/local/agenticguard/bin/agenticguard-network-watch}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROXY_HELPER="${AGENTICGUARD_E2E_PROXY_HELPER:-$SCRIPT_DIR/http-proxy.py}"
CERT_DIR="${AGENTICGUARD_E2E_CERT_DIR:-/etc/agenticguard/certs}"
CLIENT_CA="${CERT_DIR}/local-mitm/local-mitm-ca.crt"
CLIENT_CA_TEMP=""
GATEWAY="${AGENTICGUARD_E2E_GATEWAY:-198.51.100.92:8443}"
GATEWAY_ADDRESS="${GATEWAY%:*}"
SERVER_NAME="${AGENTICGUARD_E2E_SERVER_NAME:-gateway}"
TERMINAL_ID="${AGENTICGUARD_E2E_TERMINAL_ID:-$(hostname)}"
APP_ID="${AGENTICGUARD_E2E_APP_ID:-com.agenticguard.linux}"
NETWORK_MODE="${AGENTICGUARD_E2E_NETWORK_MODE:-ebpf}"
UNIT="agenticguard-e2e-proxy.service"
INSTALLED_UNIT="agenticguard-guard.service"
PROXY_PORT=27890
TEST_PORT=28080
UI_PORT=28081
AI_HOST=httpbin.org
RUN_ID="${AGENTICGUARD_E2E_AI_MARKER:-ag-linux-bidir-$$}"
ONLINE_MARKER="${RUN_ID}-online"
OFFLINE_MARKER="${RUN_ID}-offline"
CGROUP_ROOT="/sys/fs/cgroup"
TEST_SLICE="$CGROUP_ROOT/agenticguard-e2e.slice"
CGROUP="$TEST_SLICE/processes/cgroup.procs"
WORK="$(mktemp -d /tmp/agenticguard-linux-proxy-e2e.XXXXXX)"
ORIGINAL_CGROUPS="$WORK/original-cgroups.tsv"
PROXY_PID=""
WATCH_PID=""
RULE_ACTIVE=false
RULE_COMMENT="agenticguard-linux-e2e-$$"
RULE=(OUTPUT -d "$GATEWAY_ADDRESS/32" -p tcp --dport 8443 -m comment --comment "$RULE_COMMENT" -j REJECT)
HAD_GUARD=false

case "$NETWORK_MODE" in
    ebpf|nftables) ;;
    *)
    echo "AGENTICGUARD_E2E_NETWORK_MODE must be ebpf or nftables" >&2
    exit 64
    ;;
esac

process_cgroup_v2() {
    awk 'index($0, "0::") == 1 { print substr($0, 4); exit }' \
        "/proc/$1/cgroup" 2>/dev/null || true
}

snapshot_original_cgroups() {
    : >"$ORIGINAL_CGROUPS"
    for proc in /proc/[0-9]*; do
        pid="${proc##*/}"
        cgroup="$(process_cgroup_v2 "$pid")"
        [ -n "$cgroup" ] && printf '%s\t%s\n' "$pid" "$cgroup" >>"$ORIGINAL_CGROUPS"
    done
}

restore_original_cgroups() {
    [ -d "$TEST_SLICE" ] || return 0
    while IFS=$'\t' read -r pid original; do
        [ -d "/proc/$pid" ] || continue
        current="$(process_cgroup_v2 "$pid")"
        case "$current" in
            /agenticguard-e2e.slice|/agenticguard-e2e.slice/*)
                if [ "$original" = "/" ]; then
                    target="$CGROUP_ROOT/cgroup.procs"
                else
                    target="$CGROUP_ROOT$original/cgroup.procs"
                fi
                [ -w "$target" ] && printf '%s\n' "$pid" >"$target" 2>/dev/null || true
                ;;
        esac
    done <"$ORIGINAL_CGROUPS"

    # Processes created while the test ran have no pre-test membership. Once
    # the isolated unit and helpers are stopped, any process still in the test
    # slice is unrelated and is returned to the root cgroup.
    while IFS= read -r file; do
        mapfile -t pids <"$file"
        for pid in "${pids[@]}"; do
            [ -d "/proc/$pid" ] || continue
            printf '%s\n' "$pid" >"$CGROUP_ROOT/cgroup.procs" 2>/dev/null || true
        done
    done < <(find "$TEST_SLICE" -maxdepth 3 -type f -name cgroup.procs)
}

systemctl is-active --quiet "$INSTALLED_UNIT" && HAD_GUARD=true

cleanup() {
    local status=$?
    set +e
    if [[ "$RULE_ACTIVE" == true ]]; then
        iptables -D "${RULE[@]}" >/dev/null 2>&1
        RULE_ACTIVE=false
    fi
    systemctl stop "$UNIT" >/dev/null 2>&1
    [[ -n "$WATCH_PID" ]] && kill -KILL "$WATCH_PID" 2>/dev/null
    [[ -n "$PROXY_PID" ]] && kill -KILL "$PROXY_PID" 2>/dev/null
    [[ -n "$WATCH_PID" ]] && wait "$WATCH_PID" 2>/dev/null
    [[ -n "$PROXY_PID" ]] && wait "$PROXY_PID" 2>/dev/null
    [[ -n "$CLIENT_CA_TEMP" ]] && rm -f "$CLIENT_CA_TEMP"
    restore_original_cgroups
    for _ in $(seq 1 150); do
        rmdir "/sys/fs/cgroup/agenticguard-e2e.slice/processes" 2>/dev/null || true
        rmdir "/sys/fs/cgroup/agenticguard-e2e.slice" 2>/dev/null || true
        [[ ! -e "/sys/fs/cgroup/agenticguard-e2e.slice" ]] && break
        sleep 0.1
    done
    if [[ "$HAD_GUARD" == true ]]; then
        systemctl start "$INSTALLED_UNIT" >/dev/null 2>&1
    fi
    if [[ "$status" -eq 0 && "${AGENTICGUARD_E2E_KEEP_WORK:-false}" != "true" ]]; then
        rm -rf "$WORK"
    else
        echo "Linux E2E work directory preserved at $WORK" >&2
    fi
    exit "$status"
}
trap cleanup EXIT HUP INT TERM
snapshot_original_cgroups

if [[ "$NETWORK_MODE" == "nftables" ]]; then
    # The nftables canary runs as an ordinary UID and cannot traverse the
    # root-only credential directory. Copy only the public local leaf CA into
    # a temporary world-readable file; private keys stay protected.
    CLIENT_CA_TEMP="$(mktemp "/tmp/agenticguard-e2e-local-ca.$$.XXXXXX")"
    install -m 0644 "$CLIENT_CA" "$CLIENT_CA_TEMP"
    CLIENT_CA="$CLIENT_CA_TEMP"
fi

systemctl stop "$INSTALLED_UNIT" >/dev/null 2>&1 || true
systemctl stop "$UNIT" >/dev/null 2>&1 || true
rm -f "/etc/systemd/system/$UNIT"
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true

python3 "$PROXY_HELPER" --listen "127.0.0.1:$PROXY_PORT" --log "$WORK/proxy.log" \
    >"$WORK/proxy.stdout" 2>"$WORK/proxy.stderr" &
PROXY_PID=$!
for _ in {1..50}; do
    if nc -z 127.0.0.1 "$PROXY_PORT" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
nc -z 127.0.0.1 "$PROXY_PORT"

systemd-run --unit="$UNIT" --property=KillMode=process --property=Restart=no -- \
    "$BIN" run \
    --listen "127.0.0.1:$TEST_PORT" --ui-listen "127.0.0.1:$UI_PORT" \
    --gateway "$GATEWAY" --gateway-server-name "$SERVER_NAME" \
    --gateway-ca "$CERT_DIR/transport-ca.crt" \
    --client-cert "$CERT_DIR/guard-client.crt" --client-key "$CERT_DIR/guard-client.key" \
    --local-mitm-dir "$CERT_DIR/local-mitm" \
    --app-id "$APP_ID" --terminal-id "$TERMINAL_ID" \
    --state-file "$WORK/guard-state.json" --state-db "$WORK/guard.db" \
    --bridge-socket "$WORK/guard.sock" \
    --network-intercept=true --network-intercept-capture=true \
    --network-intercept-mode "$NETWORK_MODE" \
    --network-intercept-cgroup /sys/fs/cgroup/agenticguard-e2e.slice \
    --pass-through-tcp-ports 22,3389 --asset-discovery=false --runtime-capture=false \
    --origin-relay-egress-proxy "http://127.0.0.1:$PROXY_PORT" \
    --heartbeat-interval 1s --heartbeat-timeout 1s --heartbeat-failures 1 \
    >"$WORK/systemd-run.log" 2>&1

ready=false
for _ in {1..120}; do
    if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$UI_PORT/api/snapshot" \
        >"$WORK/snapshot.json" 2>/dev/null &&
        python3 - "$WORK/snapshot.json" "$NETWORK_MODE" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
network = snapshot.get("network_intercept", {})
heartbeat = snapshot.get("heartbeat", {})
raise SystemExit(0 if network.get("ready") and network.get("mode") == sys.argv[2] and heartbeat.get("healthy") else 1)
PY
    then
        ready=true
        break
    fi
    sleep 0.1
done
[[ "$ready" == true ]] || {
    systemctl status "$UNIT" --no-pager >&2 || true
    cat "$WORK/systemd-run.log" >&2 || true
    exit 1
}

if [[ "$NETWORK_MODE" == "ebpf" ]]; then
    for _ in {1..50}; do
        [[ -w "$CGROUP" ]] && break
        sleep 0.1
    done
    [[ -w "$CGROUP" ]]
fi

run_captured() {
    if [[ "$NETWORK_MODE" == "ebpf" ]]; then
        /bin/sh -c '
            printf "%s\n" "$$" >"$1"
            shift
            exec "$@"
        ' sh "$CGROUP" "$@"
    else
        # The nftables backend intentionally excludes root traffic and captures
        # ordinary interactive UIDs. Execute the canary as nobody (UID 65534),
        # which is inside the backend's 1000-65534 policy range.
        runuser -u nobody -- "$@"
    fi
}

online_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$ONLINE_MARKER" "$ONLINE_MARKER"
)"
online_status="$(run_captured curl --noproxy '*' -sS --max-time 25 \
    --cacert "$CLIENT_CA" \
    -H 'Content-Type: application/json' -d "$online_payload" \
    -o /dev/null -w '%{http_code}' "https://$AI_HOST/anything")"
[[ "$online_status" =~ ^2[0-9][0-9]$ ]]
run_captured curl --noproxy '*' -fsS --max-time 25 \
    --cacert "$CLIENT_CA" \
    -o /dev/null "https://$AI_HOST/get"

dd if=/dev/zero bs=40000 count=1 status=none |
    base64 |
    run_captured curl --noproxy '*' -fsS --max-time 25 \
        --cacert "$CLIENT_CA" \
        -H 'Content-Type: application/octet-stream' --data-binary @- \
        -o /dev/null "https://$AI_HOST/status/200"

wait_for_online_sessions=false
for _ in $(seq 1 30); do
    if curl --noproxy '*' -fsS "http://127.0.0.1:$UI_PORT/api/sessions?page=1&page_size=100" |
        python3 -c '
import json
import sys

items = json.load(sys.stdin).get("items", [])
def has(host, path, route, traffic_class):
    return any(
        item.get("host") == host and item.get("path") == path and
        item.get("route") == route and item.get("traffic_class") == traffic_class
        for item in items
    )
assert has("httpbin.org", "/anything", "local_ai_gateway", "ai"), items[:10]
assert has("httpbin.org", "/get", "local_direct", "non_ai"), items[:10]
assert has("httpbin.org", "/status/200", "local_direct", "non_ai"), items[:10]
' 2>/dev/null; then
        wait_for_online_sessions=true
        break
    fi
    sleep 0.5
done
[[ "$wait_for_online_sessions" == true ]]
grep -Fq "CONNECT $AI_HOST:443" "$WORK/proxy.log"

# Exact management-plane outage: only the unique firewall rule is removed.
iptables -I "${RULE[@]}"
RULE_ACTIVE=true
for _ in {1..30}; do
    if ! curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$TEST_PORT/readyz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$TEST_PORT/readyz" >/dev/null 2>&1; then
    echo "platform did not become unavailable" >&2
    exit 1
fi
curl --noproxy '*' -fsS "http://127.0.0.1:$UI_PORT/api/snapshot" >"$WORK/offline-snapshot.json"
python3 - "$WORK/offline-snapshot.json" "$NETWORK_MODE" <<'PY'
import json
import sys

snapshot = json.load(open(sys.argv[1], encoding="utf-8"))
network = snapshot.get("network_intercept", {})
assert network.get("ready") is True and network.get("mode") == sys.argv[2], network
assert snapshot.get("heartbeat", {}).get("healthy") is False, snapshot.get("heartbeat")
PY
offline_payload="$(
    printf '{"model":"gpt-4.1-mini","chat_session_id":"%s","messages":[{"role":"user","content":"%s"}]}' \
        "$OFFLINE_MARKER" "$OFFLINE_MARKER"
)"
offline_status="$(run_captured curl --noproxy '*' -sS --max-time 25 \
    --cacert "$CLIENT_CA" \
    -H 'Content-Type: application/json' -d "$offline_payload" \
    -o /dev/null -w '%{http_code}' "https://$AI_HOST/anything")"
[[ "$offline_status" =~ ^2[0-9][0-9]$ ]]
wait_for_offline_session=false
for _ in $(seq 1 30); do
    if curl --noproxy '*' -fsS "http://127.0.0.1:$UI_PORT/api/sessions?page=1&page_size=20" |
        python3 -c '
import json
import sys

items = json.load(sys.stdin).get("items", [])
assert any(
    item.get("host") == "httpbin.org" and item.get("route") == "local_ai_fallback" and
    item.get("traffic_class") == "ai" for item in items[:5]
), items[:5]
' 2>/dev/null; then
        wait_for_offline_session=true
        break
    fi
    sleep 0.5
done
[[ "$wait_for_offline_session" == true ]]
iptables -D "${RULE[@]}"
RULE_ACTIVE=false
recovered=false
for _ in {1..40}; do
    if curl --noproxy '*' -fsS --max-time 1 "http://127.0.0.1:$TEST_PORT/readyz" >/dev/null 2>&1; then
        recovered=true
        break
    fi
    sleep 0.5
done
[[ "$recovered" == true ]]

# Freeze Guard without killing it. The independent watchdog must observe the
# failed health probes, resume it with TERM+CONT, remove the active native
# capture (eBPF links or nftables table), and preserve general connectivity.
guard_pid="$(systemctl show "$UNIT" -p MainPID --value)"
[[ "$guard_pid" =~ ^[1-9][0-9]*$ ]]
kill -STOP "$guard_pid"
AGENTICGUARD_WATCH_HEALTH_URL="http://127.0.0.1:$TEST_PORT/healthz" \
AGENTICGUARD_WATCH_SERVICE="$UNIT" \
AGENTICGUARD_WATCH_FAILURES=2 \
AGENTICGUARD_WATCH_INTERVAL=1 \
AGENTICGUARD_WATCH_GRACE_SECONDS=3 \
AGENTICGUARD_WATCH_STARTUP_GRACE_SECONDS=0 \
AGENTICGUARD_WATCH_CONNECT_TIMEOUT=1 \
AGENTICGUARD_WATCH_HEALTH_TIMEOUT=1 \
AGENTICGUARD_WATCH_NFT=nft \
    "$WATCH" >"$WORK/watch.log" 2>&1 &
WATCH_PID=$!
stopped=false
for _ in {1..40}; do
    if ! systemctl is-active --quiet "$UNIT"; then
        stopped=true
        break
    fi
    sleep 0.25
done
[[ "$stopped" == true ]] || {
    echo "Linux watchdog did not circuit-break the frozen Guard" >&2
    cat "$WORK/watch.log" >&2
    exit 1
}
grep -Fq "circuit-breaking pid=$guard_pid" "$WORK/watch.log"
run_captured curl --noproxy '*' -fsS --max-time 10 -o /dev/null https://www.apple.com/
systemctl is-active --quiet "$UNIT" && exit 1

if [[ "$NETWORK_MODE" == "nftables" ]]; then
    if nft list table inet agenticguard_guard >/dev/null 2>&1; then
        echo "nftables capture table remained after watchdog circuit break" >&2
        exit 1
    fi
fi

echo "LINUX_PROXY_CIRCUIT_E2E_OK mode=$NETWORK_MODE"
printf 'ONLINE_AI_MARKER=%s\n' "$ONLINE_MARKER"
printf 'OFFLINE_AI_MARKER=%s\n' "$OFFLINE_MARKER"
