#!/bin/bash
set -Eeuo pipefail

SNAPSHOT_URL="${AGENTICGUARD_SNAPSHOT_URL:-http://127.0.0.1:18081/api/snapshot}"
EXPECT_HEARTBEAT="${AGENTICGUARD_EXPECT_HEARTBEAT:-true}"
EXPECT_INTERCEPT="${AGENTICGUARD_EXPECT_NETWORK_INTERCEPT:-false}"
EXPECT_MTLS="${AGENTICGUARD_EXPECT_MTLS:-auto}"
STABILITY_SECONDS="${AGENTICGUARD_STABILITY_SECONDS:-0}"
CURL="${AGENTICGUARD_CURL:-/usr/bin/curl}"
PYTHON="${AGENTICGUARD_PYTHON:-/usr/bin/python3}"
PFCTL="${AGENTICGUARD_PFCTL:-/sbin/pfctl}"
GUARD_BIN="${AGENTICGUARD_BIN:-/usr/local/agenticguard/bin/guard}"
CERT_DIR="${AGENTICGUARD_CERT_DIR:-/usr/local/agenticguard/config/certs}"

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

pass() {
    echo "PASS: $*"
}

case "$EXPECT_MTLS" in
    auto|true|false) ;;
    *)
        echo "FAIL: AGENTICGUARD_EXPECT_MTLS must be auto, true, or false" >&2
        exit 64
        ;;
esac

if ! [[ "$STABILITY_SECONDS" =~ ^[0-9]+$ ]]; then
    echo "FAIL: AGENTICGUARD_STABILITY_SECONDS must be a non-negative integer" >&2
    exit 64
fi

if [[ "$(/usr/bin/uname -s)" != "Darwin" ]]; then
    fail "this verification script requires macOS"
    exit 1
fi

snapshot="$(
    "$CURL" --noproxy '*' --silent --show-error --fail \
        --connect-timeout 2 --max-time 5 "$SNAPSHOT_URL"
)" || {
    fail "Guard UI snapshot is unavailable at $SNAPSHOT_URL"
    exit 1
}

snapshot_values="$(
    printf '%s' "$snapshot" | "$PYTHON" -c '
import json
import sys

data = json.load(sys.stdin)
guard = data.get("guard") or {}
heartbeat = data.get("heartbeat") or {}
intercept = data.get("network_intercept") or {}

def flag(value):
    return "true" if value is True else "false"

print(
    flag(guard.get("ready")),
    flag(heartbeat.get("healthy")),
    flag(intercept.get("enabled")),
    str(heartbeat.get("latency_ms") or 0),
    str(heartbeat.get("consecutive_failures") or 0),
    str((data.get("resources") or {}).get("cpu_percent") or 0),
    str((data.get("resources") or {}).get("resident_bytes") or 0),
    str((data.get("resources") or {}).get("disk_used_bytes") or 0),
    str((data.get("resources") or {}).get("disk_total_bytes") or 0),
    sep="\t",
)
'
)"
IFS=$'\t' read -r guard_ready heartbeat_healthy intercept_enabled heartbeat_latency heartbeat_failures resource_cpu resource_memory resource_disk_used resource_disk_total <<<"$snapshot_values"

if /usr/bin/pgrep -f "^$GUARD_BIN run " >/dev/null 2>&1; then
    pass "Guard process is running"
else
    fail "Guard run process is missing"
fi

if [[ "$guard_ready" == "true" ]]; then
    pass "Guard reports ready"
else
    fail "Guard is not ready"
fi

if (( STABILITY_SECONDS > 0 )); then
    stable_pid="$("/usr/bin/pgrep" -f "^$GUARD_BIN run " 2>/dev/null | /usr/bin/head -1 || true)"
    stability_failed=false
    for ((second = 1; second <= STABILITY_SECONDS; second += 1)); do
        /bin/sleep 1
        current_pid="$("/usr/bin/pgrep" -f "^$GUARD_BIN run " 2>/dev/null | /usr/bin/head -1 || true)"
        if [[ -z "$stable_pid" || -z "$current_pid" || "$current_pid" != "$stable_pid" ]]; then
            fail "Guard process changed during ${STABILITY_SECONDS}s stability window"
            stability_failed=true
            break
        fi
        stability_snapshot="$(
            "$CURL" --noproxy '*' --silent --show-error --fail \
                --connect-timeout 2 --max-time 5 "$SNAPSHOT_URL"
        )" || {
            fail "Guard snapshot became unavailable during stability window"
            stability_failed=true
            break
        }
        stability_values="$(
            printf '%s' "$stability_snapshot" | "$PYTHON" -c '
import json
import sys

data = json.load(sys.stdin)
guard = data.get("guard") or {}
intercept = data.get("network_intercept") or {}
def flag(value):
    return "true" if value is True else "false"
print(
    flag(guard.get("ready")),
    flag(intercept.get("enabled")),
    flag(intercept.get("ready")),
    sep="\t",
)
'
        )"
        IFS=$'\t' read -r stable_ready stable_enabled stable_intercept_ready <<<"$stability_values"
        if [[ "$stable_ready" != "true" ]]; then
            fail "Guard stopped reporting ready during stability window"
            stability_failed=true
            break
        fi
        if [[ "$EXPECT_INTERCEPT" == "true" && (
            "$stable_enabled" != "true" || "$stable_intercept_ready" != "true"
        ) ]]; then
            fail "network interception dropped during stability window"
            stability_failed=true
            break
        fi
    done
    if [[ "$stability_failed" != "true" ]]; then
        pass "Guard and interception stayed stable for ${STABILITY_SECONDS}s"
    fi
fi

if [[ "$EXPECT_HEARTBEAT" == "true" && "$heartbeat_healthy" != "true" ]]; then
    fail "management-plane heartbeat is unhealthy"
else
    pass "management-plane heartbeat=${heartbeat_healthy} latency=${heartbeat_latency}ms failures=${heartbeat_failures}"
fi

if [[ "$intercept_enabled" != "$EXPECT_INTERCEPT" ]]; then
    fail "network interception=${intercept_enabled}, expected ${EXPECT_INTERCEPT}"
else
    pass "network interception=${intercept_enabled}"
fi

if "$PYTHON" -c "import sys; sys.exit(0 if float('$resource_cpu') <= 20.0 else 1)"; then
    pass "terminal CPU=${resource_cpu}% (<= 20% = 0.2-core acceptance target)"
else
    fail "terminal CPU=${resource_cpu}% exceeds the 0.2-core acceptance target"
fi
if (( resource_memory <= 524288000 )); then
    pass "terminal memory=${resource_memory} bytes (<= 500 MiB)"
else
    fail "terminal memory=${resource_memory} bytes exceeds hard 500-MiB budget"
fi
if (( resource_disk_total == 1073741824 && resource_disk_used <= 1073741824 )); then
    pass "terminal product data=${resource_disk_used}/${resource_disk_total} bytes (<= 1 GiB)"
else
    fail "terminal product disk=${resource_disk_used}/${resource_disk_total} bytes violates hard 1-GiB quota"
fi

pf_checked=false
pf_rules=""
if [[ "$(/usr/bin/id -u)" -eq 0 ]]; then
    pf_rules="$(
        "$PFCTL" -a com.apple/agenticguard -sr 2>/dev/null || true
        "$PFCTL" -a com.apple/250.ApplicationFirewall/agenticguard -sr 2>/dev/null || true
    )"
    pf_checked=true
elif /usr/bin/sudo -n true >/dev/null 2>&1; then
    pf_rules="$(
        /usr/bin/sudo -n "$PFCTL" -a com.apple/agenticguard -sr 2>/dev/null || true
        /usr/bin/sudo -n "$PFCTL" -a com.apple/250.ApplicationFirewall/agenticguard -sr 2>/dev/null || true
    )"
    pf_checked=true
else
    echo "INFO: PF verification skipped because non-interactive sudo is unavailable"
fi

if [[ "$pf_checked" == "true" ]]; then
    if [[ -z "$pf_rules" ]]; then
        pass "legacy shared AgenticGuard PF anchors are empty"
    else
        fail "legacy shared AgenticGuard PF rules remain installed"
    fi
fi

if [[ -f "$CERT_DIR/mtls.pem" && -f "$CERT_DIR/ca.pem" ]]; then
    mtls_metadata="$(/usr/bin/stat -f '%Sp %Su:%Sg' "$CERT_DIR/mtls.pem")"
    if [[ "$mtls_metadata" == "-rw------- root:wheel" ]]; then
        pass "mTLS bundle permissions are root-only"
    else
        fail "mTLS bundle permissions are unsafe: $mtls_metadata"
    fi
elif [[ -f "$CERT_DIR/mtls.pem" || -f "$CERT_DIR/ca.pem" ]]; then
    fail "management credentials are incomplete in $CERT_DIR"
elif [[ "$EXPECT_MTLS" == "true" ]]; then
    fail "mTLS bundle is missing: $CERT_DIR/mtls.pem"
else
    pass "management credentials are not configured; standalone mode"
fi

temporary_credentials="$(
    /usr/bin/find /var/tmp -maxdepth 1 -type d -name 'agenticguard-deploy.*' -print 2>/dev/null || true
)"
if [[ -z "$temporary_credentials" ]]; then
    pass "temporary credential directories are absent"
else
    fail "temporary credential directories remain in /var/tmp"
fi

if [[ -e "/Library/Application Support/AgenticGuard/tcc-onboarding-pending" ]]; then
    echo "INFO: Full Disk Access approval is still pending; basic discovery remains active"
fi

if [[ "$failures" -ne 0 ]]; then
    echo "AgenticGuard deployment verification failed: ${failures} issue(s)" >&2
    exit 1
fi

echo "AGENTICGUARD_MACOS_VERIFY_OK"
