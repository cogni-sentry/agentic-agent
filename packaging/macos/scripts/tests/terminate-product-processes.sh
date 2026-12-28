#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
LIBRARY="$ROOT/packaging/macos/scripts/lib/terminate-product-processes.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-terminate.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

fail() {
    echo "fail: $*" >&2
    exit 1
}

cat >"$WORK/pkill" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$CALL_LOG"
EOF
cat >"$WORK/pgrep" <<'EOF'
#!/bin/bash
exit "${PGREP_STATUS:-1}"
EOF
cat >"$WORK/sleep" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$CALL_LOG"
EOF
chmod 0755 "$WORK/pkill" "$WORK/pgrep" "$WORK/sleep"

CALL_LOG="$WORK/calls"
export CALL_LOG
export AGENTICGUARD_PKILL="$WORK/pkill"
export AGENTICGUARD_PGREP="$WORK/pgrep"
export AGENTICGUARD_SLEEP="$WORK/sleep"
# shellcheck source=../lib/terminate-product-processes.sh
source "$LIBRARY"

: >"$CALL_LOG"
PGREP_STATUS=1 agenticguard_terminate_legacy_processes
grep -Fq -- '-TERM -f /usr/local/agenticguard/bin/agenticguard-control' "$CALL_LOG" ||
    fail "legacy lifecycle controller was not terminated"
grep -Fq -- '-TERM -f /usr/local/agenticguard/bin/guard' "$CALL_LOG" ||
    fail "legacy Guard was not terminated"
grep -Fq -- '-TERM -f /usr/local/agenticguard/bin/agenticguard-network-fence' "$CALL_LOG" ||
    fail "legacy network fence was not terminated"
if grep -Fq -- '-KILL' "$CALL_LOG"; then
    fail "a clean shutdown was escalated to SIGKILL"
fi

: >"$CALL_LOG"
PGREP_STATUS=0 agenticguard_terminate_legacy_processes
grep -Fq -- '-KILL -f /usr/local/agenticguard/bin/agenticguard-control' "$CALL_LOG" ||
    fail "stuck legacy lifecycle controller was not force-terminated"
grep -Fq -- '-KILL -f /usr/local/agenticguard/bin/guard' "$CALL_LOG" ||
    fail "stuck legacy Guard was not force-terminated"
grep -Fq -- '-KILL -f /usr/local/agenticguard/bin/agenticguard-network-fence' "$CALL_LOG" ||
    fail "stuck legacy network fence was not force-terminated"

echo "terminate-product-processes: ok"
