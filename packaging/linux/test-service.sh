#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SERVICE="$ROOT_DIR/packaging/linux/agenticguard-service"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-linux-service.XXXXXX")"
SUPERVISOR_PID=""

cleanup() {
    if [[ -n "$SUPERVISOR_PID" ]] && kill -0 "$SUPERVISOR_PID" 2>/dev/null; then
        kill -TERM "$SUPERVISOR_PID" 2>/dev/null || true
        wait "$SUPERVISOR_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$WORK/runtime" "$WORK/logs"

cat >"$WORK/fake-guard" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "product-cpu-sync" ]; then
    exit 0
fi
printf '%s\n' "$*" >"$AGENTICGUARD_TEST_GUARD_ARGS"
printf '%s\n' "$$" >"$AGENTICGUARD_TEST_GUARD_PID"
trap 'exit 0' TERM INT
while :; do
    sleep 1
done
EOF
cat >"$WORK/fake-watch" <<'EOF'
#!/bin/sh
printf '%s\n' "$AGENTICGUARD_WATCH_PID_FILE" >"$AGENTICGUARD_TEST_WATCH_PID_FILE"
printf '%s\n' "$$" >>"$AGENTICGUARD_TEST_WATCH_STARTS"
trap 'exit 0' TERM INT
while :; do
    if [ -e "$AGENTICGUARD_TEST_WATCH_EXIT_ONCE" ]; then
        rm -f "$AGENTICGUARD_TEST_WATCH_EXIT_ONCE"
        exit 1
    fi
    sleep 1
done
EOF
cat >"$WORK/fake-desktop" <<EOF
#!/bin/sh
printf '%s\n' "\$\$" >"$WORK/desktop-child.pid"
printf '%s\n%s\n%s\n' \
    "\${DISPLAY:-}" "\${WAYLAND_DISPLAY:-}" "\${XDG_RUNTIME_DIR:-}" \
    >"$WORK/desktop.env"
trap 'exit 0' TERM INT
while :; do
    sleep 1
done
EOF
cat >"$WORK/fake-runuser" <<'EOF'
#!/bin/sh
shift 3
exec "$@"
EOF
cat >"$WORK/fake-pgrep" <<'EOF'
#!/bin/sh
exit 1
EOF
cat >"$WORK/fake-loginctl" <<'EOF'
#!/bin/sh
case "$1" in
    list-sessions)
        if [ -e "$AGENTICGUARD_TEST_DISPLAY_READY" ]; then
            printf '%s\n' "7 65534 nobody seat0 tty2"
        fi
        ;;
    show-session)
        case "$4" in
            Active) [ -e "$AGENTICGUARD_TEST_DISPLAY_READY" ] && echo yes || echo no ;;
            Type) echo wayland ;;
            Display) : ;;
            WaylandDisplay)
                if [ -e "$AGENTICGUARD_TEST_DISPLAY_READY" ]; then
                    echo wayland-0
                fi
                ;;
        esac
        ;;
esac
EOF
chmod 0755 \
    "$WORK/fake-guard" \
    "$WORK/fake-watch" \
    "$WORK/fake-desktop" \
    "$WORK/fake-runuser" \
    "$WORK/fake-pgrep" \
    "$WORK/fake-loginctl"

export AGENTICGUARD_TEST_GUARD_ARGS="$WORK/guard.args"
export AGENTICGUARD_TEST_GUARD_PID="$WORK/original-guard.pid"
export AGENTICGUARD_TEST_WATCH_PID_FILE="$WORK/watch-pid-file.txt"
export AGENTICGUARD_TEST_WATCH_STARTS="$WORK/watch.starts"
export AGENTICGUARD_TEST_WATCH_EXIT_ONCE="$WORK/exit-watch-once"
export AGENTICGUARD_TEST_DESKTOP_PID="$WORK/desktop-child.pid"
export AGENTICGUARD_TEST_DESKTOP_ENV="$WORK/desktop.env"
export AGENTICGUARD_TEST_DISPLAY_READY="$WORK/display-ready"

AGENTICGUARD_SERVICE_GUARD="$WORK/fake-guard" \
AGENTICGUARD_SERVICE_NETWORK_WATCH="$WORK/fake-watch" \
AGENTICGUARD_SERVICE_DESKTOP="$WORK/fake-desktop" \
AGENTICGUARD_SERVICE_RUNTIME_DIR="$WORK/runtime" \
AGENTICGUARD_SERVICE_LOG_FILE="$WORK/logs/service.log" \
AGENTICGUARD_SERVICE_LOGINCTL="$WORK/fake-loginctl" \
AGENTICGUARD_SERVICE_RUNUSER="$WORK/fake-runuser" \
AGENTICGUARD_SERVICE_PGREP="$WORK/fake-pgrep" \
GUARD_ASSET_INCLUDE_DEFAULT_HOMES=false \
GUARD_DESKTOP_ENABLED=true \
GUARD_DESKTOP_USER=nobody \
    "$SERVICE" -- run --listen 127.0.0.1:18080 >/dev/null 2>&1 &
SUPERVISOR_PID=$!

wait_for_file() {
    file="$1"
    for _ in {1..100}; do
        [[ -s "$file" ]] && return 0
        sleep 0.1
    done
    echo "timed out waiting for $file" >&2
    return 1
}

wait_for_file "$WORK/runtime/guard.pid"
wait_for_file "$WORK/runtime/network-watch.pid"
wait_for_file "$AGENTICGUARD_TEST_GUARD_ARGS"
wait_for_file "$AGENTICGUARD_TEST_WATCH_PID_FILE"
grep -Fxq "$WORK/runtime/guard.pid" "$AGENTICGUARD_TEST_WATCH_PID_FILE"
grep -Fxq "run --listen 127.0.0.1:18080" "$AGENTICGUARD_TEST_GUARD_ARGS"
[[ ! -e "$WORK/runtime/desktop.pid" ]] ||
    { echo "Desktop started without a graphical session" >&2; exit 1; }

: >"$AGENTICGUARD_TEST_DISPLAY_READY"
wait_for_file "$WORK/runtime/desktop.pid"
wait_for_file "$AGENTICGUARD_TEST_DESKTOP_ENV"
grep -Fxq "wayland-0" "$AGENTICGUARD_TEST_DESKTOP_ENV"

original_guard_pid="$(cat "$WORK/runtime/guard.pid")"
kill -KILL "$original_guard_pid"
replacement_guard_pid=""
for _ in {1..60}; do
    replacement_guard_pid="$(cat "$WORK/runtime/guard.pid" 2>/dev/null || true)"
    [[ -n "$replacement_guard_pid" &&
        "$replacement_guard_pid" != "$original_guard_pid" ]] && break
    sleep 0.1
done
[[ -n "$replacement_guard_pid" &&
    "$replacement_guard_pid" != "$original_guard_pid" ]] ||
    { echo "Guard was not restarted after an unexpected exit" >&2; exit 1; }
kill -0 "$replacement_guard_pid"

: >"$AGENTICGUARD_TEST_WATCH_EXIT_ONCE"
for _ in {1..60}; do
    starts="$(wc -l <"$AGENTICGUARD_TEST_WATCH_STARTS")"
    [[ "$starts" -ge 2 ]] && break
    sleep 0.1
done
[[ "$(wc -l <"$AGENTICGUARD_TEST_WATCH_STARTS")" -ge 2 ]] ||
    { echo "network watchdog was not restarted after an unexpected exit" >&2; exit 1; }

rm -f "$AGENTICGUARD_TEST_DISPLAY_READY"
for _ in {1..60}; do
    [[ ! -e "$WORK/runtime/desktop.pid" ]] && break
    sleep 0.1
done
[[ ! -e "$WORK/runtime/desktop.pid" ]] ||
    { echo "Desktop remained managed after its graphical session disappeared" >&2; exit 1; }

kill -TERM "$SUPERVISOR_PID"
wait "$SUPERVISOR_PID"
SUPERVISOR_PID=""
[[ ! -e "$WORK/runtime/guard.pid" &&
    ! -e "$WORK/runtime/network-watch.pid" &&
    ! -e "$WORK/runtime/desktop.pid" ]] ||
    { echo "service shutdown left runtime pid files" >&2; exit 1; }

mkdir -p "$WORK/home-one"
cat >"$WORK/passwd" <<EOF
root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
one:x:1000:1000:One:$WORK/home-one:/bin/sh
EOF
: >"$AGENTICGUARD_TEST_GUARD_ARGS"
AGENTICGUARD_SERVICE_GUARD="$WORK/fake-guard" \
AGENTICGUARD_SERVICE_NETWORK_WATCH="$WORK/fake-watch" \
AGENTICGUARD_SERVICE_DESKTOP="$WORK/fake-desktop" \
AGENTICGUARD_SERVICE_RUNTIME_DIR="$WORK/runtime" \
AGENTICGUARD_SERVICE_LOG_FILE="$WORK/logs/service.log" \
AGENTICGUARD_SERVICE_LOGINCTL="$WORK/fake-loginctl" \
AGENTICGUARD_SERVICE_RUNUSER="$WORK/fake-runuser" \
AGENTICGUARD_SERVICE_PGREP="$WORK/fake-pgrep" \
AGENTICGUARD_SERVICE_PASSWD_FILE="$WORK/passwd" \
GUARD_ASSET_INCLUDE_DEFAULT_HOMES=true \
GUARD_DESKTOP_ENABLED=false \
    "$SERVICE" -- run --listen 127.0.0.1:18080 >/dev/null 2>&1 &
SUPERVISOR_PID=$!
wait_for_file "$AGENTICGUARD_TEST_GUARD_ARGS"
grep -Fq -- "--asset-home $WORK/home-one" "$AGENTICGUARD_TEST_GUARD_ARGS"
grep -Fq -- "--asset-home /root" "$AGENTICGUARD_TEST_GUARD_ARGS"
if grep -Fq -- "--asset-home /usr/sbin" "$AGENTICGUARD_TEST_GUARD_ARGS"; then
    echo "service inventory included a system-account home" >&2
    exit 1
fi
kill -TERM "$SUPERVISOR_PID"
wait "$SUPERVISOR_PID"
SUPERVISOR_PID=""

echo "LINUX_SERVICE_TEST_OK"
