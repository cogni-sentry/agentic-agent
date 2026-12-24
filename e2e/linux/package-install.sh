#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALLER="${1:-}"
TARGET_USER="${AGENTICGUARD_E2E_USER:-agenticguard-e2e}"
KEEP_INSTALLED="${AGENTICGUARD_E2E_KEEP_INSTALLED:-false}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-install-e2e.XXXXXX")"
PROXY_PID=""
ORIGIN_PID=""
HOLD_PID=""

fail() {
    echo "LINUX_PACKAGE_E2E_FAIL: $*" >&2
    for log in \
        "$TMP/desktop.log" \
        "$TMP/proxy.log" \
        /var/log/agenticguard/guard.log; do
        if [[ -f "$log" ]]; then
            echo "--- $log" >&2
            tail -n 80 "$log" >&2 || true
        fi
    done
    exit 1
}

cleanup_processes() {
    for pid in "$PROXY_PID" "$ORIGIN_PID" "$HOLD_PID"; do
        [[ -n "$pid" ]] && kill "$pid" >/dev/null 2>&1 || true
    done
    if [[ -d /sys/fs/cgroup/agenticguard-package-e2e ]]; then
        rmdir /sys/fs/cgroup/agenticguard-package-e2e >/dev/null 2>&1 || true
    fi
}

cleanup() {
    cleanup_processes
    if [[ "$KEEP_INSTALLED" != "true" && -x /usr/local/agenticguard/uninstall.sh ]]; then
        /usr/local/agenticguard/uninstall.sh --yes --purge >/dev/null 2>&1 || true
    fi
    if [[ "${CREATED_USER:-false}" == "true" ]]; then
        target_uid="$(id -u "$TARGET_USER" 2>/dev/null || true)"
        if [[ -n "$target_uid" ]]; then
            systemctl stop "user@$target_uid.service" >/dev/null 2>&1 || true
        fi
        userdel -r "$TARGET_USER" >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

[[ "$(uname -s)" == "Linux" ]] || fail "test must run on Linux"
[[ -f "$INSTALLER" ]] || fail "installer not found: $INSTALLER"
INSTALLER="$(realpath "$INSTALLER")"

echo "[e2e] Verify self-extracting installer format and payload"
grep -a -m1 -q "__AGENTICGUARD_ARCHIVE_BELOW__" "$INSTALLER" ||
    fail "self-extracting archive marker is missing"
"$INSTALLER" --check >"$TMP/installer-check.txt" ||
    fail "embedded payload preflight failed"
grep -q "AGENTICGUARD_PAYLOAD_CHECK_OK" "$TMP/installer-check.txt" ||
    fail "payload preflight did not report success"
archive_line="$(awk '/^__AGENTICGUARD_ARCHIVE_BELOW__$/ { print NR + 1; exit }' "$INSTALLER")"
[[ -n "$archive_line" ]] || fail "cannot locate embedded archive"
tail -n +"$archive_line" "$INSTALLER" | tar -tzf - >"$TMP/payload-files.txt"
if grep -Eq '\.(crt|key|pem)$' "$TMP/payload-files.txt"; then
    fail "installer payload unexpectedly contains credential material"
fi
(
    cd "$(dirname "$INSTALLER")"
    sha256sum -c "$(basename "$INSTALLER").sha256" >/dev/null
) || fail "installer checksum verification failed"

if [[ "$EUID" -ne 0 ]]; then
    fail "run this validation as root so it can create an isolated desktop test user"
fi
if ! id "$TARGET_USER" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$TARGET_USER"
    CREATED_USER=true
fi
if getent group sudo >/dev/null 2>&1; then
    usermod -aG sudo "$TARGET_USER"
elif getent group wheel >/dev/null 2>&1; then
    usermod -aG wheel "$TARGET_USER"
else
    fail "test user needs a working sudo group"
fi
USER_PASSWORD="Ag-$(openssl rand -hex 12)"
printf '%s:%s\n' "$TARGET_USER" "$USER_PASSWORD" | chpasswd
chown "$TARGET_USER":"$TARGET_USER" "$TMP"
chmod 0700 "$TMP"

TEST_PKI="${AGENTICGUARD_E2E_PKI_DIR:-$ROOT_DIR/gateway-pki}"
if [[ ! -r "$TEST_PKI/transport-ca.crt" ||
    ! -r "$TEST_PKI/mitm-ca.crt" ||
    ! -r "$TEST_PKI/guard-client.crt" ||
    ! -r "$TEST_PKI/guard-client.key" ]]; then
    fail "test PKI is incomplete; set AGENTICGUARD_E2E_PKI_DIR to a directory containing transport-ca.crt, mitm-ca.crt, guard-client.crt, and guard-client.key"
fi
for file in transport-ca.crt mitm-ca.crt guard-client.crt guard-client.key; do
    [[ -r "$TEST_PKI/$file" ]] ||
        fail "missing test PKI file: $TEST_PKI/$file"
done
cat "$TEST_PKI/transport-ca.crt" "$TEST_PKI/mitm-ca.crt" >"$TMP/ca.pem"
cat "$TEST_PKI/guard-client.crt" "$TEST_PKI/guard-client.key" >"$TMP/mtls.pem"
chmod 0644 "$TMP/ca.pem"
chmod 0600 "$TMP/mtls.pem"
chown "$TARGET_USER":"$TARGET_USER" "$TMP/ca.pem" "$TMP/mtls.pem"

run_as_user() {
    local command="$1"
    local encoded
    encoded="$(printf '%s' "$command" | base64 -w0)"
    printf '%s\n' "$USER_PASSWORD" |
        su - "$TARGET_USER" -c \
            "sudo -S -p '' env AGENTICGUARD_DESKTOP_USER='$TARGET_USER' bash -lc 'printf %s $encoded | base64 -d | bash'"
}

echo "[e2e] Verify preflight runs without administrator authorization"
install -m 0755 "$INSTALLER" "$TMP/AgenticGuard-preflight.run"
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "'$TMP/AgenticGuard-preflight.run' --check" \
        >"$TMP/unprivileged-check.txt" ||
    fail "non-root payload preflight failed"
grep -q "AGENTICGUARD_PAYLOAD_CHECK_OK" "$TMP/unprivileged-check.txt" ||
    fail "non-root payload preflight did not report success"

echo "[e2e] Install self-extracting payload as $TARGET_USER through sudo"
if [[ -x /usr/local/agenticguard/uninstall.sh ]]; then
    /usr/local/agenticguard/uninstall.sh --yes --purge >/dev/null 2>&1 || true
fi
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "sudo -S -p '' '$INSTALLER' --yes --with-desktop" ||
    fail "self-extracting installation failed"

echo "[e2e] Verify installed component set"
for executable in \
    /usr/local/agenticguard/bin/guard \
    /usr/local/agenticguard/bin/agenticguard-control \
    /usr/local/agenticguard/bin/agenticguard-network-watch \
    /usr/local/agenticguard/bin/agenticguard-service \
    /opt/agenticguard/desktop/AgenticGuard \
    /usr/local/bin/agenticguard-desktop; do
    [[ -x "$executable" ]] || fail "installed executable missing: $executable"
done
if [[ -e /usr/local/agenticguard/bin/adr ]]; then
    fail "ADR collector must not be shipped with the terminal package"
fi
grep -q "GUARD_NETWORK_INTERCEPT_MODE='auto'" \
    /usr/local/agenticguard/config/install.env ||
    fail "native network interception is not enabled in install.env"
grep -q "GUARD_NETWORK_INTERCEPT='true'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env does not expose the network interception safety switch"
grep -q "GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env does not configure the whole-system native eBPF cgroup"
grep -q "GUARD_PASS_THROUGH_TCP_PORTS='22,3389'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env does not protect SSH and RDP"
grep -q "GUARD_ADR_ENABLED='false'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env must keep the management-distributed ADR disabled"
grep -q "GUARD_ORIGIN_RELAY_ENABLED='false'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env unexpectedly enables the unrestricted terminal origin relay"
grep -q "GUARD_ORIGIN_RELAY_ALL_PORTS='false'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env unexpectedly enables raw TCP origin relay"
grep -q "GUARD_ASSET_INCLUDE_DEFAULT_HOMES='true'" \
    /usr/local/agenticguard/config/install.env ||
    fail "install.env does not include root plus detected user homes"
grep -q "GUARD_APP_ID='com.agenticguard.linux'" \
    /usr/local/agenticguard/config/install.env ||
    fail "Linux install.env does not use the Linux App ID"
grep -q "GUARD_ASSET_TIMEOUT='2h'" \
    /usr/local/agenticguard/config/install.env ||
    fail "Linux install.env does not allow the low-impact full scan to finish"
grep -q "GUARD_ASSET_CPU_BUDGET='3'" \
    /usr/local/agenticguard/config/install.env ||
    fail "Linux install.env does not apply the low-impact scan budget"
for unit in \
    /etc/systemd/system/agenticguard-guard.service \
    /etc/systemd/system/agenticguard-guard.slice \
    /etc/systemd/system/agenticguard-product.slice; do
    [[ -r "$unit" ]] || fail "installed systemd unit missing: $unit"
done
for legacy_unit in \
    /etc/systemd/system/agenticguard-network-watch.service \
    /etc/systemd/system/agenticguard-product-cpu.service \
    /etc/systemd/system/agenticguard-product-cpu.timer; do
    [[ ! -e "$legacy_unit" ]] ||
        fail "single-service installation retained legacy unit: $legacy_unit"
done
grep -q '^CPUQuota=100%$' /etc/systemd/system/agenticguard-guard.slice ||
    fail "Guard slice does not enforce 1 CPU core"
grep -q '^CPUQuota=10%$' /etc/systemd/system/agenticguard-product.slice ||
    fail "Desktop slice does not enforce 0.1 CPU core"
[[ -f /usr/local/agenticguard/config/credentials.pending ]] ||
    fail "credential-pending marker was not created"
attempt=0
while [[ "$attempt" -lt 80 ]]; do
    curl --noproxy '*' -fsS --max-time 2 \
        http://127.0.0.1:18080/livez >/dev/null && break
    attempt=$((attempt + 1))
    sleep 0.25
done
curl --noproxy '*' -fsS --max-time 2 \
    http://127.0.0.1:18080/livez >/dev/null ||
    fail "single terminal service did not start Guard in standalone mode"
systemctl is-enabled --quiet agenticguard-guard.service ||
    fail "terminal service is not enabled for boot recovery"
systemctl is-active --quiet agenticguard-guard.service ||
    fail "terminal service is not active"
[[ -s /var/lib/agenticguard/guard.pid &&
    -s /var/lib/agenticguard/network-watch.pid ]] ||
    fail "terminal service did not start Guard and its internal network watchdog"

echo "[e2e] Import separate CA and mTLS credentials through the lifecycle controller"
run_as_user \
    "sudo -n /usr/local/agenticguard/bin/agenticguard-control import-credentials --ca '$TMP/ca.pem' --mtls '$TMP/mtls.pem'" ||
    fail "desktop user could not import CA/mTLS credentials"
[[ ! -e /usr/local/agenticguard/config/credentials.pending ]] ||
    fail "credential-pending marker remained after import"
[[ -r /usr/local/agenticguard/config/certs/ca.pem &&
    -r /usr/local/agenticguard/config/certs/mtls.pem ]] ||
    fail "imported CA/mTLS files are missing"
[[ "$(stat -c %a /usr/local/agenticguard/config/certs/mtls.pem)" == "600" ]] ||
    fail "mTLS private-key bundle has unsafe permissions"

echo "[e2e] Verify system CA and desktop lifecycle permissions"
openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt \
    /usr/local/agenticguard/config/certs/ca.pem >/dev/null ||
    fail "imported CA bundle is not trusted by the system bundle"
grep -q "^$TARGET_USER " /etc/sudoers.d/agenticguard ||
    fail "desktop lifecycle sudoers entry was not created for $TARGET_USER"
sudo -l -U "$TARGET_USER" >"$TMP/sudo-list.txt"
grep -q "agenticguard-control" "$TMP/sudo-list.txt" ||
    fail "desktop user cannot invoke the lifecycle controller"

echo "[e2e] Verify Guard health and native network interception configuration"
attempt=0
while [[ "$attempt" -lt 80 ]]; do
    curl --noproxy '*' -fsS --max-time 2 \
        http://127.0.0.1:18080/livez >/dev/null && break
    attempt=$((attempt + 1))
    sleep 0.25
done
curl --noproxy '*' -fsS --max-time 2 \
    http://127.0.0.1:18080/livez >/dev/null ||
    fail "installed Guard is not healthy"
curl --noproxy '*' -fsS --max-time 5 \
    http://127.0.0.1:18081/api/snapshot >"$TMP/snapshot.json" ||
    fail "installed Guard snapshot API is unavailable"
python3 - "$TMP/snapshot.json" <<'PY' ||
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    snapshot = json.load(source)
bridge = snapshot.get("proxy_bridge", {})
assert bridge.get("configured") is True, bridge
assert bridge.get("enabled") is True, bridge
intercept = snapshot.get("network_intercept", {})
assert intercept.get("configured") is True, intercept
assert intercept.get("mode") in ("ebpf", "nftables"), intercept
PY
    fail "Guard snapshot does not expose native network interception"

echo "[e2e] Verify Desktop starts as a normal interactive user under Xvfb"
run_as_user \
    "export DISPLAY=; export WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1; timeout 10s xvfb-run -a -s '-screen 0 1360x860x24' dbus-run-session -- /usr/local/bin/agenticguard-desktop >'$TMP/desktop.log' 2>&1" ||
    RC=$?
RC="${RC:-0}"
if [[ "$RC" -ne 124 ]]; then
    fail "Desktop exited before the 10-second smoke window (exit $RC)"
fi
unset RC
pgrep -u "$TARGET_USER" -f '/opt/agenticguard/desktop/AgenticGuard' >/dev/null &&
    fail "Desktop remained running after the smoke test"

echo "[e2e] Verify a headless Desktop invocation starts services without creating a GUI"
run_as_user \
    "unset DISPLAY WAYLAND_DISPLAY; timeout 10s /usr/local/bin/agenticguard-desktop >'$TMP/headless-launch.log' 2>&1" ||
    fail "headless Desktop launcher did not hand off cleanly to the runtime controller"
pgrep -u "$TARGET_USER" -f '/opt/agenticguard/desktop/AgenticGuard' >/dev/null &&
    fail "headless Desktop invocation left a GUI process running"
curl --noproxy '*' -fsS --max-time 2 \
    http://127.0.0.1:18080/livez >/dev/null ||
    fail "headless Desktop invocation did not keep Guard healthy"
systemctl is-active --quiet agenticguard-guard.service ||
    fail "headless Desktop invocation did not keep the terminal service active"

echo "[e2e] Verify an in-place upgrade preserves deployment configuration"
printf "\nGUARD_E2E_UPGRADE_SENTINEL='preserve'\n" \
    >>/usr/local/agenticguard/config/install.env
printf "GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup/agenticguard.slice'\n" \
    >>/usr/local/agenticguard/config/install.env
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "sudo -S -p '' '$INSTALLER' --yes --with-desktop" ||
    fail "in-place upgrade failed"
grep -q "^GUARD_E2E_UPGRADE_SENTINEL='preserve'$" \
    /usr/local/agenticguard/config/install.env ||
    fail "in-place upgrade replaced deployment-specific install.env"
grep -q "^GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup'$" \
    /usr/local/agenticguard/config/install.env ||
    fail "in-place upgrade did not restore the full-system capture scope"
if grep -q "^GUARD_NETWORK_INTERCEPT_CGROUP='/sys/fs/cgroup/agenticguard.slice'$" \
    /usr/local/agenticguard/config/install.env; then
    fail "in-place upgrade retained the legacy restricted capture scope"
fi

echo "[e2e] Verify lifecycle stop/start through the installed controller"
run_as_user "sudo -n /usr/local/agenticguard/bin/agenticguard-control stop" ||
    fail "desktop user could not stop Guard"
if curl --noproxy '*' -fsS --max-time 1 \
    http://127.0.0.1:18080/livez >/dev/null 2>&1; then
    fail "Guard stayed healthy after lifecycle stop"
fi
run_as_user "sudo -n /usr/local/agenticguard/bin/agenticguard-control start" ||
    fail "desktop user could not start Guard"
curl --noproxy '*' -fsS --max-time 2 \
    http://127.0.0.1:18080/livez >/dev/null ||
    fail "Guard did not recover after lifecycle start"
systemctl is-active --quiet agenticguard-guard.service ||
    fail "terminal service did not remain active after Guard restart"
[[ -s /var/lib/agenticguard/network-watch.pid ]] ||
    fail "embedded network watchdog did not survive Guard restart"

echo "[e2e] Verify self-extracting installer removal"
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "sudo -S -p '' '$INSTALLER' --uninstall --purge --yes" ||
    fail "self-extracting uninstall failed"
[[ ! -e /usr/local/agenticguard && ! -e /opt/agenticguard/desktop/AgenticGuard ]] ||
    fail "installed product files remained after uninstall"
[[ ! -e /usr/local/share/ca-certificates/agenticguard-mitm-ca.crt ]] ||
    fail "system CA remained after uninstall"
[[ ! -e /usr/local/share/ca-certificates/agenticguard-ca-bundle.crt ]] ||
    fail "system CA bundle remained after uninstall"
for unit in \
    /etc/systemd/system/agenticguard-guard.service \
    /etc/systemd/system/agenticguard-guard.slice \
    /etc/systemd/system/agenticguard-product.slice \
    /etc/systemd/system/agenticguard-network-watch.service \
    /etc/systemd/system/agenticguard-product-cpu.service \
    /etc/systemd/system/agenticguard-product-cpu.timer; do
    [[ ! -e "$unit" ]] || fail "systemd unit remained after uninstall: $unit"
done

echo "[e2e] Verify installer-time --ca/--mtls credential provisioning"
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "sudo -S -p '' '$INSTALLER' --yes --without-desktop --ca '$TMP/ca.pem' --mtls '$TMP/mtls.pem'" ||
    fail "installer-time credential provisioning failed"
curl --noproxy '*' -fsS --max-time 3 \
    http://127.0.0.1:18080/livez >/dev/null ||
    fail "Guard did not start with installer-provided credentials"
systemctl is-enabled --quiet agenticguard-guard.service ||
    fail "headless terminal service is not enabled for restart"
systemctl is-active --quiet agenticguard-guard.service ||
    fail "headless terminal service is not active"
[[ -s /var/lib/agenticguard/network-watch.pid ]] ||
    fail "headless terminal service did not start its internal network watchdog"
[[ ! -e /opt/agenticguard/desktop/AgenticGuard &&
    ! -e /usr/local/bin/agenticguard-desktop &&
    ! -e /usr/local/share/applications/agenticguard.desktop ]] ||
    fail "headless installation deployed Desktop artifacts"
grep -q "GUARD_DESKTOP_ENABLED='false'" \
    /usr/local/agenticguard/config/install.env ||
    fail "headless installation did not disable Desktop governance"
if systemctl is-active --quiet agenticguard-product-cpu.timer; then
    fail "headless installation enabled the Desktop CPU timer"
fi
[[ ! -e /etc/systemd/system/agenticguard-product-cpu.timer &&
    ! -e /etc/systemd/system/agenticguard-product-cpu.service ]] ||
    fail "headless installation retained legacy Desktop CPU units"
printf '%s\n' "$USER_PASSWORD" |
    su - "$TARGET_USER" -c \
        "sudo -S -p '' '$INSTALLER' --uninstall --purge --yes" ||
    fail "cleanup after installer-time credential verification failed"

echo "LINUX_PACKAGE_E2E_PASS"
echo "package=$(basename "$INSTALLER")"
echo "self_extract=pass"
echo "guard_health=pass"
echo "upgrade_config_preservation=pass"
echo "desktop_smoke=pass"
echo "lifecycle_control=pass"
echo "installer_credentials=pass"
echo "controller_credentials=pass"
echo "native_interception_config=pass"
echo "package_remove=pass"
