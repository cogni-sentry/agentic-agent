#!/bin/bash
set -Eeuo pipefail

# Regression gate for terminal origin forwarding, local-proxy reinjection,
# certificate/transport bypass, proxy fallback, and native capture safety.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

go test -race ./internal/transparent \
    -run 'Bridge|Certificate|Direct|Bypass|Proxy|Fallback|Opaque|TCP|Tunnel|SNI' \
    -count=1
go test -race ./internal/explicit \
    -run 'Proxy|Origin|Bypass|Fallback|Gateway|Route|LocalMITM|Opaque|Direct|Connect|Tunnel|SourcePort|WebSocket' \
    -count=1
go test -race ./internal/telemetry \
    -run 'CachedLsofResolver|CachedNetlinkResolver|ProcessResolver|ProcessTree|PolicyObserve|Transparent' \
    -count=1
go test -race \
    ./internal/pfuid \
    ./internal/reproxy \
    ./internal/proxypolicy \
    ./internal/relayproto \
    ./internal/windivert \
    -count=1

go vet \
    ./internal/transparent \
    ./internal/explicit \
    ./internal/telemetry \
    ./internal/pfuid \
    ./internal/reproxy \
    ./internal/proxypolicy \
    ./internal/relayproto \
    ./guard

bash -n \
    e2e/macos/isolated-dynamic-local-proxy-e2e.sh \
    e2e/macos/isolated-network-e2e.sh \
    e2e/macos/isolated-system-proxy-e2e.sh

if [[ "${1:-}" != "--macos-e2e" ]]; then
    echo "NETWORK_PROXY_MATRIX_OK"
    exit 0
fi

if [[ "$(uname -s)" != "Darwin" || "$(id -u)" != "0" ]]; then
    echo "--macos-e2e requires root on macOS" >&2
    exit 64
fi
if /usr/bin/pgrep -f '(^|/)guard run ' >/dev/null 2>&1; then
    echo "stop the production Guard before running isolated network E2E" >&2
    exit 64
fi

GUARD="${AGENTICGUARD_E2E_GUARD:-$ROOT_DIR/bin/guard}"
[[ -x "$GUARD" ]] || {
    echo "built Guard binary is unavailable: $GUARD" >&2
    exit 64
}
: "${AGENTICGUARD_E2E_GATEWAY:?set the isolated Gateway endpoint}"
: "${AGENTICGUARD_E2E_SERVER_NAME:?set the isolated Gateway server name}"
: "${AGENTICGUARD_CREDENTIALS_DIR:?set the isolated Gateway credentials directory}"
export AGENTICGUARD_E2E_GUARD="$GUARD"

bash e2e/macos/isolated-dynamic-local-proxy-e2e.sh
bash e2e/macos/isolated-network-e2e.sh
bash e2e/macos/isolated-system-proxy-e2e.sh
echo "NETWORK_PROXY_MACOS_E2E_OK"
