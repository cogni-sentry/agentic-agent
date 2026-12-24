#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${AGENTICGUARD_VERSION:-$(cat "$ROOT_DIR/packaging/macos/VERSION")}"
OUTPUT_DIR="${AGENTICGUARD_OUTPUT_DIR:-$ROOT_DIR/dist}"
INSTALLER_REPO="${AGENTICGUARD_INSTALLER_REPO:-}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-cross.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

[[ "$(uname -s)" == Linux ]] || { echo "cross packaging must run on Linux" >&2; exit 1; }
for command in go tar sha256sum python3; do
    command -v "$command" >/dev/null || { echo "missing command: $command" >&2; exit 1; }
done
mkdir -p "$OUTPUT_DIR"

build_guard() {
    local goos="$1" goarch="$2" output="$3"
    (
        cd "$ROOT_DIR"
        CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
            go build -trimpath -ldflags="-s -w -X main.Version=$VERSION" -o "$output" ./guard
    )
}

build_guard linux amd64 "$WORK/guard-linux-amd64"
build_guard windows amd64 "$WORK/guard-windows-amd64.exe"
build_guard darwin amd64 "$WORK/guard-darwin-amd64"
build_guard darwin arm64 "$WORK/guard-darwin-arm64"

mkdir -p "$WORK/linux" "$WORK/windows/AgenticGuard" "$WORK/macos/AgenticGuard"
install -m 0755 "$WORK/guard-linux-amd64" "$WORK/linux/guard"
install -m 0755 "$ROOT_DIR/packaging/cross/linux/install.sh" "$WORK/linux/install.sh"
install -m 0755 "$ROOT_DIR/packaging/cross/linux/uninstall.sh" "$WORK/linux/uninstall.sh"
install -m 0644 "$ROOT_DIR/packaging/cross/linux/README.txt" "$WORK/linux/README.txt"
install -m 0755 "$WORK/guard-windows-amd64.exe" "$WORK/windows/AgenticGuard/guard.exe"
install -m 0644 "$ROOT_DIR/packaging/cross/windows/install.ps1" "$WORK/windows/AgenticGuard/install.ps1"
install -m 0644 "$ROOT_DIR/packaging/windows/agenticguard-control.ps1" "$WORK/windows/AgenticGuard/agenticguard-control.ps1"
install -m 0644 "$ROOT_DIR/packaging/cross/windows/README.txt" "$WORK/windows/AgenticGuard/README.txt"
install -m 0755 "$WORK/guard-darwin-amd64" "$WORK/macos/AgenticGuard/guard-amd64"
install -m 0755 "$WORK/guard-darwin-arm64" "$WORK/macos/AgenticGuard/guard-arm64"
install -m 0755 "$ROOT_DIR/packaging/cross/macos/install.sh" "$WORK/macos/AgenticGuard/install.sh"
install -m 0644 "$ROOT_DIR/packaging/cross/macos/README.txt" "$WORK/macos/AgenticGuard/README.txt"

tar -czf "$WORK/linux-payload.tar.gz" -C "$WORK/linux" .
PAYLOAD_SHA256="$(sha256sum "$WORK/linux-payload.tar.gz" | awk '{print $1}')"
LINUX_OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}-linux-x86_64.run"
{
    sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCH@/x86_64/g" \
        -e "s/@PAYLOAD_SHA256@/$PAYLOAD_SHA256/g" \
        "$ROOT_DIR/packaging/cross/linux/self-extract-header.sh"
    cat "$WORK/linux-payload.tar.gz"
} >"$LINUX_OUTPUT"
chmod 0755 "$LINUX_OUTPUT"

WINDOWS_OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}-windows-x64.zip"
MACOS_OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}-macos-universal.zip"
python3 -m zipfile -c "$WINDOWS_OUTPUT" "$WORK/windows/AgenticGuard"
python3 -m zipfile -c "$MACOS_OUTPUT" "$WORK/macos/AgenticGuard"
unzip -t "$WINDOWS_OUTPUT" >/dev/null
unzip -t "$MACOS_OUTPUT" >/dev/null

for output in "$LINUX_OUTPUT" "$WINDOWS_OUTPUT" "$MACOS_OUTPUT"; do
    sha256sum "$output" >"$output.sha256"
done

if [[ -n "$INSTALLER_REPO" ]]; then
    installer_owner="$(
        stat -c '%U:%G' "$INSTALLER_REPO" 2>/dev/null || true
    )"
    install -d -m 0700 "$INSTALLER_REPO/linux" "$INSTALLER_REPO/windows" "$INSTALLER_REPO/macos"
    install -m 0600 "$LINUX_OUTPUT" "$INSTALLER_REPO/linux/"
    install -m 0600 "$LINUX_OUTPUT.sha256" "$INSTALLER_REPO/linux/"
    install -m 0600 "$WINDOWS_OUTPUT" "$INSTALLER_REPO/windows/"
    install -m 0600 "$WINDOWS_OUTPUT.sha256" "$INSTALLER_REPO/windows/"
    install -m 0600 "$MACOS_OUTPUT" "$INSTALLER_REPO/macos/"
    install -m 0600 "$MACOS_OUTPUT.sha256" "$INSTALLER_REPO/macos/"
    if [[ -n "$installer_owner" ]]; then
        chown -R "$installer_owner" "$INSTALLER_REPO"
    elif id agenticguard >/dev/null 2>&1; then
        chown -R agenticguard:agenticguard "$INSTALLER_REPO"
    fi
fi

printf 'linux=%s\nwindows=%s\nmacos=%s\n' "$LINUX_OUTPUT" "$WINDOWS_OUTPUT" "$MACOS_OUTPUT"
