#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${AGENTICGUARD_VERSION:-$(cat "$ROOT_DIR/packaging/macos/VERSION")}"
PLATFORM="${AGENTICGUARD_PLATFORM:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
case "$PLATFORM" in
    darwin|macos) PLATFORM=macos ;;
    x86_64|linux) PLATFORM=linux ;;
    windows|mingw*|msys*|cygwin*) PLATFORM=windows ;;
esac
case "$PLATFORM" in
    macos) GOOS=darwin ;;
    linux) GOOS=linux ;;
    windows) GOOS=windows ;;
esac
ARCHITECTURE="${AGENTICGUARD_ARCHITECTURE:-$(uname -m)}"
case "$ARCHITECTURE" in
    x86_64|x64) ARCHITECTURE=amd64 ;;
    aarch64) ARCHITECTURE=arm64 ;;
esac
OUTPUT_DIR="${AGENTICGUARD_OUTPUT_DIR:-$ROOT_DIR/dist/online}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-online.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

[[ "$PLATFORM" == linux || "$PLATFORM" == macos || "$PLATFORM" == windows ]] ||
    { echo "platform must be linux, macos or windows" >&2; exit 1; }
[[ "$ARCHITECTURE" == amd64 || "$ARCHITECTURE" == arm64 ]] ||
    { echo "architecture must be amd64 or arm64" >&2; exit 1; }

mkdir -p "$WORK/package" "$OUTPUT_DIR"
(
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$ARCHITECTURE" \
        go build -trimpath -ldflags="-s -w -X main.Version=$VERSION" \
        -o "$WORK/package/guard" ./guard
)
# Upgrade helpers invoke the lifecycle controller after activating the new
# package. Ship the controller with online upgrades as well as the binary so a
# supervisor change or stale-instance fix takes effect during the same
# activation instead of waiting for a separate full package installation.
case "$PLATFORM" in
    macos)
        install -d -m 0755 "$WORK/package/payload/bin"
        install -m 0755 \
            "$ROOT_DIR/packaging/macos/bin/agenticguard-control" \
            "$WORK/package/payload/bin/agenticguard-control"
        ;;
    linux)
        install -d -m 0755 "$WORK/package/payload/bin"
        install -m 0755 \
            "$ROOT_DIR/packaging/linux/agenticguard-control" \
            "$WORK/package/payload/bin/agenticguard-control"
        ;;
    windows)
        install -d -m 0755 "$WORK/package/payload"
        install -m 0644 \
            "$ROOT_DIR/packaging/windows/agenticguard-control.ps1" \
            "$WORK/package/payload/agenticguard-control.ps1"
        ;;
esac
cat >"$WORK/package/manifest.json" <<EOF
{
  "format": 1,
  "product": "AgenticGuard",
  "platform": "$PLATFORM",
  "architecture": "$ARCHITECTURE",
  "version": "$VERSION",
  "health_checks": ["livez", "healthz", "gateway-mtls"]
}
EOF

OUTPUT="$OUTPUT_DIR/AgenticGuard-${VERSION}-${PLATFORM}-${ARCHITECTURE}-online.zip"
python3 - "$WORK/package" "$OUTPUT" <<'PY'
import pathlib
import sys
import zipfile

source = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for path in sorted(source.rglob("*")):
        if path.is_file():
            info = zipfile.ZipInfo(path.relative_to(source).as_posix())
            executable = path.name == "guard" or path.name == "agenticguard-control"
            mode = 0o755 if executable else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
PY
sha256sum "$OUTPUT" >"$OUTPUT.sha256" 2>/dev/null ||
    shasum -a 256 "$OUTPUT" >"$OUTPUT.sha256"
printf '%s\n' "$OUTPUT"
