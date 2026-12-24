#!/bin/bash
set -Eeuo pipefail

# Builds a deliberately unhealthy candidate used by upgrade circuit-breaker
# tests. This is not a product installer and must never be published as a
# release artifact.
PLATFORM="${1:?usage: build-test-package.sh <linux|macos> <amd64|arm64> <version> <output>}"
ARCHITECTURE="${2:?}"
VERSION="${3:?}"
OUTPUT="${4:?}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/agenticguard-broken-upgrade.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

mkdir -p "$(dirname "$OUTPUT")"
printf '#!/bin/sh\nexit 1\n' >"$WORK/guard"
chmod 0755 "$WORK/guard"
cat >"$WORK/manifest.json" <<EOF
{"format":1,"product":"AgenticGuard","platform":"$PLATFORM","architecture":"$ARCHITECTURE","version":"$VERSION","intentional_failure":true}
EOF
python3 - "$WORK" "$OUTPUT" <<'PY'
import pathlib
import sys
import zipfile

source = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(source.rglob("*")):
        if path.is_file():
            info = zipfile.ZipInfo(path.relative_to(source).as_posix())
            info.external_attr = (0o100000 | (0o755 if path.name == "guard" else 0o644)) << 16
            archive.writestr(info, path.read_bytes())
PY
printf '%s\n' "$OUTPUT"
