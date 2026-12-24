#!/bin/bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

case "$(uname -s)" in
    Darwin)
        exec "$ROOT_DIR/scripts/uninstall-macos.sh" "$@"
        ;;
    Linux)
        exec "$ROOT_DIR/scripts/uninstall-linux-platform.sh" "$@"
        ;;
    *)
        echo "unsupported operating system: $(uname -s)" >&2
        exit 1
        ;;
esac
