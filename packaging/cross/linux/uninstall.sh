#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "run with sudo" >&2
    exit 1
fi
if [ -x /usr/local/lib/agenticguard/guard ]; then
    /usr/local/lib/agenticguard/guard uninstall --yes "$@" || true
fi
