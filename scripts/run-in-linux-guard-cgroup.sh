#!/bin/bash
set -euo pipefail

if [[ "${1:-}" == "" ]]; then
    echo "usage: $0 <command> [arguments...]" >&2
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "run-in-linux-guard-cgroup.sh must run as root" >&2
    exit 1
fi

exec systemd-run \
    --quiet \
    --collect \
    --scope \
    --slice=agenticguard.slice \
    -- "$@"
