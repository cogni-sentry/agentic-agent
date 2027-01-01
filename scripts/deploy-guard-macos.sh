#!/bin/bash
set -Eeuo pipefail

# Deploy one reviewed Guard binary through the installed macOS lifecycle
# controller. The previous binary is retained locally and restored if the new
# process does not become healthy with PF interception active.

usage() {
    cat <<'EOF'
usage: deploy-guard-macos.sh --binary PATH [--sha256 HEX] [--dry-run]

Environment overrides for packaging and isolated checks:
  AGENTICGUARD_DEPLOY_ROOT       filesystem root prefix (empty in production)
  AGENTICGUARD_DEPLOY_GUARD_PATH explicit installed Guard path
  AGENTICGUARD_DEPLOY_CONTROL    installed agenticguard-control path
  AGENTICGUARD_DEPLOY_HEALTH_URL Guard health endpoint
  AGENTICGUARD_DEPLOY_SNAPSHOT_URL Guard snapshot endpoint
  AGENTICGUARD_DEPLOY_ALLOW_NONROOT=true
                                  permits non-root lifecycle tests only
EOF
}

binary=""
expected_sha256=""
dry_run=false
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --binary)
            [[ "$#" -ge 2 ]] || { usage >&2; exit 64; }
            binary="$2"
            shift 2
            ;;
        --sha256)
            [[ "$#" -ge 2 ]] || { usage >&2; exit 64; }
            expected_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --dry-run)
            dry_run=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 64
            ;;
    esac
done

[[ -n "$binary" ]] || { usage >&2; exit 64; }
[[ -f "$binary" && -x "$binary" ]] || {
    echo "candidate Guard is not an executable file: $binary" >&2
    exit 66
}
binary_dir="$(cd "$(dirname "$binary")" && pwd)"
binary="$binary_dir/$(basename "$binary")"

if [[ -n "$expected_sha256" && ! "$expected_sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "--sha256 must be a 64-character hexadecimal digest" >&2
    exit 64
fi
actual_sha256="$(shasum -a 256 "$binary" | awk '{print $1}')"
if [[ -n "$expected_sha256" && "$actual_sha256" != "$expected_sha256" ]]; then
    echo "candidate Guard SHA-256 mismatch" >&2
    exit 65
fi

deploy_root="${AGENTICGUARD_DEPLOY_ROOT:-}"
target="${AGENTICGUARD_DEPLOY_GUARD_PATH:-$deploy_root/usr/local/agenticguard/bin/guard}"
control="${AGENTICGUARD_DEPLOY_CONTROL:-$deploy_root/usr/local/agenticguard/bin/agenticguard-control}"
health_url="${AGENTICGUARD_DEPLOY_HEALTH_URL:-http://127.0.0.1:18080/healthz}"
snapshot_url="${AGENTICGUARD_DEPLOY_SNAPSHOT_URL:-http://127.0.0.1:18081/api/snapshot}"
allow_nonroot="${AGENTICGUARD_DEPLOY_ALLOW_NONROOT:-false}"

[[ -f "$target" && -x "$target" ]] || {
    echo "installed Guard is unavailable at $target" >&2
    exit 66
}
[[ -f "$control" && -x "$control" ]] || {
    echo "AgenticGuard lifecycle controller is unavailable at $control" >&2
    exit 66
}
if [[ "$dry_run" != "true" && "$(id -u)" -ne 0 && "$allow_nonroot" != "true" ]]; then
    echo "deployment requires root; run this script through an administrator shell" >&2
    exit 77
fi

for command in curl cp install jq lipo mktemp mv shasum; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "required command is unavailable: $command" >&2
        exit 69
    }
done

previous="${target}.previous"
target_dir="$(dirname "$target")"
installed_sha256="$(shasum -a 256 "$target" | awk '{print $1}')"
installed_architectures=""
candidate_architectures=""
if installed_architectures="$(lipo -archs "$target" 2>/dev/null)"; then
    candidate_architectures="$(lipo -archs "$binary" 2>/dev/null || true)"
    for architecture in $installed_architectures; do
        if [[ " $candidate_architectures " != *" $architecture "* ]]; then
            echo "candidate Guard is missing installed architecture: $architecture" >&2
            exit 65
        fi
    done
fi
backup_tmp=""
staged_candidate=""

cleanup_staging() {
    [[ -z "$backup_tmp" || ! -e "$backup_tmp" ]] || rm -f "$backup_tmp"
    [[ -z "$staged_candidate" || ! -e "$staged_candidate" ]] || rm -f "$staged_candidate"
}
trap cleanup_staging EXIT

if [[ "$dry_run" == "true" ]]; then
    echo "deployment preflight passed"
    echo "candidate_sha256=$actual_sha256"
    echo "installed_sha256=$installed_sha256"
    echo "installed_architectures=${installed_architectures:-unknown}"
    echo "candidate_architectures=${candidate_architectures:-unknown}"
    echo "target=$target"
    exit 0
fi

verify_runtime() {
    local attempt
    # Guard can answer /healthz before its first full snapshot finishes
    # rebuilding after a restart. Keep both checks inside the same bounded
    # window so a slow but healthy snapshot rebuild does not roll back a
    # working deployment.
    for attempt in {1..30}; do
        if curl --noproxy '*' --silent --fail --max-time 2 "$health_url" >/dev/null 2>&1 &&
            curl --noproxy '*' --silent --fail --max-time 5 "$snapshot_url" |
                jq -e '
                    .guard.ready == true and
                    .guard.proxy_enabled == true and
                    .network_intercept.configured == true and
                    .network_intercept.enabled == true and
                    .network_intercept.ready == true and
                    .network_intercept.state == "ready"
                ' >/dev/null 2>&1; then
            return 0
        fi
        if [[ "$attempt" -lt 30 ]]; then
            sleep 1
        fi
    done
    echo "Guard did not report ready with PF interception active within 30 seconds" >&2
    return 1
}

stage_candidate() {
    local source="$1" staged
    staged="$(mktemp "$target_dir/.guard.deploy.XXXXXX")"
    if [[ "$(id -u)" -eq 0 ]]; then
        install -o root -g wheel -m 0755 "$source" "$staged"
    else
        install -m 0755 "$source" "$staged"
    fi
    printf '%s\n' "$staged"
}

restore_previous() {
    local staged
    "$control" quit >/dev/null 2>&1 || true
    staged="$(stage_candidate "$previous")"
    mv -f "$staged" "$target"
    "$control" start >/dev/null 2>&1 || true
    if verify_runtime; then
        echo "previous Guard restored and healthy" >&2
    else
        echo "previous Guard was restored but did not pass runtime verification" >&2
    fi
}

backup_tmp="$(mktemp "$target_dir/.guard.previous.XXXXXX")"
cp -p "$target" "$backup_tmp"
mv -f "$backup_tmp" "$previous"
staged_candidate="$(stage_candidate "$binary")"

echo "stopping managed Guard before atomic replacement"
"$control" quit
mv -f "$staged_candidate" "$target"

echo "starting candidate Guard"
if ! "$control" start; then
    # Management is optional and an unreachable gateway can make the
    # controller return nonzero after it has already started autonomous local
    # protection. The runtime check below is the authoritative deployment
    # gate: keep a candidate only when Guard and PF interception are ready,
    # otherwise restore the previous binary.
    echo "controller reported an auxiliary service warning; verifying local protection" >&2
fi
if verify_runtime; then
    echo "Guard deployment succeeded"
    echo "previous_sha256=$installed_sha256"
    echo "active_sha256=$actual_sha256"
    exit 0
fi

echo "candidate Guard failed health/PF verification; rolling back" >&2
restore_previous
exit 70
