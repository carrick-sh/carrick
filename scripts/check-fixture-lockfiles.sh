#!/usr/bin/env bash
# Resolve locked workspaces using the caller's Cargo network policy.
# --prepare is the sole CI network phase,
# run after rust-cache restore and bounded by the CI step's timeout-minutes.
# A failed preparation is infrastructure (exit 75), never a test verdict.
set -euo pipefail
prepare=0
if [ "${1:-}" = --prepare ]; then prepare=1; shift; fi
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
shopt -s nullglob
manifests=("$root"/fixtures/*/Cargo.toml "$root"/crates/*/fixtures/*/Cargo.toml)
if [ "${#manifests[@]}" -eq 0 ]; then
    echo 'fixture lockfile gate: no fixture Cargo.toml files' >&2
    exit 1
fi
if [ "$prepare" = 1 ]; then
    # Extend the existing fixture preparation to every active nested lockfile.
    while IFS= read -r -d '' lock; do
        manifest="$root/${lock%Cargo.lock}Cargo.toml"
        [ ! -f "$manifest" ] || manifests+=("$manifest")
    done < <(git -C "$root" ls-files -z Cargo.lock 'conformance-probes/*Cargo.lock' \
        'crates/*Cargo.lock' 'fuzz/*Cargo.lock' 'scripts/*Cargo.lock')
fi
for manifest in "${manifests[@]}"; do
    if [ ! -f "${manifest%Cargo.toml}Cargo.lock" ]; then
        echo "missing lockfile: $manifest" >&2
        exit 1
    fi
done
fetch_online_bounded() {
    local manifest="$1"
    local max_attempts="${CARGO_PREPARE_MAX_ATTEMPTS:-3}"
    local retry_delay="${CARGO_PREPARE_RETRY_DELAY:-2}"
    local net_retry="${CARGO_PREPARE_NET_RETRY:-3}"
    local http_timeout="${CARGO_PREPARE_HTTP_TIMEOUT:-30}"
    local attempt=1
    while [ "$attempt" -le "$max_attempts" ]; do
        if CARGO_NET_OFFLINE=false CARGO_NET_RETRY="$net_retry" CARGO_HTTP_TIMEOUT="$http_timeout" \
            cargo fetch --locked --manifest-path "$manifest"; then
            return 0
        fi
        if [ "$attempt" -lt "$max_attempts" ] && [ "$retry_delay" -gt 0 ]; then
            sleep $((retry_delay * attempt))
        fi
        attempt=$((attempt + 1))
    done
    return 1
}
seen="|"
checked=0
for manifest in "${manifests[@]}"; do
    # Resolve fixture aliases before Cargo resolves relative path dependencies.
    manifest="$(cd -P "$(dirname "$manifest")" && pwd)/Cargo.toml"
    case "$seen" in
        *"|$manifest|"*) continue ;;
    esac
    seen="${seen}${manifest}|"
    checked=$((checked + 1))
    if [ "$prepare" = 1 ]; then
        # Check the restored cache first. Only this explicit preparation phase
        # may reach the network, with bounded retries for transient registry
        # timeouts; no hidden online fallback is permitted after it.
        # A cache miss is expected here, so the offline attempt's output is held
        # back and shown only if the online fetch fails too: its "error: no
        # matching package" lines otherwise read as the step's failure (misread
        # on 2026-11-05 as an infrastructure flake while the step had passed).
        offline_log=$(mktemp)
        if ! cargo fetch --locked --offline --manifest-path "$manifest" 2>"$offline_log" &&
           ! fetch_online_bounded "$manifest"; then
            echo "offline attempt (restored cache) for $manifest:" >&2
            cat "$offline_log" >&2
            rm -f "$offline_log"
            echo "::error title=Infrastructure::Cargo cache preparation failed: $manifest" >&2
            exit 75
        fi
        rm -f "$offline_log"
    elif ! cargo metadata --locked --format-version 1 \
        --manifest-path "$manifest" >/dev/null; then
        echo "fixture lockfile gate: locked resolution failed: $manifest" >&2
        exit 1
    fi
done
echo "fixture lockfile gate: $checked workspace(s) locked"
