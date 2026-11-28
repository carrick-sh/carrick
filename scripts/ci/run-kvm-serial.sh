#!/usr/bin/env bash
set -euo pipefail

filter=$1
shift
if [[ -z "$filter" ]]; then
    exec "$@" serial_host
fi

# Successful listings have no execution results and must stay out of the
# lane's test population log. Keep Cargo's diagnostics if listing fails.
listing=$("$@" serial_host -- --list 2>&1) || {
    status=$?
    printf '%s\n' "$listing" >&2
    exit "$status"
}
matches=()
while IFS= read -r line; do
    if [[ "$line" == *': test' ]]; then
        name=${line%: test}
        if [[ "$name" == *serial_host* && "$name" == *"$filter"* ]]; then
            matches+=("$name")
        fi
    fi
done <<< "$listing"

if (( ${#matches[@]} > 0 )); then
    exec "$@" -- --exact "${matches[@]}"
fi
