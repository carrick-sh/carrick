#!/usr/bin/env bash
# Temporary diagnostic for #3453. Capture the actual test process before a
# hosted ARM64 job's deadline obscures the thread that stopped making progress.
set -u

if (( $# < 3 )) || [[ $2 != -- ]]; then
  echo "usage: $0 OUTPUT -- COMMAND [ARG ...]" >&2
  exit 2
fi
output=$1
shift 2
limit=${CARRICK_SOFT_HANG_SECONDS:-90}
"$@" &
command_pid=$!

while kill -0 "$command_pid" 2>/dev/null \
  && [[ $(ps -o stat= -p "$command_pid" 2>/dev/null) != Z* ]]; do
  while read -r candidate; do
    [[ -n $candidate ]] || continue
    exe=$(readlink "/proc/$candidate/exe" 2>/dev/null) || continue
    case "$exe" in
      */soft_dispatch_witness-*|*/boot_probe-*) ;;
      *) continue ;;
    esac
    elapsed=$(ps -o etimes= -p "$candidate" 2>/dev/null) || continue
    elapsed=${elapsed//[[:space:]]/}
    (( elapsed >= limit )) || continue
    {
      printf 'command_pid=%s test_pid=%s elapsed_seconds=%s executable=%s\n' \
        "$command_pid" "$candidate" "$elapsed" "$exe"
      ps -L -p "$candidate" -o pid,tid,stat,wchan:32,comm
    } > "$output"
    if ! timeout 30 gdb -batch -p "$candidate" \
      -ex 'set pagination off' -ex 'thread apply all bt' >> "$output" 2>&1; then
      sudo -n timeout 30 gdb -batch -p "$candidate" \
        -ex 'set pagination off' -ex 'thread apply all bt' >> "$output" 2>&1 || true
    fi
    kill -TERM "$candidate" 2>/dev/null || true
    wait "$command_pid" 2>/dev/null || true
    exit 124
  done < <(printf '%s\n' "$command_pid"; pgrep -P "$command_pid" 2>/dev/null || true)
  sleep 1
done
wait "$command_pid"
