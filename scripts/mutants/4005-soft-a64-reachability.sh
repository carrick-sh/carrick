#!/usr/bin/env bash
# Observe the production soft A64 retirement probe during a real CLI guest run.
set -euo pipefail

git diff --quiet && git diff --cached --quiet || {
    echo 'reachability: tracked source changed before trace' >&2
    exit 2
}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
binary="$PWD/target/debug/carrick"
[ -x "$binary" ] || { echo 'reachability: missing production carrick binary' >&2; exit 2; }
elf=$(find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
[ -n "$elf" ] || { echo 'reachability: missing production EL1 image' >&2; exit 2; }
cc -nostdlib -static -no-pie -o "$root/close_worker" crates/carrick-cli/tests/fixtures/a64_exit_group_running_worker.S
cc -nostdlib -static -no-pie -o "$root/last_raw_exit" crates/carrick-cli/tests/fixtures/a64_last_raw_exit.S

if ! command -v bpftrace >/dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq bpftrace
fi
sudo bpftrace -l "usdt:$binary:carrick:soft*" > "$root/list"
[ -s "$root/list" ] || { echo 'reachability: USDT probe absent' >&2; exit 1; }

printf -v command '%q ' "$binary" debug soft-run --rootfs "$root" --el1-elf "$PWD/$elf" --summary-out "$root/summary.json" -- /close_worker
probe='usdt:'"$binary"':carrick:soft* { printf("retire phase=%d tid=%d closing=%d status=%d\n", arg0 & 15, (arg0 >> 16) & 4294967295, (arg0 >> 4) & 1, (arg0 >> 8) & 255); }'
set +e
sudo CARRICK_RUN_ID="4005-reachability-$$" timeout 90 bpftrace -q -e "$probe" -c "$command" > "$root/probes.log" 2> "$root/trace.err"
trace_status=$?
set -e
cat "$root/probes.log"
cat "$root/trace.err"
if [ "$trace_status" -ne 0 ] && [ "$trace_status" -ne 42 ]; then
    echo "reachability: tracer exit $trace_status" >&2
    exit "$trace_status"
fi
[ -f "$root/summary.json" ] || { echo 'reachability: missing CLI summary' >&2; exit 1; }
python3 - "$root/summary.json" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
assert summary['exit_code'] == 42, summary
assert summary['executor_entries'] > 0, summary
print('closing owner CLI receipt: exit_code=42, executor_entries=', summary['executor_entries'])
PY
grep -q 'retire phase=1 .*closing=1 ' "$root/probes.log" || { echo 'reachability: no retired closing member' >&2; exit 1; }
if grep -q 'retire phase=2 .*closing=1 ' "$root/probes.log"; then
    echo 'reachability: fallback reached with closing reservation' >&2
    exit 1
fi
echo 'reachability: closing member retired; fallback not observed under closing custody'

# The unreserved path has two live members. The child exits raw first; the
# root then exits raw as the final member. A native arm64 run fixes the Linux
# result independently of Carrick's summary and retirement probe.
set +e
"$root/last_raw_exit" > "$root/native.log" 2>&1
native_status=$?
set -e
[ "$native_status" -eq 79 ] || { echo "reachability: native Linux exit $native_status, expected 79" >&2; exit 1; }
# Keep the oracle and Carrick runs sequential on this host. The fixture is
# static, so the container contributes only its Linux task/exit semantics.
set +e
docker run --rm --platform linux/arm64 --name "4005-raw-oracle-$$" \
    -v "$root:/work:ro" --entrypoint /work/last_raw_exit ubuntu:24.04 \
    > "$root/docker.log" 2>&1
docker_status=$?
set -e
cat "$root/docker.log"
[ "$docker_status" -eq 79 ] || { echo "reachability: Docker oracle exit $docker_status, expected 79" >&2; exit 1; }
echo 'raw last Docker oracle: exit_code=79'
printf -v command '%q ' "$binary" debug soft-run --rootfs "$root" --el1-elf "$PWD/$elf" --summary-out "$root/raw-summary.json" -- /last_raw_exit
set +e
sudo CARRICK_RUN_ID="4005-raw-last-$$" timeout 90 bpftrace -q -e "$probe" -c "$command" > "$root/raw-probes.log" 2> "$root/raw-trace.err"
trace_status=$?
set -e
cat "$root/raw-probes.log"
cat "$root/raw-trace.err"
if [ "$trace_status" -ne 0 ] && [ "$trace_status" -ne 79 ]; then
    echo "reachability: raw last tracer exit $trace_status" >&2
    exit "$trace_status"
fi
python3 - "$root/raw-summary.json" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1]))
assert summary['exit_code'] == 79, summary
assert summary['executor_entries'] > 0, summary
print('raw last CLI receipt: exit_code=79, executor_entries=', summary['executor_entries'])
PY
grep -q 'retire phase=1 .*closing=0 .*status=7' "$root/raw-probes.log" || { echo 'reachability: non-last raw member did not retire' >&2; exit 1; }
grep -q 'retire phase=2 .*closing=0 .*status=79' "$root/raw-probes.log" || { echo 'reachability: last raw member did not reach fallback' >&2; exit 1; }
if grep -q 'retire phase=2 .*closing=1 ' "$root/raw-probes.log"; then
    echo 'reachability: raw last fallback had closing reservation' >&2
    exit 1
fi
echo 'reachability: two raw exits; fallback reached without closing custody'
