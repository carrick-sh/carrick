#!/usr/bin/env bash
# Mutant of #3631 L2b-2's zone-slot fix (carrick-runtime
# executor/carrier/soft_a64.rs, SoftA64Seat::zone_slot): a zoned soft seat
# that names no zone slot leaves the root's zone record unadopted, so the
# production `carrick debug soft-run /hello` never makes its first entry
# (run 48257669292). The exit-group witness must go red at its first
# assertion: no status and no output.
#
# Runs on Linux arm64 only (the soft-a64-dispatch workflow's host). Refuses a
# dirty tree and restores the mutated file on exit.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$seat")" ]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$seat"; }
trap restore EXIT

witness() {
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$logs/run-$1" \
        just test-soft-a64-runtime "$1"
}

T=soft_run_exit_group_status_settles_through_the_executor_pool
REASON="carrick debug soft-run /hello; stderr:"
FROM='        self.carrier.as_ref().and_then(SoftSeatCarrier::zone_slot)'
TO='        self.carrier
            .as_ref()
            .and_then(SoftSeatCarrier::zone_slot)
            .filter(|_| false)'

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
log="$logs/baseline-$T.log"
if ! witness "$T" > "$log" 2>&1; then
    echo "BASELINE-FAILED $T (log: $log)"; tail -60 "$log"; exit 1
fi
grep -F -q "test result: ok. 1 passed" "$log" || {
    echo "BASELINE-RAN-NOTHING $T (log: $log)"; tail -40 "$log"; exit 1
}
echo "PASS baseline $T"

count=$(FROM=$FROM perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$seat")
[ "$count" = 1 ] || { echo "mutant pattern matched $count times in $seat" >&2; exit 2; }
FROM=$FROM TO=$TO perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$seat"
log="$logs/Z-$T.log"
rc=0
witness "$T" > "$log" 2>&1 || rc=$?
restore
if [ "$rc" -eq 0 ]; then
    echo "SURVIVED Z ($T passed; log: $log)"; exit 1
fi
if ! grep -F -A3 -- "$REASON" "$log" | grep -F -q 'left: (None, [])'; then
    echo "WRONG-REASON Z ($T exited $rc without '$REASON' and no status)"; tail -30 "$log"; exit 1
fi
echo "KILLED Z: $T exited $rc with '$REASON' and no status (the zoned root never ran)"
grep -F -m1 -A3 -- "$REASON" "$log" || true
