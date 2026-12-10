#!/usr/bin/env bash
# Mutant of #3631 L2b-2's summary-order fix (carrick-runtime
# executor/carrier/soft_a64.rs, run_soft_a64_root): the run's summary
# samples the root's VMAs, which reads the delegated root's program break.
# Closing the zone first retires the root's address space entry, so the
# delegated root answers Stale and the run dies on "delegated anonymous root
# refused a program break observation: Refused(Stale)" (run 48265247928).
# The mutant closes the zone before the summary (close is idempotent). The
# hello witness must go red for that reason.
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

T=soft_run_hello_exits_with_the_guest_status_and_stdout
REASON="refused a program break observation: Refused(Stale)"
FROM='    let summary = driven.and_then(|driven| {'
TO='    if let Some(zone) = carrier.seat().and_then(|seat| seat.zone) {
        let _ = zone.close();
    }
    let summary = driven.and_then(|driven| {'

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
log="$logs/S-$T.log"
rc=0
witness "$T" > "$log" 2>&1 || rc=$?
restore
if [ "$rc" -eq 0 ]; then
    echo "SURVIVED S ($T passed; log: $log)"; exit 1
fi
if ! grep -F -q -- "$REASON" "$log"; then
    echo "WRONG-REASON S ($T exited $rc without '$REASON')"; tail -30 "$log"; exit 1
fi
echo "KILLED S: $T exited $rc with '$REASON' (the summary ran after the space retired)"
grep -F -m1 -- "$REASON" "$log" || true
