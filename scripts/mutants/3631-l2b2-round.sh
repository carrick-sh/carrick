#!/usr/bin/env bash
# #3631 L2b-2 fix round: run each of this round's runners in turn, so one
# soft-a64 dispatch reads them all. Each runner's verdict line is printed;
# the round exits nonzero if any runner did.
#   1. 3631-l2b2-soft-summary-order.sh (mutant S, the hello witness)
#   2. 3631-l2b2-soft-idle-peer.sh (mutant I, the sleep witness)
#   3. 3631-l2b2-soft-zone-slot.sh (mutant Z, the exit_group witness)
#   4. 3631-l2b2-stale-diag.sh (thread backtraces of any fixture still hung)
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
logs=${LOG_DIR:-$(mktemp -d)}
status=0
for runner in soft-summary-order soft-idle-peer soft-zone-slot stale-diag; do
    echo "=== 3631-l2b2-$runner"
    LOG_DIR="$logs/$runner" bash "scripts/mutants/3631-l2b2-$runner.sh" || {
        echo "=== 3631-l2b2-$runner exited $?"; status=1; }
done
exit "$status"
