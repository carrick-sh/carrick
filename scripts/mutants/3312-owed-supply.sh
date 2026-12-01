#!/usr/bin/env bash
# #3312 mutants: each edit of the owed-return supply rule must fail its
# assigned witness: the root's `fault_supply_never_covers_an_owed_return` (OS/AU rows),
# both ISAs' `*_owed_page_fault_settles_before_supply` (FE rows),
# `holder_answer_follows_only_the_callers_own_settlement` (HD1), or
# `owed_terminal_refusals_are_broken_invariants` (SW1).
# Usage: scripts/mutants/3312-owed-supply.sh  (from the checkout root)
set -u
cd "$(git rev-parse --show-toplevel)"
root=crates/carrick-core/src/mm/reservation/root.rs
fault=crates/carrick-core/src/mm/fault.rs
entry=crates/carrick-el1/src/fault.rs
witness=fault_supply_never_covers_an_owed_return
status=0
run() {
    cargo test -q -p carrick-core --lib -- --exact "mm::reservation::root::tests::$witness" > /tmp/3312-mutant.log 2>&1 &&
        cargo test -q -p carrick-el1 --lib -- owed_page_fault_settles_before_supply owed_terminal_refusals_are_broken_invariants >> /tmp/3312-mutant.log 2>&1 &&
        cargo test -q -p carrick-hal --lib -- holder_answer_follows_only_the_callers_own_settlement >> /tmp/3312-mutant.log 2>&1
}
mutant() {
    local name=$1 expected=$2 file=$3 from=$4 to=$5
    cp "$file" "$file.orig"
    python3 - "$file" "$from" "$to" <<'EOF'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
assert text.count(old) == 1, f"{old!r} not unique in {path}"
open(path, "w").write(text.replace(old, new, 1))
EOF
    if run; then
        echo "$name SURVIVED"
        status=1
    elif grep -qE '^test result: FAILED\.' /tmp/3312-mutant.log &&
        grep -qE "^(test (.*::)?([a-z0-9_]+_)?${expected} \\.\\.\\. FAILED|    (.*::)?([a-z0-9_]+_)?${expected})\$" /tmp/3312-mutant.log &&
        grep -qF 'panicked at ' /tmp/3312-mutant.log; then
        echo "$name killed by $(grep -m1 -oE 'panicked at [^ ]+' /tmp/3312-mutant.log)"
    else
        echo "$name did not fail expected witness $expected (/tmp/3312-mutant.log)"
        status=1
    fi
    mv "$file.orig" "$file"
}
run || { echo "baseline FAILED"; exit 1; }
echo "baseline ok"
# OS1: the fault window never asks whether its page is owed.
mutant OS1 "$witness" "$fault" "    if root.owed_return_at(va.raw() & !4095) {" "    if false && root.owed_return_at(va.raw() & !4095) {"
# OS2: the window is not clipped below the page.
mutant OS2 "$witness" "$root" "                start = start.max(owed.range.end());" "                let _ = owed;"
# OS3: the window is not clipped above the page.
mutant OS3 "$witness" "$root" "                end = end.min(owed.range.start());" "                let _ = owed;"
# OS4: the owed page itself is planned (no refusal in the root).
mutant OS4 "$witness" "$root" "            } else {
                return Err(Refusal::Busy);
            }" "            }"
# AU1: a window selected before a discard still publishes over its owed leaves.
mutant AU1 "$witness" "$root" "            && self.deferred().all(|owed| {" "            && self.deferred().all(|_owed| true) && self.deferred().all(|owed| true || {"
# OS5: owed_return_at answers by the start only.
mutant OS5 "$witness" "$root" "        self.deferred().any(|owed| owed.range.contains(page))" "        self.deferred().any(|owed| owed.range.start() == page)"
# FE1: the fault entry never drives the settlement it recorded.
mutant FE1 "owed_page_fault_settles_before_supply" "$entry" "        if owner.outcome() == OwnerFaultSupplyOutcome::Settle {" "        if false && owner.outcome() == OwnerFaultSupplyOutcome::Settle {"
# FE2: an owed window refusal records no settlement (unavailable instead).
mutant FE2 "owed_page_fault_settles_before_supply" "$entry" "                    owner.outcome.set(OwnerFaultSupplyOutcome::Settle);" "                    owner.outcome.set(OwnerFaultSupplyOutcome::Unavailable);"
# FE3: a settled MM does not rerun the access.
mutant FE3 "owed_page_fault_settles_before_supply" "$entry" "            SettlementProbe::Rerun => Ok(true)," "            SettlementProbe::Rerun => Ok(false),"
# FE4: a holder answer (own returns already settled) is unavailable.
mutant FE4 "owed_page_fault_settles_before_supply" "$entry" "            SettlementProbe::Holder(_) => Ok(true)," "            SettlementProbe::Holder(_) => Ok(false),"
# FE5: a gone MM reruns forever instead of being unavailable.
mutant FE5 "owed_page_fault_settles_before_supply" "$entry" "            SettlementProbe::Stale => Ok(false)," "            SettlementProbe::Stale => Ok(true),"
hal=crates/carrick-hal/src/return_settlement.rs
# HD1: the table drain (the only holder answer) runs whatever the caller's
# own settlement answered.
mutant HD1 "holder_answer_follows_only_the_callers_own_settlement" "$hal" "            other => other.map(Into::into)," "            other => other.and_then(|_| venue.drain_table(mm, OwnSettled(()))),"
mem=crates/carrick-el1/src/memory.rs
# SW1: a live terminal is reported as an unreadable word.
mutant SW1 "owed_terminal_refusals_are_broken_invariants" "$mem" "            Self::LiveTerminal { .. } => BrokenReason::OwedReturnLiveTerminal," "            Self::LiveTerminal { .. } => BrokenReason::OwedReturnUnreadable,"
exit $status
