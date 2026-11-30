#!/bin/bash
# #3368 P1's done-command (spec revision 2, section 6). Every step runs and
# is logged; the summary names each step's exit status, and the script
# exits 0 only when every step does. Run from the repository root:
#   P1_DONE_DIR=/var/tmp/p1-done scripts/p1-done.sh
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_DONE_DIR:-${TMPDIR:-/tmp}/p1-done}
rm -rf "$D"; mkdir -p "$D"; S=$D/summary
echo "HEAD $(git rev-parse HEAD)  base origin/main $(git rev-parse origin/main)" > "$S"
fail=0
step() { # name, command...
  local name=$1; shift
  "$@" > "$D/$name.log" 2>&1
  local rc=$?
  echo "$name $rc" >> "$S"
  [ $rc -eq 0 ] || fail=1
}
step fmt-check just fmt-check
step clippy cargo clippy -p carrick-sched-core -p carrick-core-abi -p carrick-core \
  -p carrick-el1-linux -p carrick-x86-cpl0 --lib --tests -- -D warnings
step el1-native just test-el1-native
step sched-core cargo test -p carrick-sched-core --lib
step core cargo test -p carrick-core --lib
step core-abi cargo test -p carrick-core-abi --lib
step x86-cpl0 cargo test -p carrick-x86-cpl0 --lib
# Every crate the change touches and its reverse dependencies (#3430: P1
# named two fatal reasons in carrick-el1-abi, whose own test this list
# never ran, and CI's linux-unit lane is advisory, outside ci-ok).
step test-touched just test-touched origin/main
# The 17 + 8 guarded bodies byte-identical, one changed assert per token-tag test.
step guard python3 scripts/p1-guard.py origin/main HEAD
# Every production access to owner wake state has a spec row.
step inventory python3 scripts/p1-inventory.py --check scripts/p1-inventory.expected
# The guard's and the inventory's known answers.
step proofs-kat env P1_KAT_DIR="$D/kat" bash scripts/p1-proofs-kat.sh
# The sched-core mutants, each killed by its named witness.
step mutants env P1_MUTANT_DIR="$D/mutants" bash scripts/mutants/p1-sched-core.sh
step mutants-el1 env P1_EL1_MUTANT_DIR="$D/mutants-el1" bash scripts/mutants/p1-el1.sh
step mutants-rows env P1_ROWS_MUTANT_DIR="$D/mutants-rows" bash scripts/mutants/p1-rows.sh
step check-kvm cargo check -p carrick-vmm-kvm --all-targets
# CI's linux-doc: rustdoc with warnings denied (a private intra-doc link is red).
step doc just doc
step check-linux just check-linux
step build-cpl0 just build-cpl0
step cross-check-macos just cross-check-macos
step authority-debt just xtask authority-debt --source-only
step contract-change just check-contract-change origin/main HEAD
step retired-tests just xtask retired-tests --base origin/main
if [ $fail -eq 0 ]; then echo "P1 DONE" >> "$S"; else echo "P1 NOT DONE" >> "$S"; fi
cat "$S"
exit $fail
