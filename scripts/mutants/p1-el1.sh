#!/bin/bash
# #3368 P1, the el1-linux half of the link-only service park's mutants:
# each row is one exact replace on P1's head, run against its named
# carrick-el1-linux witnesses, and counted KILLED only when a named witness
# fails with the row's expected message. A mutant that doesn't compile, or
# fails without that message, is INVALID, never KILLED.
#   P1_EL1_MUTANT_DIR=/var/tmp/p1-el1-mutants scripts/mutants/p1-el1.sh
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_EL1_MUTANT_DIR:-${TMPDIR:-/tmp}/p1-el1-mutants}
rm -rf "$D"; mkdir -p "$D"; S=$D/summary
if ! git diff --quiet; then echo "dirty tree: commit first" > "$S"; cat "$S"; exit 2; fi

build() { # log -> prints the lib test binary
  cargo test --locked -p carrick-el1-linux --lib --no-run --message-format=json > "$1" 2> "$1.err" || return 1
  python3 - "$1" <<'EOF'
import json, sys
for line in open(sys.argv[1]):
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if j.get("reason") == "compiler-artifact" and j.get("executable") and j["target"]["name"] == "carrick_el1_linux":
        print(j["executable"])
EOF
}

run() { # bin, log, names...
  local bin=$1 log=$2; shift 2
  : > "$log"
  local rc=0 test
  for test in "$@"; do
    echo "=== $test" >> "$log"
    "$bin" "$test" --test-threads=1 >> "$log" 2>&1 || rc=1
    grep -q "running 0 tests" "$log" && { echo "NO-TEST $test" >> "$log"; rc=2; }
  done
  return $rc
}

T1_TESTS="host_request_during_exception_service_park_yields_as_exception
host_request_during_fault_service_park_yields_as_exception
host_request_during_service_park_yields_then_reparks
host_takeover_before_yield_receipt_is_not_now"
RETIRE_TESTS="arm_host_born_fault_waiter_cancels_cleanly_on_exit_group_kill_and_sibling_exec"
EXEC_TESTS="exec_settlement_retires_retained_ipc_operation_and_pin_once"
# Two live threads, both ISAs: a group exit with a worker's service woken.
TERMINAL_TESTS="sibling_exit_group_retires_an_entryless_leader_in_the_ring
arm_busy_service_notice_cancellation_wakes_and_retires
x86_busy_service_notice_cancellation_wakes_and_retires"

# The unmutated head: every named witness green.
BIN=$(build "$D/base.json" | tail -1)
if [ -z "$BIN" ]; then echo "base build FAILED" >> "$S"; cat "$S"; exit 1; fi
# shellcheck disable=SC2086
run "$BIN" "$D/base.log" $T1_TESTS $RETIRE_TESTS $EXEC_TESTS $TERMINAL_TESTS
echo "base $?" >> "$S"

mutant() { # name, file, from, to, expected message (grep -E), tests...
  local name=$1 file=$2 from=$3 to=$4 expect=$5; shift 5
  cp "$file" "$D/backup"
  # shellcheck disable=SC2064
  trap "cp '$D/backup' '$file'" EXIT INT TERM
  python3 - "$file" "$from" "$to" <<'EOF'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, a
open(p, "w").write(s.replace(a, b))
EOF
  local bin
  bin=$(build "$D/mutant-$name.json" | tail -1)
  if [ -z "$bin" ]; then
    cp "$D/backup" "$file"
    echo "mutant $name INVALID (no build)" >> "$S"
    return
  fi
  run "$bin" "$D/mutant-$name.log" "$@"
  local rc=$?
  cp "$D/backup" "$file"
  trap - EXIT INT TERM
  if [ $rc -eq 1 ] && grep -Eq "$expect" "$D/mutant-$name.log"; then
    echo "mutant $name KILLED: $(grep -Em1 "$expect" "$D/mutant-$name.log" | cut -c1-200)" >> "$S"
  else
    echo "mutant $name SURVIVED-or-INVALID rc=$rc" >> "$S"
  fi
}

OW=crates/carrick-sched-core/src/object_wait.rs
# T1: a held park (the contended park closed by a host request) that
# stores a constant sequence in its link. The linked park's twin,
# T1-ParkSequenceMin, is in p1-sched-core.sh: no el1 witness reaches it.
# shellcheck disable=SC2086
mutant T1-HoldSequenceMin $OW "            record,
            sequence,
            queue,
        })" "            record,
            sequence: core::num::NonZeroU64::MIN,
            queue,
        })" "the yield must keep the exact service pending" $T1_TESTS
# RetireIgnoresServicePark is in p1-sched-core.sh: the executor's terminal
# handback is its production entry, and no el1 witness reaches it.
# The 4.2 invariants: a resume that leaves SERVICE_PARK set reaches the
# exec adoption (successor-clean, fatal 184's quarantine) or a lane's
# terminal retire (terminal-release, fatal 185's) with the flag still up.
# On a lifecycle entry each surfaces as its own run-failure reason.
KEEP_FROM="        self.end_link_flag(SERVICE_PARK);
        Ok(ServiceObligation { link })"
KEEP_TO="        Ok(ServiceObligation { link })"
# shellcheck disable=SC2086
mutant ConsumeKeepsServicePark-ExecAdopt $OW "$KEEP_FROM" "$KEEP_TO" "reason: ExecAdoptServiceParked" $EXEC_TESTS
# shellcheck disable=SC2086
mutant ConsumeKeepsServicePark-Terminal $OW "$KEEP_FROM" "$KEEP_TO" "reason: TerminalServiceParked" $TERMINAL_TESTS

git diff --stat >> "$S"
cat "$S"
if grep -q "SURVIVED\|INVALID\|^base [1-9]" "$S"; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
