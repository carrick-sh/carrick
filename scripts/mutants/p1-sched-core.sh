#!/bin/bash
# #3368 P1, the sched-core half of the link-only service park: fmt, clippy,
# the sched-core lib, and each named mutant of the model, applied as one
# exact replace and killed only by a panic in carrick-sched-core.
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_MUTANT_DIR:-${TMPDIR:-/tmp}/p1-sched-core-mutants}; rm -rf $D; mkdir -p $D; S=$D/summary
cargo fmt --all > $D/fmt-apply.log 2>&1
just fmt-check > $D/fmt.log 2>&1; echo "fmt $?" >> $S
cargo clippy --locked -p carrick-sched-core --lib --tests -- -D warnings > $D/clippy.log 2>&1; echo "clippy $?" >> $S
cargo test --locked -p carrick-sched-core --lib > $D/sched-core.log 2>&1; echo "sched-core-lib $?" >> $S
grep "test result" $D/sched-core.log >> $S
F=crates/carrick-sched-core/src/lib.rs
mutant() { # name, file, from, to
  cp "$2" "$D/backup"
  python3 - "$2" "$3" "$4" <<'EOF'
import sys
p, a, b = sys.argv[1:]
s = open(p).read(); assert s.count(a) == 1, a; open(p, "w").write(s.replace(a, b))
EOF
  cargo test --locked -p carrick-sched-core --lib -- service_link_park_keeps host_signal_on_a_woken_service_park a_cancelled_service_park > "$D/mutant-$1.log" 2>&1
  rc=$?
  cp "$D/backup" "$2"
  if [ $rc -ne 0 ] && grep -q "panicked at crates/carrick-sched-core" "$D/mutant-$1.log"; then
    echo "mutant $1 KILLED: $(grep -A1 panicked "$D/mutant-$1.log" | tail -1)" >> $S
  else
    echo "mutant $1 SURVIVED-or-INVALID rc=$rc" >> $S
  fi
}
mutant WakeWritesOwnerHandback $F "if rec.end_retained_wait() || rec.service_parked() {" "if rec.end_retained_wait() {"
mutant NativeEntryMissesServicePark $F "        if self.service_parked() {
            return true;
        }
        match self.resume_disposition() {" "        match self.resume_disposition() {"
mutant ParkRefusesOccupiedOwner crates/carrick-sched-core/src/object_wait.rs "        if rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0" "        if rec.has_object_operation() || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0"
mutant HostClaimTakesServicePark-Queued $F "                    if rec.service_parked() {
                        rec.host_wanted.publish(r.incarnation, kind);" "                    if false {
                        rec.host_wanted.publish(r.incarnation, kind);"
mutant HostClaimTakesServicePark-Parked $F "                    if rec.service_parked() && kind != Handback::Cancelled {" "                    if false && kind != Handback::Cancelled {"
# OWED (no killing witness in sched-core yet): ExecutorWritesOwnerHandback,
# take_host_wanted's "} else if !rec.service_parked()" -> "} else if true".
# The fixture's owner handback here is Resumed, which the store already
# skips; G1a (an interrupted read's Signal handback) is the intended kill.
mutant CancelReaderMissesService $F "            if !rec.is_cancelled() || rec.needs_native_checkpoint() {
                continue;" "            if !rec.is_cancelled() || rec.has_adapter_operation() {
                continue;"
git diff --stat >> $S
cat $S
if grep -q "SURVIVED\|^fmt [1-9]\|^clippy [1-9]\|^sched-core-lib [1-9]" $S; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
