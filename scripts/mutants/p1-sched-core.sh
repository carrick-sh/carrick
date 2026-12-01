#!/bin/bash
# #3368 P1, the sched-core half of the link-only service park: fmt, clippy,
# the sched-core lib, and each named mutant of the model, applied as one
# exact replace and KILLED only when its named witness fails with the row's
# expected message (spec 4.1). Anything else is SURVIVED-or-INVALID.
set -u
cd "$(git rev-parse --show-toplevel)"
D=${P1_MUTANT_DIR:-${TMPDIR:-/tmp}/p1-sched-core-mutants}; rm -rf $D; mkdir -p $D; S=$D/summary
cargo fmt --all > $D/fmt-apply.log 2>&1
just fmt-check > $D/fmt.log 2>&1; echo "fmt $?" >> $S
cargo clippy --locked -p carrick-sched-core --lib --tests -- -D warnings > $D/clippy.log 2>&1; echo "clippy $?" >> $S
cargo test --locked -p carrick-sched-core --lib > $D/sched-core.log 2>&1; echo "sched-core-lib $?" >> $S
grep "test result" $D/sched-core.log >> $S
F=crates/carrick-sched-core/src/lib.rs
W=object_wait::host_tests
mutant() { # name, file, from, to, named witness, expected message (grep -E)
  cp "$2" "$D/backup"
  python3 - "$2" "$3" "$4" <<'EOF'
import sys
p, a, b = sys.argv[1:]
s = open(p).read(); assert s.count(a) == 1, a; open(p, "w").write(s.replace(a, b))
EOF
  cargo test --locked -p carrick-sched-core --lib -- --exact "$5" > "$D/mutant-$1.log" 2>&1
  rc=$?
  cp "$D/backup" "$2"
  if [ $rc -ne 0 ] && grep -q "^---- $5 stdout ----" "$D/mutant-$1.log" \
    && grep -Eq "$6" "$D/mutant-$1.log"; then
    echo "mutant $1 KILLED by $5: $(grep -Em1 "$6" "$D/mutant-$1.log" | cut -c1-160)" >> $S
  else
    echo "mutant $1 SURVIVED-or-INVALID rc=$rc" >> $S
  fi
}
mutant WakeWritesOwnerHandback $F "if self.service_parked() && raw_handback != Handback::Cancelled as u32 {" "if false && raw_handback != Handback::Cancelled as u32 {" \
  $W::host_signal_on_a_woken_service_park_waits_for_its_owner "left: \(Some\(Resumed\)"
mutant NativeEntryMissesServicePark $F "        if self.service_parked() {
            return true;
        }
        match self.resume_disposition() {" "        match self.resume_disposition() {" \
  $W::a_cancelled_service_park_reaches_its_checkpoint "called .Option::unwrap\(\). on a .None. value"
mutant ParkRefusesOccupiedOwner crates/carrick-sched-core/src/object_wait.rs "        if rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0" "        if rec.has_object_operation() || rec.object.queue.load(Ordering::Relaxed) != 0
            || rec.entry_count() != 0
            || rec.object.expired.load(Ordering::Relaxed) & (SERVICE_PARK | RETAINED_WAIT) != 0" \
  $W::service_link_park_keeps_the_owners_operation_and_wake_state "on an .Err. value: Occupied"
mutant HostClaimTakesServicePark-Queued $F "                    if rec.service_parked() {
                        rec.host_wanted.publish(r.incarnation, kind);" "                    if false {
                        rec.host_wanted.publish(r.incarnation, kind);" \
  $W::a_cancelled_service_park_reaches_its_checkpoint "left: Claimed"
mutant HostClaimTakesServicePark-Parked $F "                    // \`Cancelled\` transfers it (\`HostCancel\`).
                    if rec.service_parked() && kind != Handback::Cancelled {" "                    // \`Cancelled\` transfers it (\`HostCancel\`).
                    if false && kind != Handback::Cancelled {" \
  $W::host_signal_on_a_woken_service_park_waits_for_its_owner "left: Claimed"
mutant ExecutorWritesOwnerHandback $F "if self.service_parked() && raw_handback != Handback::Cancelled as u32 {" "if false && raw_handback != Handback::Cancelled as u32 {" \
  $W::service_parked_owner_signal_survives_vacate_handback "left: Some\(Woken\)"
mutant CancelReaderMissesService $F "            if !rec.is_cancelled() || rec.needs_native_checkpoint() {
                continue;" "            if !rec.is_cancelled() || rec.has_adapter_operation() {
                continue;" \
  $W::a_cancelled_service_park_reaches_its_checkpoint "^  left: 1$"
OW=crates/carrick-sched-core/src/object_wait.rs
mutant RetireIgnoresServicePark $OW "        if self.service_parked() {
            return;
        }
        let claim = self.claim();" "        let claim = self.claim();" \
  $W::a_cancelled_service_park_keeps_its_owners_metadata_receipt "right: 18446744073709551615"
mutant T1-ParkSequenceMin $OW "            record: self.zone.record_ref(record),
            sequence,
" "            record: self.zone.record_ref(record),
            sequence: core::num::NonZeroU64::MIN,
" \
  $W::service_link_park_keeps_the_owners_operation_and_wake_state "right: \(RecordRef .*, 41, 1\)"
# #3404 fix round, condition 1: an owner-operation wake on the service's own
# queue never matches a service-parked record.
mutant OwnerWakeIgnoresServicePark $OW "            || rec.service_parked()
            || rec.installed_identity() != Some(operation)" "            || rec.installed_identity() != Some(operation)" \
  $W::owner_operation_wake_refuses_a_service_parked_record "an owner-operation wake took a service-parked record"
# #3404 re-check: a host claim on a Held service park defers to its owner.
mutant HeldClaimWritesOwner $F "                    // model's \`HostClaim\`). Only \`Cancelled\` transfers it.
                    if rec.service_parked() && kind != Handback::Cancelled {" "                    // model's \`HostClaim\`). Only \`Cancelled\` transfers it.
                    if false && kind != Handback::Cancelled {" \
  $W::host_claim_on_a_held_service_park_waits_for_its_owner "left: Claimed|a host claim on a held service park wrote the owner's wake state"
git diff --stat >> $S
cat $S
if grep -q "SURVIVED\|^fmt [1-9]\|^clippy [1-9]\|^sched-core-lib [1-9]" $S; then echo "MUTANTS FAIL"; exit 1; fi
echo "MUTANTS PASS"
