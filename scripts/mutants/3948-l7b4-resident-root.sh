#!/usr/bin/env bash
# #3948 L7b.4 (#4258 §2.1): the resident ARM root. Breaks one rule at a time
# and requires the named test to go red.
#
#   P  a parked root's seat is released into a host zone wait again.
#   H  the seat rule reads `head_needs_host` instead of the head's demand, so
#      a head the drain settles costs the root its seat.
#   D  the seat returns to the idle entry without draining the head.
#   N  the soft seat never asks for residency.
#   S  a root without ring thread stock keeps waiting for its registration.
#   L  the leader's raw exit goes to a host thread a resident root lacks.
#   U  an entry or fault is served on a registered home no load switched in.
#   J  the committed root still counts as host-loaded, so a stop leaves the
#      ring.
#   R  the first registration names the slot's home without switching it in, so
#      a wait in that same call parks the root on a record nobody registered.
#   F  the first touch of a page the host mapped names no supplier.
#
# Unit rows run on any Linux host. On Linux arm64 the production CLI rows
# (`carrick debug soft-run`) must go red for P and N too.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
rule=crates/carrick-runtime/src/vcpu_loop/executor/carrier/aarch64/zone.rs
runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
process=crates/carrick-el1-linux/src/aarch64_process.rs
native=crates/carrick-el1-linux/src/native_process_runtime.rs
sched=crates/carrick-sched-core/src/lib.rs
fault=crates/carrick-el1/src/fault.rs
files=("$seat" "$rule" "$runner" "$process" "$native" "$sched" "$fault")
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
if [[ -n $(git status --porcelain --untracked-files=no -- "${files[@]}") ]]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "${files[@]}"; }
trap restore EXIT

runtime_tests() {
    cargo test --locked -p carrick-runtime --no-default-features \
        --features syscall-shim,platform-linux,test-support,carrier-pool-test-control \
        --lib soft_a64_resident_root -- --test-threads=1
}
el1_tests() {
    cargo test --locked -p carrick-el1-linux --lib resident_root_tests -- --test-threads=1
}
fault_tests() {
    cargo test --locked -p carrick-el1 --lib fault::
}
cli_rows() {
    CARRICK_SOFT_A64_TESTS=a64_soft_run CARRICK_SOFT_A64_LOG_DIR="$logs/$1-cli" \
        just test-soft-a64-runtime soft_run_root_resident_wait
}
replace() {
    local file=$1 from=$2 to=$3 count
    count=$(FROM=$from perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$file")
    [[ "$count" == 1 ]] || {
        echo "mutant pattern matched $count times in $file: $from" >&2
        exit 2
    }
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
}
failed=0
# expect_red NAME LOG TEST: TEST failed in LOG.
expect_red() {
    if grep -q "test .*$3 \.\.\. FAILED" "$2"; then
        echo "mutant $1: killed by $3"
    else
        echo "mutant $1: SURVIVED $3 (log $2)" >&2
        failed=1
    fi
}
# mutant NAME FILE FROM TO SUITE TEST [cli]
mutant() {
    local name=$1 log="$logs/$1.log"
    [[ -z ${ONLY:-} || ,$ONLY, == *,"$name",* ]] || return 0
    replace "$2" "$3" "$4"
    "$5" > "$log" 2>&1 || true
    expect_red "$name" "$log" "$6"
    if [[ ${7:-} == cli && $(uname -m) == aarch64 ]]; then
        cli_rows "$name" > "$logs/$name-cli.log" 2>&1 || true
        expect_red "$name" "$logs/$name-cli.log" \
            soft_run_root_resident_wait_keeps_its_registered_record
    fi
    restore
}

for suite in runtime_tests el1_tests fault_tests; do
    if "$suite" > "$logs/base-$suite.log" 2>&1; then
        echo "baseline $suite: green"
    else
        echo "baseline $suite: not green on the head" >&2
        exit 1
    fi
done

keeps=serial_host_soft_a64_resident_root_keeps_its_seat_at_every_stop

mutant P "$seat" \
    '        if self.keeps_resident_seat(lane, own)? {
            return self.service_idle_exit(lane, Ok(None));
        }' \
    '        self.settle_zone_boundary(lane)?;' \
    runtime_tests "$keeps" cli

mutant H "$rule" \
    '    let mut drained = None;' \
    '    if zone.head_needs_host(slot) {
        return Ok(false);
    }
    let mut drained = None;' \
    runtime_tests "$keeps"

mutant D "$rule" \
    '        drain_departed(zone, slot);
        drained = Some(head);' \
    '        let _ = (&mut drained, head);
        break;' \
    runtime_tests "$keeps"

mutant N "$runner" \
    'Self::Unregistered => Some(HomeRetention::FirstRegistration),' \
    'Self::Unregistered => None,' \
    runtime_tests "$keeps" cli

mutant S "$process" \
    '        source.zone.withdraw_first_registration(source.slot);' \
    '' \
    el1_tests a_root_without_ring_stock_stays_the_hosts

mutant L "$native" \
    '        if page.leader_is_ring_owned() {
            EntrylessRetirement::Ring' \
    '        if page.leader_is_ring_owned() && !page.ring_stocked() {
            EntrylessRetirement::Ring' \
    el1_tests a_resident_roots_raw_exit_beside_a_live_thread_retires_in_ring

mutant U "$sched" \
    '(s.current().is_none() && matches!(s.retained_home(), RetainedHome::Record(_))).then(' \
    '(s.current().is_none() && matches!(s.retained_home(), RetainedHome::Record(_)) && false).then(' \
    el1_tests an_unswitched_registered_home_is_never_entered_or_supplied

mutant J "$native" \
    '        leader.host_loaded = false;' \
    '' \
    el1_tests a_default_stop_parks_the_resident_root_on_its_own_record

mutant R "$sched" \
    '        } else if self.seat_home(slot, record) {' \
    '        } else if { s.set_retained_home(RetainedHome::Record(record)); true } {' \
    el1_tests a_first_call_that_waits_parks_the_registered_root

mutant F "$fault" \
    '                    owner.outcome.set(OwnerFaultSupplyOutcome::HostOwned);
                    supply.note(FaultVerdict::HostOwned);' \
    '                    supply.note(FaultVerdict::WindowRefused);' \
    fault_tests owner_first_touch_of_a_host_mapped_page_names_the_host

exit "$failed"
