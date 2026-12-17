#!/usr/bin/env bash
# Run in a clean Linux worktree. Each change must compile and fail the named
# test by assertion. A compilation failure is never a killed mutant.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
driver=crates/carrick-runtime/src/deadline_driver.rs
soft=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
sched=crates/carrick-sched-core/src/lib.rs
kernel=crates/carrick-kernel/src/el1_zone.rs
runtime=(cargo test --locked -p carrick-runtime --no-default-features --features platform-linux,carrier-pool-test-control --lib native_deadline)
core=(cargo test --locked -p carrick-sched-core --lib)
hosted=hosted_native_deadline_uses_monotonic_ticks_and_retains_mapping
seat=serial_host_soft_native_deadline_uses_the_seat_virtual_counter
exact=native_deadline_expires_at_the_first_due_tick
guest=cpl0_native_deadline_survives_adoption_at_the_same_tick
transfer=native_deadline_transfer_survives_all_slots_departing_and_record_reuse
adopt=a_departed_slot_lends_its_timed_parks_to_peers_that_may_run_them
active=
restore() {
    if [[ -n $active ]]; then
        git restore --source=HEAD -- "$active"
        active=
    fi
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
run() {
    local name=$1
    shift
    echo "$name: $*"
    CARRICK_RUN_ID="l5a-$name" "$@" > "$logs/$name.log" 2>&1
}
mutant() {
    local name=$1 file=$2 edit=$3 assertion=$4 rc=0
    shift 4
    git diff --quiet HEAD -- "$file" || exit 2
    active=$file
    sed -i "$edit" "$file"
    git diff -- "$file" > "$logs/$name.diff"
    [[ -s $logs/$name.diff ]] || exit 2
    case "$1" in
        "$transfer"|"$adopt") run "$name" "${core[@]}" "$1" || rc=$? ;;
        *) run "$name" "${runtime[@]}" || rc=$? ;;
    esac
    restore
    echo "$name: exit $rc (see $logs/$name.log)"
    [[ $rc == 101 ]] && grep -Fq "$assertion" "$logs/$name.log" || exit 1
    for test_name in "$@"; do
        grep -Fq "::$test_name ... FAILED" "$logs/$name.log" || exit 1
    done
    grep -F "$assertion" "$logs/$name.log"
}

run before "${runtime[@]}"
mutant lookup "$driver" 's/Some(self.clock.until(park.deadline))/None/' \
    'handed-back timer' "$hosted" "$seat" "$exact"
mutant expire "$driver" '/el1_zone::expire_native_timers(zone, self.clock.now());/d' \
    'due park was not delivered' "$hosted" "$seat" "$exact"
mutant mapping "$driver" 's/_mapping: mapping,/_mapping: Box::new(()),/' \
    'lost mapping custody' "$hosted"
mutant mapped-zone "$driver" 's/Some(mapped) => Some(mapped.zone)/Some(_) => None/' \
    'handed-back timer' "$hosted"
mutant current-zone "$driver" 's/None => carrick_kernel::el1_zone::zone()/None => None/' \
    'handed-back timer' "$seat" "$exact"
mutant floor "$driver" 's/\.div_ceil(u128::from(self.denom.get()))/ \/ u128::from(self.denom.get())/' \
    'fractional tick must sleep' "$exact"
mutant host-now "$driver" 's/CounterTick::new(monotonic_ticks())/CounterTick::new(0)/' \
    'wrong clock duration' "$hosted"
mutant host-delay "$driver" 's/self.duration(deadline.raw().saturating_sub(self.now().raw()))/Duration::ZERO/' \
    'wrong clock duration' "$hosted"
mutant seat-now "$soft" 's/Self::now(self)/carrick_guest_arch::CounterTick::new(0)/' \
    'due park was not delivered' "$seat"
mutant seat-delay "$soft" 's/self.until_virtual_count(deadline.raw())/self.until_virtual_count(0)/' \
    'wrong clock duration' "$seat"
mutant drain "$kernel" 's/while zone.native_timer_due(now) {/while false {/' \
    'due park was not delivered' "$hosted" "$seat" "$exact"
mutant host-early "$sched" 's/self.due_timer(timer_index::Serving::CarrierDeadline, now)?/self.first_timer(timer_index::Serving::CarrierDeadline)?/' \
    'right: None' "$transfer"
mutant slot-early "$sched" 's/self.due_timer(timer_index::Serving::SlotTimer(slot), CounterTick::new(now))/self.first_timer(timer_index::Serving::SlotTimer(slot))/' \
    'right: Ok(false)' "$adopt"
mutant owner "$sched" '/pub fn timer_owner(/,/^    }/s/Serving::SlotTimer(slot)/Serving::CarrierDeadline/' \
    'Option::unwrap()' "$guest"
mutant rearm "$sched" '/pub fn timer_deadline(/,/^    }/s/Serving::SlotTimer(slot)/Serving::CarrierDeadline/' \
    'lost adopted deadline' "$guest"
mutant early "$sched" '/\.filter(|ticket| ticket.deadline <= now.raw())/d' \
    'early expiry' "$guest" "$exact"
mutant late "$sched" 's/ticket.deadline <= now.raw()/ticket.deadline < now.raw()/' \
    'missed exact tick' "$guest" "$exact"
run after "${runtime[@]}"
run transfer "${core[@]}" "$transfer"
run adopt "${core[@]}" "$adopt"
echo "Green on the restored tree. Logs in $logs"
