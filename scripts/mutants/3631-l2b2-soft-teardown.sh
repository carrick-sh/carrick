#!/usr/bin/env bash
# #3839 review P0 3: the soft A64 root carrier's teardown order is its
# owner's (`SoftSeatCarrier`), on every way out of the production root
# driver. This runner first runs the teardown witnesses 10 times under CPU
# load, then breaks one production site at a time and requires the named
# witness to go red for the stated reason.
#
#   E  the engine is dropped before the release (review path 1)
#   A  the aperture retires before the zone and the kernel graph (path 2)
#   D  the aperture retires before the dispatcher (path 2)
#   G  an unwinding driver does not stop and join its pool (path 3)
#   S1 a seat drops its carrier at a poisoned return slot (path 4)
#   S2 the driver's take-back gives up at a poisoned return slot (path 4)
#   R  the seat factory accepts a second carrier over the first
#   X  a dispatcher handle outlives the carrier unreported
#
# MUTANT_CHECK_ONLY=1 applies each mutant and only compiles it for arm64
# (`cargo check --target aarch64-unknown-linux-gnu`), for an x86 host.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
host=crates/carrick-softcpu-aarch64-host/src/runner.rs
seat=crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs
pool=crates/carrick-runtime/src/vcpu_loop/executor/pool.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
if [[ -n $(git status --porcelain --untracked-files=no -- "$host" "$seat" "$pool") ]]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
load_pids=()
stop_load() {
    if (("${#load_pids[@]}")); then
        kill "${load_pids[@]}" 2>/dev/null || true
        wait "${load_pids[@]}" 2>/dev/null || true
        load_pids=()
    fi
}
restore() { git checkout -- "$host" "$seat" "$pool"; }
cleanup() {
    stop_load
    restore
}
trap cleanup EXIT

features=platform-linux,syscall-shim,test-support,carrier-pool-test-control
prefix=vcpu_loop::executor::carrier::soft_a64::tests
T_DONE=soft_a64_root_retires_its_carrier_in_order_after_a_completed_run
T_RETURN=soft_a64_root_early_return_retires_its_carrier_in_order
T_UNWIND=soft_a64_root_unwind_retires_its_carrier_in_order
T_POISON=soft_a64_seat_returns_its_carrier_through_a_poisoned_slot
T_SUPPLY=soft_a64_seat_factory_refuses_a_second_carrier_and_leaves_it_with_its_owner
check_only=${MUTANT_CHECK_ONLY:-0}

witness() {
    if [[ "$check_only" == 1 ]]; then
        cargo check --locked -p carrick-runtime --tests --target aarch64-unknown-linux-gnu \
            --no-default-features --features "$features"
    else
        cargo test --locked -p carrick-runtime --lib --no-default-features \
            --features "$features" -- --exact "$prefix::$1" --test-threads=1
    fi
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
# mutant NAME TEST REASON-REGEX FILE FROM TO
mutant() {
    local name=$1 test=$2 reason=$3 file=$4 from=$5 to=$6 log="$logs/$1.log" rc=0
    replace "$file" "$from" "$to"
    witness "$test" > "$log" 2>&1 || rc=$?
    restore
    if [[ "$check_only" == 1 ]]; then
        if [[ "$rc" == 0 ]]; then
            echo "COMPILES $name"
        else
            echo "DOES-NOT-COMPILE $name"; tail -30 "$log"; failed=1
        fi
        return
    fi
    if [[ "$rc" == 0 ]]; then
        echo "SURVIVED $name ($test passed; log: $log)"; failed=1; return
    fi
    if ! grep -E -q -- "$reason" "$log"; then
        echo "WRONG-REASON $name ($test exited $rc without /$reason/)"; tail -40 "$log"; failed=1; return
    fi
    echo "KILLED $name: $test exited $rc with /$reason/"
    grep -E -m1 -A4 -- "$reason" "$log" || true
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
if [[ "$check_only" != 1 ]]; then
    export CARRICK_ALLOW_LOAD=1
    for _ in $(seq "$(nproc)"); do
        (while :; do :; done) &
        load_pids+=("$!")
    done
    for t in "$T_DONE" "$T_RETURN" "$T_UNWIND" "$T_POISON" "$T_SUPPLY"; do
        ok=0
        for i in $(seq 10); do
            log="$logs/fixed-$t-$i.log"
            if witness "$t" > "$log" 2>&1 && grep -Fq 'test result: ok. 1 passed' "$log"; then
                ok=$((ok + 1))
            else
                echo "FAILED fixed run $i of $t"
                tail -40 "$log"
                exit 1
            fi
        done
        echo "PASS $t under ${#load_pids[@]} CPU load processes: $ok/10"
    done
    stop_load
fi

# A use-after-free has no promised shape: the order assertion, or the fault
# it guards against.
ORDER_DONE='a completed run closes the zone, releases the kernel graph, then retires the aperture|signal: 11|signal: 7|never came back'
mutant E "$T_RETURN" 'retirement after an early return at Booted|signal: 11|signal: 7|never came back' "$host" \
    '        let _ = self.release();
        retire_part(self.booted, SoftRetirementStep::Engine, self.engine.take());' \
    '        retire_part(self.booted, SoftRetirementStep::Engine, self.engine.take());
        let _ = self.release();'
mutant A "$T_DONE" "$ORDER_DONE" "$host" \
    '        let closed = self.zone.as_mut().map_or(Ok(()), SoftZone::close);' \
    '        retire_part(
            self.booted,
            SoftRetirementStep::Aperture,
            self.custody.take(),
        );
        let closed = self.zone.as_mut().map_or(Ok(()), SoftZone::close);'
mutant D "$T_DONE" "$ORDER_DONE" "$host" \
    '        retire_part(self.booted, dispatcher_step, self.dispatcher.take());
        retire_part(self.booted, SoftRetirementStep::Kernel, self.kernel.take());' \
    '        retire_part(
            self.booted,
            SoftRetirementStep::Aperture,
            self.custody.take(),
        );
        retire_part(self.booted, dispatcher_step, self.dispatcher.take());
        retire_part(self.booted, SoftRetirementStep::Kernel, self.kernel.take());'
mutant G "$T_UNWIND" 'retirement after an unwind at PoolRunning|never came back' "$pool" \
    '        // An unwinding or failed driver: the report has no one to go to.
        let _ = self.stop();' \
    '        std::mem::forget(self.0.take());'
mutant S1 "$T_POISON" 'a poisoned return slot still hands the carrier back' "$seat" \
    '        if let Some(carrier) = self.carrier.take() {
            *self.returned.lock().unwrap_or_else(PoisonError::into_inner) = Some(carrier);
        }' \
    '        if let (Some(carrier), Ok(mut returned)) = (self.carrier.take(), self.returned.lock()) {
            *returned = Some(carrier);
        }'
mutant S2 "$T_POISON" 'a poisoned return slot still hands the carrier back' "$seat" \
    '        let returned = self
            .returned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();' \
    '        let returned = self.returned.lock().ok().and_then(|mut slot| slot.take());'
mutant R "$T_SUPPLY" 'one carrier only' "$seat" \
    '        if slot.is_some() {
            return Err("the soft A64 seat factory already held a carrier".to_owned());
        }
' \
    ''
mutant X "$T_DONE" 'the soft A64 dispatcher outlived its carrier' "$seat" \
    '    drop(host_dispatcher);' \
    '    std::mem::forget(host_dispatcher);'
exit "$failed"
