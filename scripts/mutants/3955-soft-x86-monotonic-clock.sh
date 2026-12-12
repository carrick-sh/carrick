#!/usr/bin/env bash
# #3955 / #2547 (L5c): independent-clock mutants for the two-vCPU soft x86
# CLOCK_MONOTONIC ordering controls.
#
# The boot mutants keep the one-tick production floor. The CLOCK_MONOTONIC
# sensitivity controls below deliberately exercise a larger test floor.
#
#   M1 (independent-clocks-set-exec):
#       `SoftCarrier::set_execution_clock` gives each peer its own independent
#       `MonotonicTscClock` instead of sharing one `Arc`.
#       Killed by `soft_siblings::two_soft_vcpus_agree_on_clock_monotonic_under_block_floor`
#       (guest exit 98: cross-vCPU CLOCK_MONOTONIC step back).
#
#   M2 (peer-dropped-set-exec):
#       `SoftCarrier::set_execution_clock` leaves peers off the new clock.
#       Killed by `soft_siblings::two_soft_vcpus_agree_on_clock_monotonic_under_block_floor`
#       (guest exit 98: cross-vCPU CLOCK_MONOTONIC step back).
#
#   M3 (cli-amplified-independent-clock):
#       `SoftRunner::new` installs per-vCPU clocks at 2^20 ticks per block.
#       Killed by `carrick-cli --test x86_soft_run::two_soft_vcpus_agree_on_clock_monotonic_matching_native`
#       (guest exit 98). This is a sensitivity control for the CLI fixture.
#
#   M4 (no-block-floor-accounting):
#       `MonotonicTscClock::account_blocks` drops block-floor ticks.
#       Killed by `soft_siblings::two_soft_vcpus_agree_on_clock_monotonic_under_block_floor`
#       (guest exit 90: fewer than half the turn samples were on floor boundaries).
#
#   M5 (delete-boot-clock-install):
#       Remove the shared clock installation in `SoftRunner::new`.
#   M6 (pre-3386-boot-clock):
#       Restore `machine.set_block_tsc_clock(SOFT_TSC_TICKS_PER_BLOCK)` there.
#       Both fail `production_boot_vcpus_read_the_vm_block_clock` because
#       the guest RDTSC sample misses the actual VM clock's advance.
#
# Mutated source files must be clean. The script restores them on exit.
# Set RUNS to repeat each control and mutant, and LOG_DIR to keep the logs.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"

carrier=crates/carrick-vmm-soft/src/carrier.rs
apic=crates/carrick-softcpu-x86/src/apic.rs
logs=${LOG_DIR:-/var/tmp/gates/3955-mutants}
runs=${RUNS:-1}
if ! [[ "$runs" =~ ^[1-9][0-9]*$ ]]; then
    echo "RUNS must be a positive integer" >&2
    exit 2
fi
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$carrier" "$apic")" ]; then
    echo "refusing to mutate a dirty tree: $carrier or $apic is modified" >&2
    exit 2
fi

restore() { git checkout -- "$carrier" "$apic"; }
trap restore EXIT

replace() {
    local file="$1" old="$2" new="$3"
    python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, encoding="utf-8") as fh:
    src = fh.read()
count = src.count(old)
if count != 1:
    sys.exit(f"expected 1 match in {path}, found {count}")
with open(path, "w", encoding="utf-8") as fh:
    fh.write(src.replace(old, new, 1))
PY
}

run_siblings() {
    bash -c 'exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; cargo test --locked --release -p carrick-vmm-soft --test soft_siblings -- --exact two_soft_vcpus_agree_on_clock_monotonic_under_block_floor --nocapture'
}

run_cli() {
    bash -c 'exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; cargo test --locked --release -p carrick-cli --no-default-features --features platform-linux --test x86_soft_run -- --exact two_soft_vcpus_agree_on_clock_monotonic_matching_native --nocapture'
}

run_boot() {
    CARRICK_EXPOSED_CPUS=2 bash -c 'exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; cargo test --locked --release -p carrick-vmm-soft --lib -- --exact clock_tests::production_boot_vcpus_read_the_vm_block_clock --nocapture'
}

run_baseline() {
    local name="$1" fn="$2" iteration log
    for ((iteration = 1; iteration <= runs; iteration++)); do
        log="$logs/baseline-$name-$iteration.log"
        if ! "$fn" > "$log" 2>&1 || ! grep -F -q "test result: ok. 1 passed" "$log"; then
            echo "BASELINE FAILED: $name (see $log)" >&2
            exit 1
        fi
    done
    echo "BASELINE PASS: $name $runs/$runs"
}

run_mutant() {
    local name="$1" fn="$2" expected="$3" iteration log rc
    for ((iteration = 1; iteration <= runs; iteration++)); do
        log="$logs/$name-$iteration.log"
        rc=0
        "$fn" > "$log" 2>&1 || rc=$?
        if [ "$rc" -eq 0 ]; then
            echo "SURVIVED: $name (exited 0; see $log)" >&2
            exit 1
        fi
        if [ "$rc" -ne 101 ] || ! grep -F -q "test result: FAILED" "$log"; then
            echo "NOT-RUN (build/harness error): $name rc=$rc (see $log)" >&2
            exit 1
        fi
        if ! grep -F -q -- "$expected" "$log"; then
            echo "WRONG-REASON: $name rc=$rc missing '$expected' (see $log)" >&2
            exit 1
        fi
    done
    restore
    echo "KILLED $name $runs/$runs rc=$rc ($expected)"
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
run_baseline boot run_boot
run_baseline siblings run_siblings
run_baseline cli run_cli

# M1: independent MonotonicTscClock per peer in set_execution_clock
replace "$carrier" \
'        for peer in &mut self.peers {
            peer.machine_mut()
                .set_shared_block_tsc_clock(Arc::clone(&clock));
        }' \
'        for peer in &mut self.peers {
            peer.machine_mut()
                .set_shared_block_tsc_clock(Arc::new(
                    carrick_softcpu_x86::MonotonicTscClock::with_block_floor(
                        0,
                        ticks_per_block.get(),
                    ),
                ));
        }'
run_mutant M1-independent-clocks-set-exec run_siblings "left: Some(98)"

# M2: peer left off shared clock in set_execution_clock
replace "$carrier" \
'        for peer in &mut self.peers {
            peer.machine_mut()
                .set_shared_block_tsc_clock(Arc::clone(&clock));
        }' \
'        let _ = &mut self.peers;'
run_mutant M2-peer-dropped-set-exec run_siblings "left: Some(98)"

# M3: replace the boot installation with amplified per-vCPU clocks
boot_install='        let clock = machine.mem().tsc_clock();
        machine.set_shared_block_tsc_clock(clock);'
replace "$carrier" \
"$boot_install" \
'        machine.set_block_tsc_clock(NonZeroU64::new(1 << 20).expect("nonzero"));'
run_mutant M3-cli-amplified-independent-clock run_cli "left: Some(98)"

# M4: drop block-floor accounting in MonotonicTscClock::account_blocks
replace "$apic" \
'            self.block_ticks
                .0
                .fetch_add(self.ticks_per_block.wrapping_mul(blocks), Ordering::Relaxed);' \
'            let _ = blocks;'
run_mutant M4-no-block-floor-accounting run_siblings "left: Some(90)"

# M5: preserve the machine's default clock by deleting the shared install
replace "$carrier" "$boot_install" '        let clock = machine.mem().tsc_clock();'
run_mutant M5-delete-boot-clock-install run_boot "missed the VM block clock"

# M6: the exact pre-#3386 construction, using the production one-tick floor
replace "$carrier" "$boot_install" \
'        machine.set_block_tsc_clock(SOFT_TSC_TICKS_PER_BLOCK);'
run_mutant M6-pre-3386-boot-clock run_boot "missed the VM block clock"

echo "ALL L5c MUTANTS KILLED"
