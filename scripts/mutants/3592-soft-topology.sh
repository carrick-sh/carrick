#!/usr/bin/env bash
# Mutants of #3592's soft AArch64 topology publication, each killed by the
# production-entry witness
# `soft_topology.rs::soft_guest_affinity_is_the_stamped_carrier_topology`
# (a guest `sched_getaffinity` through `run_single_process`).
#
#   M1: soft boot never publishes the stamped online mask into the zone
#       (`publish_stamped_carrier_topology` removed from `bring_up_with_executor`)
#   M2: the runner never publishes the stamped count to the host scheduler
#       before it creates the root thread (`publish_guest_cpu_count` removed
#       from `run_single_process_with_executor_and_setup`), so the root is
#       seeded from the exposed CPU count. Needs a multi-CPU host.
#   M3: soft boot itself never publishes the stamped count to the host
#       scheduler (`publish_guest_cpu_count` removed from
#       `bring_up_with_executor`). The runner's earlier call covers this on
#       the `run_single_process` path, so its witness is the direct boot,
#       `soft_seats.rs::soft_carrier_boot_stamps_one_root_only_capability_record`.
#       Needs a multi-CPU host.
#
# The witness boots the production EL1 image on the soft CPU, so this runs on
# Linux arm64 only (the soft-a64-dispatch workflow's host). It finds the EL1
# ELF the workflow built unless CARRICK_A64_ELF names one. It refuses a dirty
# tree and restores each file on exit.
#
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
cd "$repo"
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
runner=crates/carrick-softcpu-aarch64-host/src/runner.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"

if [ -n "$(git status --porcelain --untracked-files=no -- "$facade" "$runner")" ]; then
    echo "refusing to mutate a dirty tree: $facade or $runner is modified" >&2
    exit 2
fi
if [ -z "${CARRICK_A64_ELF:-}" ]; then
    elf=$(find "${CARGO_TARGET_DIR:-target}/debug/build" \
        -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' \
        -type f -print -quit 2>/dev/null || true)
    [ -n "$elf" ] || { echo "NOT RUN: no production EL1 ELF; set CARRICK_A64_ELF" >&2; exit 1; }
    case $elf in /*) ;; *) elf="$repo/$elf" ;; esac
    export CARRICK_A64_ELF=$elf
fi
witness=${CARRICK_SOFT_TOPOLOGY_WITNESS:-cargo test --release -p carrick-softcpu-aarch64-host --test soft_topology -- --ignored --nocapture --exact soft_guest_affinity_is_the_stamped_carrier_topology}

restore() { git checkout -- "$facade" "$runner"; }
trap restore EXIT

# Literal in-place edit; the pattern must match exactly once.
replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

runner_publish='    carrick_kernel::kernel::scheduler::publish_guest_cpu_count(usize::from(
        capabilities.cpu_count().get().get(),
    ));
'
boot_publish='        carrick_kernel::kernel::scheduler::publish_guest_cpu_count(count);
'

mutate() {
    case $1 in
    M1) replace '            unsafe { &*zone }
                .publish_stamped_carrier_topology()
                .ok_or_else(|| TrapError::Hypervisor("soft online topology missing".into()))?;
' '            let _ = zone;
' "$facade" ;;
    M2) replace "$runner_publish" '    let _ = &capabilities;
' "$runner" ;;
    M3) replace "$boot_publish" '        let _ = count;
' "$facade" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
}

seats_witness='cargo test -p carrick-softcpu-aarch64-host --test soft_seats -- --exact soft_carrier_boot_stamps_one_root_only_capability_record'

status=0
# run <log name> <witness command>
run() {
    local log="$logs/$1.log"
    if $2 > "$log" 2>&1; then
        echo pass
    elif grep -q '^test result: FAILED' "$log"; then
        echo fail
    else
        echo norun
    fi
}

echo "host: $(uname -s)/$(uname -m), $(nproc) CPUs; head $(git rev-parse HEAD)"
case $(run baseline "$witness") in
pass) echo "baseline green: the witness passes on the unmutated tree" ;;
*) echo "baseline NOT GREEN (see $logs/baseline.log)"; tail -40 "$logs/baseline.log"; exit 1 ;;
esac
grep -h 'affinity fixture exit' "$logs/baseline.log" || true

if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3); fi
for m in "${mutants[@]}"; do
    if [ "$m" != M1 ] && [ "$(nproc)" -lt 2 ]; then
        echo "$m NOT RUN: a one-CPU host seeds the same mask the carrier stamps"
        status=1
        continue
    fi
    command=$witness
    if [ "$m" = M3 ]; then command=$seats_witness; fi
    mutate "$m"
    case $(run "$m" "$command") in
    pass) echo "$m SURVIVED (see $logs/$m.log)"; status=1 ;;
    fail) echo "$m killed: $command"
        grep -h -E 'affinity fixture exit|panicked at|assertion|left:|right:' "$logs/$m.log" | head -12 || true ;;
    norun) echo "$m NOT RUN: no failing test result (see $logs/$m.log)"; tail -20 "$logs/$m.log"; status=1 ;;
    esac
    restore
done
exit "$status"
