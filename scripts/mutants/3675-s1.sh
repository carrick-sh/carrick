#!/usr/bin/env bash
# Mutants of #3675 slice 1 (a carrier-refused fork is a counted refusal),
# each with the witnesses that must kill it. The unit witnesses run on any
# Linux host. The production witness boots the production EL1 image on the
# soft CPU, so it runs only on Linux arm64 with CARRICK_A64_PYTHON_ROOT set
# (soft-a64-dispatch.yml). The EL1 image is rebuilt from the mutated tree
# first and CARRICK_A64_ELF is pointed at that build, so the image under
# test is the mutant's.
#
#   M1: the neutral lifecycle asks the venue to fork whatever the record says
#       -> arm_carrier_refused_fork_leaves_the_ring_for_the_counted_refusal,
#          x86_cpl0_carrier_refused_fork_never_reaches_the_process_venue,
#          and the production soft A64 witness (red: errno 22)
#   M2: the ARM entry claims a carrier-refused clone for the owner
#       -> arm_owner_never_claims_a_carrier_refused_process_creation,
#          and the production soft A64 witness (red: uncounted ENOSYS)
#
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN. Refuses a dirty tree; restores every file.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
if [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then
    echo "mutants: refusing a dirty tree" >&2
    exit 2
fi
lifecycle=crates/carrick-personality-linux/src/lifecycle.rs
dispatch=crates/carrick-el1-linux/src/dispatch.rs
log_dir=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$log_dir"

replace() {
    local count
    count=$(FROM=$1 perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$3")
    if [ "$count" != 1 ]; then
        echo "mutant pattern matched $count times in $3: $1" >&2
        return 2
    fi
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

file_of() {
    case $1 in
    M1) echo "$lifecycle" ;;
    M2) echo "$dispatch" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
}

mutate() {
    case $1 in
    M1) replace '    {
        return None;
    }
    native.process_fork(child_tid)' '    {}
    native.process_fork(child_tid)' "$repo/$lifecycle" ;;
    M2) replace '    nr == carrick_syscall_abi::nr::CLONE.raw()
        && zone.carrier_capabilities()' '    false
        && nr == carrick_syscall_abi::nr::CLONE.raw()
        && zone.carrier_capabilities()' "$repo/$dispatch" ;;
    esac
}

production=no
if [ "$(uname -s)/$(uname -m)" = "Linux/aarch64" ] && [ -n "${CARRICK_A64_PYTHON_ROOT:-}" ]; then
    production=yes
fi

witnesses() {
    case $1 in
    M1) echo "cargo test -p carrick-el1-linux --lib arm_carrier_refused_fork_leaves_the_ring_for_the_counted_refusal"
        echo "cargo test -p carrick-el1-linux --lib x86_cpl0_carrier_refused_fork_never_reaches_the_process_venue" ;;
    M2) echo "cargo test -p carrick-el1-linux --lib arm_owner_never_claims_a_carrier_refused_process_creation" ;;
    esac
    if [ "$production" = yes ]; then
        echo "production"
    fi
}

run_production() {
    # The image under test is the mutated tree's.
    (cd "$repo" && cargo build -p carrick-el1-image) || return 3
    local elf
    elf=$(cd "$repo" && find target/debug/build -path '*carrick-el1-image-*/out/el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -newer "$repo/$file" -print -quit)
    [ -n "$elf" ] || { echo "mutated EL1 ELF not found" >&2; return 3; }
    echo "EL1 image under test: $elf"
    (cd "$repo" && CARRICK_A64_ELF="$repo/$elf" cargo test --release -p carrick-softcpu-aarch64-host --test soft_fork_refusal \
        -- --ignored --exact --nocapture soft_a64_refused_fork_is_a_counted_refusal_on_the_production_entry)
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2); fi
if [ "$production" != yes ]; then
    echo "production witness NOT RUN: needs Linux arm64 and CARRICK_A64_PYTHON_ROOT"
    status=1
fi
for m in "${mutants[@]}"; do
    file=$(file_of "$m")
    saved=$(mktemp)
    cp "$repo/$file" "$saved"
    trap 'cp "$saved" "$repo/$file"' EXIT
    mutate "$m"
    n=0
    while read -r command; do
        n=$((n + 1))
        log="$log_dir/$m-$n.log"
        if [ "$command" = production ]; then
            if run_production > "$log" 2>&1; then
                echo "$m SURVIVED: production witness (see $log)"; status=1
            elif grep -q '^test result: FAILED' "$log"; then
                echo "$m killed: production witness: $(grep -m1 -A1 'panicked at' "$log" | tail -1)"
            else
                echo "$m NOT RUN: production witness (see $log)"; status=1
            fi
            grep -h 'FORK-REFUSAL' "$log" || true
            continue
        fi
        if (cd "$repo" && $command) > "$log" 2>&1; then
            echo "$m SURVIVED: $command (see $log)"; status=1
        elif grep -q '^test result: FAILED' "$log"; then
            echo "$m killed: $command"
        else
            echo "$m NOT RUN: no failing test result: $command (see $log)"; status=1
        fi
    done < <(witnesses "$m")
    cp "$saved" "$repo/$file"
    trap - EXIT
    rm -f "$saved"
done
# The head's own image again, for anything after this runner.
if [ "$production" = yes ]; then (cd "$repo" && cargo build -p carrick-el1-image) > "$log_dir/restore.log" 2>&1 || true; fi
exit "$status"
