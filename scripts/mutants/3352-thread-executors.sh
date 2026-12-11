#!/usr/bin/env bash
# Mutants of #3352's thread-executor capability, each with the witness that
# must kill it. M1, M3 and M4 run on any Linux host, in this checkout (each
# file is restored afterwards). M2's witnesses boot the production EL1 image
# on the soft CPU, so they run only on Linux arm64 with CARRICK_A64_ELF set
# (the soft-a64-dispatch workflow's host); elsewhere `--patch M2` prints its
# diff, to push as a never-merged branch and dispatch.
#
#   M1: serve_clone ignores the capability (accepts the thread)
#       -> carrick-el1-linux lifecycle::tests::clone_on_a_root_only_carrier_...
#          and carrick-personality-linux x86_wave2 x5_clone_on_a_root_only_...
#   M2: the soft carrier publishes RootOnly again (#3901 made it Siblings)
#       -> soft_seats soft_carrier_boot_stamps_one_sibling_capability_record
#          and carrick-cli a64_soft_run soft_run_two_threads_futex_ping_pong
#   M3: a fork child's page forgets its parent's executors
#       -> carrick-kernel fork_child_page_inherits_the_parents_thread_executors
#   M4: carrier publication never stamps the page
#       -> carrick-kernel publication_stamps_the_carriers_thread_executors_on_the_page
#
# A mutant counts as killed only when a test result reads FAILED; a build
# error is reported NOT RUN.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
lifecycle=crates/carrick-personality-linux/src/lifecycle.rs
facade=crates/carrick-softcpu-aarch64-host/src/facade.rs
control=crates/carrick-kernel/src/kernel/objects/thread_control.rs
carrier=crates/carrick-kernel/src/dispatch/carrier_lifecycle.rs

# Portable in-place edit (GNU and BSD alike). The pattern is literal and
# must match exactly once.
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
    M2) echo "$facade" ;;
    M3) echo "$control" ;;
    M4) echo "$carrier" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
}

mutate() {
    case $1 in
    M1) replace 'if page.thread_executors() == ThreadExecutors::RootOnly {' \
        'if false && page.thread_executors() == ThreadExecutors::RootOnly {' "$2/$lifecycle" ;;
    M2) replace 'executors: carrick_guest_arch::carrier_capabilities::ThreadExecutors::Siblings,' \
        'executors: carrick_guest_arch::carrier_capabilities::ThreadExecutors::RootOnly,' "$2/$facade" ;;
    M3) replace '        child.publish_thread_executors(self.thread_executors());
' '' "$2/$control" ;;
    M4) replace '            lifecycle.publish_thread_executors(self.executors);
' '' "$2/$carrier" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
}

# One command per witness; every one must report FAILED for a kill.
witnesses() {
    case $1 in
    M1) echo "cargo test -p carrick-el1-linux --lib lifecycle::tests::clone_on_a_root_only_carrier_returns_counted_eagain_before_any_effect"
        echo "cargo test -p carrick-personality-linux --test x86_wave2 x5_clone_on_a_root_only_carrier_is_eagain" ;;
    M2) echo "cargo test -p carrick-softcpu-aarch64-host --test soft_seats -- --exact soft_carrier_boot_stamps_one_sibling_capability_record"
        echo "cargo test -p carrick-cli --no-default-features --features syscall-shim,platform-linux --test a64_soft_run -- --exact soft_run_two_threads_futex_ping_pong" ;;
    M3) echo "cargo test -p carrick-kernel --lib fork_child_page_inherits_the_parents_thread_executors" ;;
    M4) echo "cargo test -p carrick-kernel --lib publication_stamps_the_carriers_thread_executors_on_the_page" ;;
    esac
}

if [ "${1:-}" = "--patch" ]; then
    file=$(file_of "$2")
    saved=$(mktemp)
    cp "$repo/$file" "$saved"
    mutate "$2" "$repo"
    git -C "$repo" diff -- "$file" || true
    cp "$saved" "$repo/$file"
    rm -f "$saved"
    exit 0
fi

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M3 M4); fi
for m in "${mutants[@]}"; do
    if [ "$m" = M2 ] && { [ "$(uname -s)/$(uname -m)" != "Linux/aarch64" ] || [ -z "${CARRICK_A64_ELF:-}" ]; }; then
        echo "M2 NOT RUN: needs Linux arm64 and CARRICK_A64_ELF; use --patch M2"
        status=1
        continue
    fi
    file=$(file_of "$m")
    saved=$(mktemp)
    cp "$repo/$file" "$saved"
    mutate "$m" "$repo"
    while read -r command; do
        log=$(mktemp)
        if (cd "$repo" && $command) > "$log" 2>&1; then
            echo "$m SURVIVED: $command (see $log)"
            status=1
        elif grep -q '^test result: FAILED' "$log"; then
            echo "$m killed: $command"
        else
            echo "$m NOT RUN: no failing test result: $command (see $log)"
            status=1
        fi
    done < <(witnesses "$m")
    cp "$saved" "$repo/$file"
    rm -f "$saved"
done
exit "$status"
