#!/usr/bin/env bash
# #3336 mutants of the one-copy EL1 process entry (with_process_entry behind
# with_admitted_process, crates/carrick-el1-linux/src/aarch64_process.rs).
# Each mutant is applied in place in this checkout, which reuses its build,
# and the file is restored on exit.
#   PE2: the shim runs the callback but drops its result and answers
#        Invalid: the aarch64_process_tests callers must fail. (A mutant
#        that skips the callback lets the compiler drop the dispatch code,
#        and the nested image's build then fails on missing retained
#        frames before any test runs, so it can't be classified.)
#   PE3: the boundary is inlined into the shim (inline(always) for
#        inline(never)): the nested image's frame-budget check must refuse
#        it with "missing retained EL1 frame
#        ::aarch64_process::with_process_entry::", or the claim that the
#        frame budget still charges the retained boundary is reported
#        SURVIVED.
#   FB1: the frame budget charges the boundary without its adapter closure
#        (the pre-review's gap): process_entry_chains_charge_the_admitted_
#        dispatch_adapter must fail.
#   FB2: the adapter term is optional again (`maximum` for `required`), so a
#        renamed closure symbol would charge zero: a_missing_admitted_
#        dispatch_adapter_fails_closed must fail.
#   FB3: the `service` term stops charging the process entry:
#        process_entry_chains_charge_the_admitted_dispatch_adapter must fail
#        on the native service continuation and backing reply chains.
# A test mutant counts as killed only when a test reads FAILED; a build
# error is reported NOT RUN.
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
file=$repo/crates/carrick-el1-linux/src/aarch64_process.rs
budget=$repo/crates/carrick-el1-image/frame_budget.rs
out=${MUTANT_OUT:-$repo/target/mutants-3336}
mkdir -p "$out"
trap 'git -C "$repo" checkout -- "$file" "$budget"' EXIT

# Portable in-place edit; the pattern is literal.
replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "${3:-$file}"
}

mutate() {
    case $1 in
    PE2) replace 'result.ok_or(NativeProcessError::Invalid)' \
        'result.filter(|_| false).ok_or(NativeProcessError::Invalid)' ;;
    PE3) replace '// The frame budget charges this boundary as its own retained frame.
#[inline(never)]
fn with_process_entry' '// The frame budget charges this boundary as its own retained frame.
#[inline(always)]
fn with_process_entry' ;;
    FB1) replace '            + self.required("::aarch64_process::with_admitted_process::_$u7b$$u7b$closure")?)' \
        '            + 0)' "$budget" ;;
    FB2) replace '            + self.required("::aarch64_process::with_admitted_process::_$u7b$$u7b$closure")?)' \
        '            + self.maximum("::aarch64_process::with_admitted_process::_$u7b$$u7b$closure"))' "$budget" ;;
    FB3) replace '        let service = (entry
            + self.required("::dispatch::arm_native_service_exit::")?
            + self.process_entry()?
' '        let service = (entry
            + self.required("::dispatch::arm_native_service_exit::")?
' "$budget" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$file" "$budget"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(PE2 PE3 FB1 FB2 FB3); fi
for m in "${mutants[@]}"; do
    git -C "$repo" checkout -- "$file" "$budget"
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    if [ "$m" = PE3 ]; then
        (cd "$repo" && touch crates/carrick-el1-image/build.rs &&
            cargo build --locked -p carrick-el1-image) > "$log" 2>&1
        rc=$?
        if [ $rc != 0 ] && grep -qF 'missing retained EL1 frame ::aarch64_process::with_process_entry::' "$log"; then
            echo "$m KILLED (frame budget refused the image, rc=$rc)"
        elif [ $rc != 0 ]; then
            echo "$m NOT RUN (build failed for another reason, rc=$rc)"; status=1
        else
            echo "$m SURVIVED"; status=1
        fi
        continue
    fi
    if [ "$m" = FB1 ] || [ "$m" = FB3 ]; then
        (cd "$repo" && cargo test --locked -p carrick-el1-image --lib process_entry_chains_charge_the_admitted_dispatch_adapter) > "$log" 2>&1
    elif [ "$m" = FB2 ]; then
        (cd "$repo" && cargo test --locked -p carrick-el1-image --lib a_missing_admitted_dispatch_adapter_fails_closed) > "$log" 2>&1
    else
        (cd "$repo" && cargo test --locked -p carrick-el1-linux --lib aarch64_process_tests -- --test-threads 1) > "$log" 2>&1
    fi
    rc=$?
    # A failed test may be followed by a carrick fatal that aborts the
    # binary before its summary, so a named FAILED test is a kill too.
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
