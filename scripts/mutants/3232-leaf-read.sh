#!/usr/bin/env bash
# #3232 mutants of the core read's refusal of a staged relink leaf under
# capture's exclusion. Each mutant is applied
# in place in this checkout, which reuses its build, and the files are
# restored on exit.
#   CR1: the aarch64 core read ignores a staged leaf and trusts its retained
#        output: core_read_refuses_a_staged_relink_leaf_under_capture_exclusion
#        must fail.
#   CR2: the neutral policy reads a staged leaf as no output (a hole, or the
#        zero page): a_staged_leaf_under_exclusion_is_an_invariant_violation
#        must fail.
#   CR3: the neutral policy refuses a staged leaf with the wrong error (an
#        ordinary OutOfBounds, which a resume-PC probe treats as unreadable):
#        a_staged_leaf_under_exclusion_is_an_invariant_violation must fail.
#   CR4: the resume-PC probe reads a staged-leaf refusal as an unreadable
#        PC and passes the PC through:
#        guest_visible_resume_pc_returns_a_staged_leaf_refusal must fail.
#   CR5: capture's failure drops the refusal's reason:
#        a_staged_leaf_refusal_fails_the_capture_and_never_waits and
#        capture_core_fails_on_a_staged_leaf_and_never_waits must each fail.
# A test mutant counts as killed only when a test reads FAILED; a build
# error is reported NOT RUN.
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
engine=$repo/crates/carrick-aarch64/src/engine.rs
policy=$repo/crates/carrick-hal/src/core_read.rs
terminal=$repo/crates/carrick-runtime/src/vcpu_loop/terminal.rs
crash=$repo/crates/carrick-runtime/src/vcpu_loop/crash.rs
out=${MUTANT_OUT:-$repo/target/mutants-3232}
mkdir -p "$out"
# The mutants restore these files with `git checkout`, so refuse to start
# over uncommitted edits there rather than discard them.
# Staged or unstaged, any difference from HEAD in them refuses.
if [ -n "$(git -C "$repo" status --porcelain -- "$engine" "$policy" "$terminal" "$crash")" ]; then
    echo "refusing: uncommitted edits in a mutated file; commit them first" >&2
    exit 2
fi
restore() { git -C "$repo" checkout HEAD -- "$engine" "$policy" "$terminal" "$crash"; }
trap restore EXIT

# Portable in-place edit; the pattern is literal.
replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    CR1) replace 'Some(LeafRead::InFlight) => return Ok(LeafRead::InFlight),' \
        'Some(LeafRead::InFlight) => manager_retained(self, va),' "$engine"
        replace '        // Boot identity windows need no stage-1 translation at all.' \
        '        fn manager_retained<V: Aarch64Vmm>(engine: &Aarch64EngineCore<V>, va: u64) -> Option<u64> {
            engine.page_tables.with_manager(|manager| manager.translate_retained_output(va)).flatten()
        }
        // Boot identity windows need no stage-1 translation at all.' "$engine" ;;
    CR2) replace 'LeafRead::InFlight => return Err(CoreReadError::StagedUnderExclusion { va }),' \
        'LeafRead::InFlight => None,' "$policy" ;;
    CR3) replace 'LeafRead::InFlight => return Err(CoreReadError::StagedUnderExclusion { va }),' \
        'LeafRead::InFlight => return Err(CoreReadError::Memory(unbacked)),' "$policy" ;;
    CR4) replace 'Err(carrick_hal::core_read::CoreReadError::Memory(_)) => return Ok(resume_pc),' \
        'Err(
            carrick_hal::core_read::CoreReadError::Memory(_)
            | carrick_hal::core_read::CoreReadError::StagedUnderExclusion { .. },
        ) => return Ok(resume_pc),' "$terminal" ;;
    CR5) replace '                    "{}: {error}",
                    what()' '                    "{}: core read refused",
                    what()' "$crash" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$engine" "$policy" "$terminal" "$crash"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(CR1 CR2 CR3 CR4 CR5); fi
for m in "${mutants[@]}"; do
    restore
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    case $m in
    CR1) (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib core_read_refuses_a_staged_relink_leaf_under_capture_exclusion) > "$log" 2>&1 ;;
    CR2 | CR3) (cd "$repo" && cargo test --locked -p carrick-hal --lib a_staged_leaf_under_exclusion_is_an_invariant_violation) > "$log" 2>&1 ;;
    CR4 | CR5) (cd "$repo" && cargo test --locked -p carrick-runtime --no-default-features --features syscall-shim,platform-linux --lib -- guest_visible_resume_pc_returns_a_staged_leaf_refusal staged_leaf) > "$log" 2>&1 ;;
    esac
    rc=$?
    # CR5 names two witnesses, and each must fail on its own.
    if [ "$m" = CR5 ] && ! { grep -q 'a_staged_leaf_refusal_fails_the_capture_and_never_waits \.\.\. FAILED$' "$log" &&
        grep -q 'capture_core_fails_on_a_staged_leaf_and_never_waits \.\.\. FAILED$' "$log"; }; then
        echo "$m SURVIVED (a named witness passed)"; status=1
    elif grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
