#!/usr/bin/env bash
# #3232 mutants of the staged-leaf readers: the core read's refusal of a
# staged relink leaf under capture's exclusion, and the aarch64 copyout
# preflight that leaves a staged leaf to the editor. Each mutant is applied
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
#   CP1: the copyout preflight decodes a staged leaf's word as settled:
#        relink_staged_copyout_leaves_validation_to_the_editor must fail.
# A test mutant counts as killed only when a test reads FAILED; a build
# error is reported NOT RUN.
set -uo pipefail
repo=$(git rev-parse --show-toplevel)
engine=$repo/crates/carrick-aarch64/src/engine.rs
policy=$repo/crates/carrick-hal/src/core_read.rs
out=${MUTANT_OUT:-$repo/target/mutants-3232}
mkdir -p "$out"
trap 'git -C "$repo" checkout -- "$engine" "$policy"' EXIT

# Portable in-place edit; the pattern is literal.
replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    CR1) replace 'Some(LeafRead::InFlight(release)) => return Ok(LeafRead::InFlight(release)),' \
        'Some(LeafRead::InFlight(_)) => manager_retained(self, va),' "$engine"
        replace '        // Boot identity windows need no stage-1 translation at all.' \
        '        fn manager_retained<V: Aarch64Vmm>(engine: &Aarch64EngineCore<V>, va: u64) -> Option<u64> {
            engine.page_tables.with_manager(|manager| manager.translate_retained_output(va)).flatten()
        }
        // Boot identity windows need no stage-1 translation at all.' "$engine" ;;
    CR2) replace 'LeafRead::InFlight(_) => return Err(CoreReadError::StagedUnderExclusion { va }),' \
        'LeafRead::InFlight(_) => None,' "$policy" ;;
    CR3) replace 'LeafRead::InFlight(_) => return Err(CoreReadError::StagedUnderExclusion { va }),' \
        'LeafRead::InFlight(_) => return Err(CoreReadError::Memory(unbacked)),' "$policy" ;;
    CP1) replace '        LeafRead::InFlight(_) => return true,
    };' '        LeafRead::InFlight(_) => ::carrick_mmu_core::aarch64::StableLeaf::read(word & !(1 << 60)).settled_in_test(),
    };' "$engine" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$engine" "$policy"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(CR1 CR2 CR3 CP1); fi
for m in "${mutants[@]}"; do
    git -C "$repo" checkout -- "$engine" "$policy"
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    case $m in
    CR1) (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib core_read_refuses_a_staged_relink_leaf_under_capture_exclusion) > "$log" 2>&1 ;;
    CR2 | CR3) (cd "$repo" && cargo test --locked -p carrick-hal --lib a_staged_leaf_under_exclusion_is_an_invariant_violation) > "$log" 2>&1 ;;
    CP1) (cd "$repo" && cargo test --locked -p carrick-aarch64 --lib relink_staged_copyout_leaves_validation_to_the_editor) > "$log" 2>&1 ;;
    esac
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
