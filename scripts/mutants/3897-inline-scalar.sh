#!/usr/bin/env bash
# Mutants of #3897's inline scalar admission in the soft A64 translator,
# each killed by the production soft-run witness
# `soft_run_go_shaped_frames_run_inline_without_memory_exits` (carrick-cli
# a64_soft_run). The witness boots the production EL1 image on the soft
# CPU, so this runs on Linux arm64 after `just test-soft-a64-runtime` built
# that image (the soft-a64-dispatch workflow's `mutants` step).
#
#   M1: register offsets stay on the handler     -> too many memory exits
#   M2: pre/post-index writeback stays on handler -> too many memory exits
#   M3: unscaled offsets stay on the handler       -> too many memory exits
#   M4: sign-extending loads stay on the handler   -> too many memory exits
#   M5: an SXTW register offset extends as UXTW    -> the access misses its
#       page (or reads the wrong bytes) on every call
#   M6: a scalar's writeback is dropped            -> wrong value or exit
#   M7: main's admission (M1-M4 together)         -> the empty Go main's
#       memory exits exceed one per 15 retired instructions
#       (`soft_run_empty_go_main_ends_at_its_thread_refusal_at_a_bounded_cost`)
#
# A mutant counts as killed only when the witness's test result reads
# FAILED; a build error is reported NOT RUN and fails the runner.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi
LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/3897-inline-scalar}"
mkdir -p "$LOG_DIR"
file=crates/carrick-softcpu-aarch64/src/translate.rs
trap 'git checkout HEAD -- "$file"' EXIT

elf=$(find target -path '*el1-target/aarch64-unknown-none-softfloat/el1-image/carrick-el1' -type f -print -quit)
[ -n "$elf" ] || { echo "production EL1 ELF not built (run just test-soft-a64-runtime first)" >&2; exit 1; }
export CARRICK_A64_ELF="$PWD/$elf"
test_name=soft_run_go_shaped_frames_run_inline_without_memory_exits
go_test=soft_run_empty_go_main_ends_at_its_thread_refusal_at_a_bounded_cost

witness() {
    cargo test -p carrick-cli --no-default-features --features syscall-shim,platform-linux \
        --test a64_soft_run -- --exact "${1:-$test_name}"
}

replace() {
    python3 - "$file" "$1" "$2" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, f"pattern must match once: {old!r}"
open(path, "w").write(text.replace(old, new))
PY
}

for t in "$test_name" "$go_test"; do
    log="$LOG_DIR/baseline-$t.log"
    witness "$t" > "$log" 2>&1 || { echo "BASELINE-FAILED $t (log: $log)" >&2; cat "$log" >&2; exit 1; }
    grep -F -q "test result: ok. 1 passed" "$log" || { echo "BASELINE-RAN-NOTHING $t (log: $log)" >&2; exit 1; }
    echo "PASS baseline $t"
done

run_mutant() {
    local name="$1" log="$LOG_DIR/$1.log" rc=0
    shift
    while [ "$#" -ge 2 ]; do
        replace "$1" "$2"
        shift 2
    done
    witness "${MUTANT_TEST:-$test_name}" > "$log" 2>&1 || rc=$?
    git checkout HEAD -- "$file"
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q "test result: FAILED" "$log"; then
        echo "NOT RUN $name (exit $rc, no test result; log: $log)" >&2
        tail -30 "$log" >&2
        exit 1
    fi
    echo "KILLED $name (exit $rc): $(grep -m1 -E 'memory exits|wrong value|panicked' "$log" | cut -c1-240)"
}

run_mutant M1 \
    'MemoryAddress::Register { .. } => Some(InlineMemory::Scalar(op)),' \
    'MemoryAddress::Register { .. } => None,'
run_mutant M2 \
    'index: MemoryIndex::Pre | MemoryIndex::Post,
                ..
            } if gpr_number(base).is_none() || gpr_number(base) != gpr_number(rt) => {' \
    'index: MemoryIndex::Pre | MemoryIndex::Post,
                ..
            } if false && (gpr_number(base).is_none() || gpr_number(base) != gpr_number(rt)) => {'
run_mutant M3 \
    'index: MemoryIndex::Offset,
                ..
            } => Some(InlineMemory::Scalar(op)),' \
    'index: MemoryIndex::Offset,
                unscaled: false,
                ..
            } => Some(InlineMemory::Scalar(op)),'
run_mutant M4 \
    'MemoryOperation::Load | MemoryOperation::Store | MemoryOperation::LoadSigned,' \
    'MemoryOperation::Load | MemoryOperation::Store,'
run_mutant M5 \
    'Extend::Sxtw => 0b110,' \
    'Extend::Sxtw => 0b010,'
run_mutant M6 \
    'MemoryIndex::Pre => (delta, Some(delta)),
                            MemoryIndex::Post => (0, Some(delta)),' \
    'MemoryIndex::Pre => (delta, None),
                            MemoryIndex::Post => (0, None),'
MUTANT_TEST="$go_test" run_mutant M7 \
    'MemoryAddress::Register { .. } => Some(InlineMemory::Scalar(op)),' \
    'MemoryAddress::Register { .. } => None,' \
    'index: MemoryIndex::Pre | MemoryIndex::Post,
                ..
            } if gpr_number(base).is_none() || gpr_number(base) != gpr_number(rt) => {' \
    'index: MemoryIndex::Pre | MemoryIndex::Post,
                ..
            } if false && (gpr_number(base).is_none() || gpr_number(base) != gpr_number(rt)) => {' \
    'index: MemoryIndex::Offset,
                ..
            } => Some(InlineMemory::Scalar(op)),' \
    'index: MemoryIndex::Offset,
                unscaled: false,
                ..
            } => Some(InlineMemory::Scalar(op)),' \
    'MemoryOperation::Load | MemoryOperation::Store | MemoryOperation::LoadSigned,' \
    'MemoryOperation::Load | MemoryOperation::Store,'
echo "all mutants killed"
