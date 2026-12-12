#!/usr/bin/env bash
# Mutants for #3920 (PR #3923): each deletes one site of the VEX leaf's
# MXCSR swap or the reused info factory, runs the witnesses, and restores.
# Usage: scripts/mutants/3920-vex-leaf.sh [mutant...]; prints KILLED/SURVIVED.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
F=crates/carrick-softcpu-x86/src/avx.rs
orig=$(mktemp)
cp "$F" "$orig"
trap 'cp "$orig" "$F"; rm -f "$orig"' EXIT
mutate() {
    python3 -I - "$F" "$1" <<'PY'
import sys
path, which = sys.argv[1], sys.argv[2]
s = open(path).read()
def drop(anchor, nth):
    global s
    idx = -1
    for _ in range(nth):
        idx = s.index(anchor, idx + 1)
    start = s.rindex("emit(", 0, idx)
    end = s.index("))?;", idx) + 4
    s = s[:start] + s[end:]
if which == "M-load":
    drop("slot(offset_of!(Run, working) + MXCSR_OFFSET)", 1)
elif which == "M-status":
    drop("slot(offset_of!(Run, working) + MXCSR_OFFSET)", 2)
elif which == "M-host":
    drop("slot(offset_of!(Run, host) + MXCSR_OFFSET)", 2)
elif which == "M-factory":
    s = s.replace("INFO_FACTORY.with_borrow_mut(|factory| {", "(|factory: &mut InstructionInfoFactory| {", 1)
    s = s.replace("        (write, written)\n    });", "        (write, written)\n    })(&mut InstructionInfoFactory::new());", 1)
elif which == "M-fxsave":
    s = s.replace("    if legacy {\n        emit(Instruction::with1(\n            Code::Fxsave64_m512byte,\n            slot(offset_of!(Run, host)),", "    if true {\n        emit(Instruction::with1(\n            Code::Fxsave64_m512byte,\n            slot(offset_of!(Run, host)),", 1)
elif which == "M-zmm":
    s = s.replace("r.is_xmm() || r.is_ymm() || r.is_zmm()", "r.is_xmm() || r.is_ymm()", 1)
elif which == "M-implicit":
    s = s.replace("vector(used.register())\n", "false && vector(used.register())\n", 1)
elif which == "M-writeback-all-skipped":
    s = s.replace("if vec_written & (1 << i) == 0 {", "if true {", 1)
else:
    raise SystemExit(f"unknown mutant {which}")
open(path, "w").write(s)
PY
}
status=0
for m in "${@:-M-load M-status M-host M-factory M-fxsave M-zmm M-implicit M-writeback-all-skipped}"; do
  for one in $m; do
    cp "$orig" "$F"
    mutate "$one" || { echo "$one: MUTATION FAILED"; status=1; continue; }
    log=/var/tmp/gates/mutant-$one.log
    if [ "$one" = M-fxsave ] || [ "$one" = M-host ]; then
        cargo test -q -p carrick-softcpu-x86 --lib vex_leaf_ > "$log" 2>&1
    else
        cargo test -q -p carrick-softcpu-x86 --test softcpu_v3 > "$log" 2>&1 &&
            cargo test -q -p carrick-softcpu-x86 --test softcpu_level0 avx_ >> "$log" 2>&1
    fi
    rc=$?
    if [ $rc -ne 0 ]; then echo "$one: KILLED (exit $rc) $(grep -m1 -E 'panicked at' -A1 "$log" | tail -1)"; else echo "$one: SURVIVED"; status=1; fi
  done
done
exit $status
