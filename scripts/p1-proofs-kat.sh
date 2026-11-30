#!/bin/bash
# Known-answer runs (#3368 P1) for scripts/p1-guard.py and scripts/p1-inventory.py.
set -u
R=$(git rev-parse --show-toplevel)
D=${P1_KAT_DIR:-${TMPDIR:-/tmp}/p1-proofs-kat}
rm -rf "$D"; mkdir -p "$D"
cd "$R"
S="$D/summary"
# 1. Guard, unmutated: main vs this branch (new tests only) must PASS.
python3 scripts/p1-guard.py origin/main HEAD > "$D/guard-clean.log" 2>&1; echo "guard-clean $? (want 0)" >> "$S"
# 2. Guard, seeded: a continuation-line edit in a guarded body, an added
#    #[ignore] above another, and a third changed assert in the helper.
WT="$D-wt"
git worktree remove --force "$WT" 2>/dev/null; git worktree add -q --detach "$WT" HEAD
(
  cd "$WT"
  python3 - <<'EOF'
import re
p = "crates/carrick-el1-linux/src/native_process_runtime/host_test_support.rs"
s = open(p).read()
# (a) continuation line inside exec_entry_cancels_parked_anonymous_edit_without_effects
i = s.index("fn exec_entry_cancels_parked_anonymous_edit_without_effects")
j = s.index("assert", i)
k = s.index("\n", s.index("\n", j) + 1)  # the line after the assert's first line
s = s[:k] + "\n            // seeded continuation edit" + s[k:]
# (b) #[ignore] above refused_exec_preparation_is_cancelled_exactly_once
i = s.index("fn refused_exec_preparation_is_cancelled_exactly_once")
ls = s.rfind("\n", 0, i)
s = s[:ls] + "\n#[ignore = \"seeded\"]" + s[ls:]
# (c) three changed asserts in the helper
i = s.index("fn host_contended_service_park(")
for _ in range(3):
    i = s.index("assert!(", i + 1)
    s = s[:i] + "assert!(true || " + s[i + len("assert!("):]
open(p, "w").write(s)
EOF
  # A dangling commit object, built without running any commit (or hook).
  git add -u
  git -c user.name=kat -c user.email=kat@invalid commit-tree "$(git write-tree)" -p HEAD -m "kat: seeded guard mutants" > "$D/seeded.rev"
)
python3 scripts/p1-guard.py origin/main "$(cat "$D/seeded.rev")" > "$D/guard-seeded.log" 2>&1; rc=$?
echo "guard-seeded $rc (want 1)" >> "$S"
for want in "FAIL exec_entry_cancels_parked_anonymous_edit_without_effects" "FAIL refused_exec_preparation_is_cancelled_exactly_once" "FAIL host_contended_service_park"; do
  grep -q "$want" "$D/guard-seeded.log" && echo "  found: $want" >> "$S" || echo "  MISSING: $want" >> "$S"
done
# 3. Inventory, unmutated PASS; seeded new handback store FAIL naming it.
python3 scripts/p1-inventory.py --check scripts/p1-inventory.expected > "$D/inv-clean.log" 2>&1; echo "inventory-clean $? (want 0)" >> "$S"
(
  cd "$WT"
  python3 - <<'EOF'
p = "crates/carrick-sched-core/src/lib.rs"
s = open(p).read()
s += "\n#[allow(dead_code)]\nfn seeded_writer<C: Copy + Send + Sync + zerocopy::FromZeros>(rec: &ZoneRecord<C>) {\n    rec.handback\n        .store(0, Ordering::Release);\n}\n"
open(p, "w").write(s)
EOF
  python3 "$R/scripts/p1-inventory.py" --check "$R/scripts/p1-inventory.expected" > "$D/inv-seeded.log" 2>&1; echo "inventory-seeded $? (want 1)" >> "$S"
)
grep -q "NEW  handback_store.*seeded_writer" "$D/inv-seeded.log" && echo "  found: seeded_writer" >> "$S" || echo "  MISSING: seeded_writer" >> "$S"
git worktree remove --force "$WT"
cat "$S"
# Every step must give its wanted status, and every seeded case must be named.
if grep -q MISSING "$S" || grep -E '^[a-z-]+ [0-9]+ \(want [0-9]+\)$' "$S" | awk '{gsub(/\)/,"",$4); if ($2 != $4) bad=1} END {exit !bad}'; then
  echo "KAT FAIL"; exit 1
fi
echo "KAT PASS"
