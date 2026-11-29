#!/usr/bin/env bash
# usage: scripts/ci/test-claim-table-mutants.sh [MUTANT...]
# The claim-table check's named mutants (#3288). Each one is applied alone to
# a detached worktree of HEAD, and `claim_table` lib tests must then fail.
# Prints one `KILLED <id>` or `SURVIVED <id>` line per mutant and exits 1 if
# any survived.
set -euo pipefail
all=(CT1 CT2 CT3 CT4 CT5 CT6 CT7 CT8 CT9)
if (($# == 0)); then set -- "${all[@]}"; fi
root=$(git rev-parse --show-toplevel)
scratch=$(mktemp -d)
tree=$scratch/tree
cleanup() {
  if [[ -d $tree ]]; then
    git -C "$root" worktree remove --force "$tree"
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
git -C "$root" worktree add --detach "$tree" HEAD >/dev/null
cd "$tree"
export CARGO_TARGET_DIR="${CLAIM_TABLE_MUTANT_TARGET:-$scratch/target}"

mutate() {
  python3 - "$1" <<'PY'
import sys
from pathlib import Path

name = sys.argv[1]
path = Path("crates/carrick-xtask/src/claim_table.rs")
text = path.read_text()

def replace(old, new):
    global text
    if text.count(old) != 1:
        raise SystemExit(f"{name}: expected one mutation site, found {text.count(old)}")
    text = text.replace(old, new)

if name == "CT1":    # every witness name greps
    replace("            Ok(_) => Ok(true),\n", "            Ok(_) | Err(_) => Ok(true),\n")
    replace("            Err(error) if error.status().and_then(|s| s.code()) == Some(1) => Ok(false),\n"
            "            Err(error) => Err(error.into()),\n", "")
elif name == "CT2":  # a run on another head passes
    replace("Some(sha) if sha != head_sha =>", "Some(sha) if sha.is_empty() && sha != head_sha =>")
elif name == "CT3":  # owed rows pass
    replace("if let Some(phrase) = patterns.owed.find(&prose) {", "if let Some(phrase) = patterns.owed.find(\"\") {")
elif name == "CT4":  # any mutant id passes
    replace("if named_script && !script_words.contains(id) {", "if named_script && id.is_empty() {")
elif name == "CT5":  # an old three-column table passes
    replace("        let missing = Column::ALL\n            .into_iter()\n            .filter(|&column| !has(column))\n            .collect();",
            "        let missing = Vec::new();")
elif name == "CT6":  # base runs are checked against the head
    replace("if !run.base && row_runs.insert(run.id) {", "if row_runs.insert(run.id) {")
elif name == "CT7":  # a backticked `|` splits the cell
    replace("            '|' if !code =>", "            '|' =>")
elif name == "CT8":  # an unknown run passes
    replace("None => findings.push(Finding::RunUnknown { line, run: run.id }),", "None => {}")
elif name == "CT9":  # a backticked commit SHA reads as a test name
    replace(" && !patterns.commit_sha.is_match(span)", "")
else:
    raise SystemExit(f"unknown mutant {name}")
path.write_text(text)
PY
}

survived=0
for id in "$@"; do
  git checkout -q -- crates/carrick-xtask/src/claim_table.rs
  mutate "$id"
  if cargo test -p carrick-xtask --lib claim_table >"$scratch/$id.log" 2>&1; then
    echo "SURVIVED $id"
    survived=1
  else
    echo "KILLED $id ($(grep -c '^test .* FAILED$' "$scratch/$id.log" || true) failing tests: $(grep '^test .* FAILED$' "$scratch/$id.log" | sed 's/^test \(.*\) \.\.\. FAILED$/\1/' | tr '\n' ' '))"
  fi
done
exit "$survived"
