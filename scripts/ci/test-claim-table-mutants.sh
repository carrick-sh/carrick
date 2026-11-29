#!/usr/bin/env bash
# usage: scripts/ci/test-claim-table-mutants.sh [MUTANT...]
# The claim-table check's named mutants (#3288). Each one is applied alone to
# a detached worktree of HEAD, and the `claim_table` lib tests must then fail
# on an assertion: a mutant that doesn't compile, or fails no named test, is
# an ERROR, not a kill. Prints one `KILLED`, `SURVIVED` or `ERROR` line per
# mutant and exits 1 unless every mutant was killed.
set -euo pipefail
all=(CT1 CT2 CT3 CT4 CT5 CT6 CT7 CT8 CT9 CT10 CT11 CT12 CT13 CT14 CT15 CT16 CT17 CT18 CT19 CT20 CT21 CT22 CT23 CT24 CT25 CT26 CT27 CT28)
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
    replace('let pattern = format!("fn[[:space:]]+{name}([^A-Za-z0-9_]|$)");',
            'if !name.is_empty() { return Ok(true); }\n        let pattern = format!("fn[[:space:]]+{name}([^A-Za-z0-9_]|$)");')
elif name == "CT2":  # a run on another head passes
    replace("Some(info) if info.head_sha != head_sha => {", "Some(info) if info.head_sha.is_empty() && info.head_sha != head_sha => {")
elif name == "CT3":  # gap phrases pass
    replace("if let Some(phrase) = patterns.owed.find(&prose) {", "if let Some(phrase) = patterns.owed.find(\"\") {")
elif name == "CT4":  # any mutant id passes
    replace("if named_script && !script_words.contains(id) {", "if named_script && id.is_empty() {")
elif name == "CT5":  # an old three-column table passes
    replace("        let missing = Column::ALL\n            .into_iter()\n            .filter(|&column| !has(column))\n            .collect();",
            "        let missing = Vec::new();")
elif name == "CT6":  # base runs are checked against the head
    replace("                            Some(_) if run.base => {}\n", "")
elif name == "CT7":  # a backticked `|` splits the cell
    replace("            '|' if !code => {", "            '|' => {")
elif name == "CT8":  # an unknown run passes
    replace("None => findings.push(Finding::RunUnknown { line, run: run.id }),", "None => {}")
elif name == "CT9":  # a leaf without an `_` (a commit SHA, `Forward`) is a test name
    replace('leaf_name: Regex::new(r"^[A-Za-z_][A-Za-z0-9]*_[A-Za-z0-9_]*$")?,', 'leaf_name: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$")?,')
elif name == "CT10": # evidence that cites nothing passes
    replace("if !blank(evidence) && !cites {", "if !blank(evidence) && cites && !cites {")
elif name == "CT11": # a name anywhere (a comment, a doc) is a witness
    replace('let pattern = format!("fn[[:space:]]+{name}([^A-Za-z0-9_]|$)");', 'let pattern = format!("{name}");')
    replace('["grep", "-q", "-E", "-e", &pattern, self.rev, "--", "*.rs"]', '["grep", "-q", "-E", "-e", &pattern, self.rev, "--"]')
elif name == "CT12": # a mutant script outside scripts/ is read
    replace('if !path.starts_with("scripts/") || path.contains("..") {', 'if path.contains("..") {')
elif name == "CT13": # an unfinished run passes
    replace("Some(info) if info.conclusion.is_none() => {", "Some(info) if info.conclusion.is_none() && info.head_sha.is_empty() => {")
elif name == "CT14": # a base run witnesses the head
    replace("!patterns.cited_runs(witness).iter().any(|run| !run.base)", "patterns.cited_runs(witness).is_empty()")
elif name == "CT15": # a fenced example is checked as a table
    replace("                (Some(_), _) => String::new(),\n", "                (Some(_), _) => line.to_owned(),\n")
elif name == "CT16": # a tree passes as the mutant script
    replace('Ok(kind) if kind.stdout.trim() == "blob" => {}', 'Ok(_) => {}')
    replace("            Ok(_) => return Ok(None),\n", "")
elif name == "CT17": # backticked code reads as a mutant id
    replace('mutant_id: Regex::new(r"^[A-Za-z][A-Za-z_.-]*[0-9][A-Za-z0-9_.-]*$")?,', 'mutant_id: Regex::new(r"^[A-Za-z][A-Za-z0-9_.-]*$")?,')
elif name == "CT18": # a duplicate column passes
    replace("            .filter(|&column| columns.iter().filter(|c| **c == Some(column)).count() > 1)\n", "            .filter(|_| false)\n")
elif name == "CT19": # an HTML comment's table is checked
    replace("    without_comments(body)\n        .lines()", "    body.to_owned()\n        .lines()")
elif name == "CT20": # the template's commented `Mutant script:` line is read
    replace("captures_iter(&rendered)", "captures_iter(body)")
elif name == "CT21": # an infrastructure error fails the warn-only step
    replace("        Err(error) if !enforced => {", "        Err(error) if !enforced && enforced => {")
elif name == "CT22": # a helper beside a resolved test is reported
    replace(".filter(|(_, path)| *path || !resolved_fn)", ".filter(|_| true)")
elif name == "CT23": # a path span beside a resolved test is dropped
    replace(".filter(|(_, path)| *path || !resolved_fn)", ".filter(|_| !resolved_fn)")
elif name == "CT24": # a digitless word is never a mutant id
    replace("                if ids.is_empty() && !named_word {", "                if ids.is_empty() {")
elif name == "CT25": # any mutant script path is read and echoed whole
    replace('.all(|byte| byte.is_ascii_alphanumeric() || b"_./-".contains(&byte))', '.all(|_| true)')
elif name == "CT26": # a finding is printed raw
    replace("let finding_text = report_text(finding);", "let finding_text = finding.to_string();")
elif name == "CT27": # a `%` is printed unescaped
    replace("'%' => out.push_str(\"%25\"),", "'%' => out.push('%'),")
elif name == "CT28": # the warn-only error line is printed raw
    replace("                report_text(&error)\n", "                error\n")
else:
    raise SystemExit(f"unknown mutant {name}")
path.write_text(text)
PY
}

status=0
for id in "$@"; do
  git checkout -q -- crates/carrick-xtask/src/claim_table.rs
  mutate "$id"
  log=$scratch/$id.log
  if cargo test -p carrick-xtask --lib claim_table >"$log" 2>&1; then
    echo "SURVIVED $id"
    status=1
    continue
  fi
  failed=$(sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$log" | tr '\n' ' ')
  if [[ -z $failed ]]; then
    echo "ERROR $id (no named test failed; the mutant did not build or the run broke):"
    tail -n 20 "$log"
    status=1
  else
    echo "KILLED $id ($failed)"
  fi
done
exit "$status"
