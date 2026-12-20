#!/usr/bin/env bash
# usage: scripts/ci/test-receipt-gate-mutants.sh MAIN_XTASK HEAD_XTASK
# Run on a committed head. Use the replay runner's release binaries.
set -euo pipefail
main_xtask=$(realpath "${1:?main release xtask}")
head_xtask=$(realpath "${2:?head release xtask}")
[[ -x $main_xtask && -x $head_xtask ]]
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
git -C "$root" worktree add --detach "$tree" HEAD
cd "$tree"
export CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR="$scratch/target"
export REPLAY_MUTANT_MAIN_XTASK="$main_xtask"

mutate() {
  python3 - "$1" "$scratch" <<'PY'
import sys
from pathlib import Path

name, scratch = sys.argv[1:]
source = Path("crates/carrick-xtask/src/ci_receipt.rs")
workflow = Path(".github/workflows/kernel-runtime.yml")

def replace(text, old, new, count=1):
    actual = text.count(old)
    if actual != count:
        raise SystemExit(f"{name}: expected {count} mutation sites, found {actual}")
    return text.replace(old, new)

if name.startswith("W"):
    text = workflow.read_text()
    if name == "W1":
        # Keep the head selector, then run main's pre-carry gate as in the audit.
        old = "          carry=()\n          gate_help="
        new = '          cp -- "$REPLAY_MUTANT_MAIN_XTASK" target/release/carrick-xtask\n' + old
        text = replace(text, old, new, 2)
    elif name == "W2":
        text = replace(text, " && status == 0", "", 2)
    elif name == "W3":
        text = replace(text, "judged=(--require-gate-record)", "judged=()", 2)
    Path(scratch, "workflow.yml").write_text(text)
else:
    text = source.read_text()
    if name == "M-U1":
        text = replace(text, 'if let Some(bin) = key.strip_prefix("unfinished:") {\n'
                       '        return !candidate\n            .steps\n            .iter()\n'
                       '            .any(|step| step.unfinished_binaries.iter().any(|b| b == bin))\n'
                       '            && candidate\n                .steps\n                .iter()\n'
                       '                .any(|step| step.finished_binaries.iter().any(|b| b == bin));',
                       'if key.starts_with("unfinished:") {\n        return true;')
    elif name == "M-U2":
        start = text.index('    matches!(key, "dirty-checkout" | "binary-changed")',
                           text.index("pub fn positively_resolved"))
        end = text.index("\n}", start)
        text = text[:start] + "    true" + text[end:]
    elif name == "M-U3":
        text = replace(text, "\n                || prior.receipt != base_receipt", "")
    elif name == "P1-B":
        old = """            deferred.join(", "),
        ));
    }"""
        new = """            deferred.join(", "),
        ));
        for (base, keys) in by_base {
            for key in keys {
                verdict.carry(key, base);
            }
        }
        return verdict;
    }"""
        text = replace(text, old, new)
    source.write_text(text)
PY
}

failures=0
check() {
  local name=$1 expected=$2 log="$scratch/$1.log"
  shift 2
  local status=0
  "$@" > "$log" 2>&1 || status=$?
  if ((status != 0)) && rg -F -- "$expected" "$log"; then
    echo "MUTANT $name killed"
  else
    cat "$log"
    echo "MUTANT $name SURVIVED"
    ((failures += 1))
  fi
}

rust_test() {
  # These assertion witnesses have no performance budget. Avoid optimizing
  # each rebuilt xtask.
  cargo --config profile.dev.package.carrick-xtask.opt-level=0 \
    test -p carrick-xtask --test ci_receipt "$1" -- --exact
}

for name in M-U1 M-U2 M-U3 P1-B; do
  case $name in
    M-U1) witness=an_unfinished_binary_requires_a_matching_finish
          expected="an unrelated binary finish resolved the carried key" ;;
    M-U2) witness=only_known_receipt_properties_resolve_by_absence
          expected="future:unknown must not resolve by absence" ;;
    M-U3) witness=serial_host::parent_receipt_is_used_and_missing_parent_is_visible_without_ancestor_fallback
          expected="mismatched --prior-record was accepted" ;;
    P1-B) witness=accepted_failures_apply_first_and_an_unreadable_or_wide_prior_stays_carried
          expected="first gate resolves four bases" ;;
  esac
  rust_test "$witness"
  mutate "$name"
  check "$name" "$expected" rust_test "$witness"
  git restore -- crates/carrick-xtask/src/ci_receipt.rs
done

replay() {
  scripts/ci/test-receipt-gate-replay.sh "$main_xtask" "$head_xtask" "$scratch/replay"
}

REPLAY_WORKFLOW=.github/workflows/kernel-runtime.yml \
  REPLAY_LEGS="kvm-carry-1 kvm-carry-2 kvm-red-landing kvm-bootstrap" replay
for name in W1 W2 W3; do
  case $name in
    W1) leg=kvm-carry-2; expected="record origin none, expected gate" ;;
    W2) leg=kvm-red-landing; expected="record origin predates, expected none" ;;
    W3) leg=kvm-bootstrap; expected="selector exit 0, expected 1" ;;
  esac
  mutate "$name"
  REPLAY_WORKFLOW="$scratch/workflow.yml" REPLAY_LEGS="$leg" check "$name" "$expected" replay
done
((failures == 0))
