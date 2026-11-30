#!/usr/bin/env bash
# #3433: exercise both sides of the production exec-closing checkpoint.
# Run from an idle checkout. Restore service.rs after each mutation.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
file=crates/carrick-el1-linux/src/native_process_runtime/service.rs
git diff --quiet HEAD -- "$file" || {
    echo "Commit or restore local changes to $file before running mutants" >&2
    exit 2
}
logs=$(mktemp -d "${TMPDIR:-/var/tmp}/carrick-3433-mutants.XXXXXXXX")
echo "Logs: $logs"
cp "$file" "$logs/original.rs"
trap 'cp "$logs/original.rs" "$file"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

loser=concurrent_native_exec_loser_is_killed_without_a_run_failure
stale=concurrent_native_exec_with_mismatched_control_fails_run
for witness in "$loser" "$stale"; do
    just test-el1-native --only "$witness" >"$logs/base-$witness.log" 2>&1
    grep -q '2 passed; 0 failed' "$logs/base-$witness.log"
done
echo "base PASS: both witnesses on ARM and x86"

mutant() {
    local name=$1 from=$2 to=$3 witness=$4 expected=$5
    local log="$logs/$name.log" rc=0
    python3 - "$file" "$from" "$to" <<'PY'
from pathlib import Path
import sys

name, old, new = sys.argv[1:]
path = Path(name)
source = path.read_text()
assert source.count(old) == 1, old
path.write_text(source.replace(old, new))
PY
    just test-el1-native --only "$witness" >"$log" 2>&1 || rc=$?
    cp "$logs/original.rs" "$file"

    if [[ $rc == 1 ]] && grep -q '0 passed; 2 failed' "$log" &&
        [[ $(grep -Fc "$expected" "$log") == 2 ]]; then
        echo "mutant $name KILLED on ARM and x86: $expected"
    else
        echo "mutant $name SURVIVED-or-INVALID (exit $rc): $log" >&2
        return 1
    fi
}

mutant OtherMemberAsStale     'ExecClosingOwner::OtherMember => return None,'     'ExecClosingOwner::OtherMember => return Some(Err(NativeProcessError::Stale)),'     "$loser" 'losing exec checkpoint must retire quietly: NativeRunFailureCause { reason: NativeStale'
mutant StaleAsOtherMember     'ExecClosingOwner::Stale => return Some(Err(NativeProcessError::Stale)),'     'ExecClosingOwner::Stale => return None,'     "$stale" 'mismatched exec caller control must fail the run with NativeStale'
echo "MUTANTS PASS"
