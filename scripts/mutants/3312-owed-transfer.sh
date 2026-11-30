#!/usr/bin/env bash
# #3312: every change to owed-return transfer selection must fail the witness.
set -euo pipefail

checkout=$(git rev-parse --show-toplevel)
logs=${MUTANT_LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
logs=$(cd "$logs" && pwd)
echo "test logs: $logs"

scratch=$(mktemp -d)
tree=$scratch/tree
cleanup() {
    git -C "$checkout" worktree remove --force "$tree"
    rmdir "$scratch"
}
git -C "$checkout" worktree add --quiet --detach "$tree" HEAD
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

test_file=crates/carrick-el1-linux/src/mm_portal/tests.rs
cp "$checkout/$test_file" "$tree/$test_file"
export CARGO_TARGET_DIR=$tree/target
export CARGO_BUILD_JOBS=4
cd "$tree"

owner=crates/carrick-core/src/mm/transaction/owner.rs
write=crates/carrick-core/src/mm/transaction/user_write.rs
witness=owed_page_transfer_settles_before_supply
status=0
run() {
    cargo test -j4 -q -p carrick-el1-linux --lib -- "$witness" > "$logs/$1.log" 2>&1
}
mutant() {
    local name=$1 file=$2 from=$3 to=$4
    python3 - "$file" "$from" "$to" <<'PY'
from pathlib import Path
import sys

name, old, new = sys.argv[1:]
path = Path(name)
source = path.read_text()
assert "\n" not in old and "\n" not in new, "expected a one-line edit"
assert source.count(old) == 1, f"{old!r} not unique in {name}"
path.write_text(source.replace(old, new, 1))
PY
    if run "$name"; then
        echo "$name SURVIVED"
        status=1
    elif grep -qE "^test result: FAILED\. 0 passed; 1 failed;" "$logs/$name.log" &&
        grep -qF "::${witness}'" "$logs/$name.log"; then
        echo "$name killed"
    else
        echo "$name did not reach the witness ($logs/$name.log)"
        status=1
    fi
    git restore -- "$file"
}

run baseline || { echo "baseline FAILED ($logs/baseline.log)"; exit 1; }
echo "baseline ok"
mutant TS1 "$owner" 'if root.owed_return_at(va) {' 'if false && root.owed_return_at(va) {'
mutant TS2 "$write" 'match venue.settle_owed_returns() {' 'match { let _ = venue; OwedSettlement::Settled } {'
mutant TS3 "$write" 'Cause::Reservations => observed[1],' 'Cause::Reservations => observed[2],'
mutant TS4 "$write" 'if settled_owed {' 'if false {'
mutant TS5 "$write" 'OwedSettlement::Unavailable => Err(UserWriteError::Busy),' 'OwedSettlement::Unavailable => Ok(()),'
exit "$status"
