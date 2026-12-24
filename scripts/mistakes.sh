#!/bin/sh
# Never lands: both programs at the first write of process 1, with the two new lines of `AFTER` and without.
set -u
export RUSTFLAGS="--cfg carrick_planted" CARGO_TARGET_DIR=target/planted TRIAL=1
ask() {
  for only in orphans orphans-crowd; do
    echo "== $1, $only"
    CARRICK_ONLY=$only cargo test --locked -p carrick-ladder --test stumble memory_may_run_out_anywhere -- --nocapture 2>&1 | grep -E "^TRIAL|places|which .AFTER|^error|test result"
  done
}
ask "with them"
sed -i -e 's/("orphans", &\[exits(1), exits(92)\])/("orphans", \&[exits(1)])/' -e 's/exits(1), exits(5), exits(92)/exits(1), exits(5)/' crates/carrick-ladder/tests/stumble.rs
git diff --stat
grep -n '"orphans' crates/carrick-ladder/tests/stumble.rs
ask "without them"
exit 1
