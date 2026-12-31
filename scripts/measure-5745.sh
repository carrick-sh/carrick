# A measurement for #5745, and nothing to land: the same program on this commit and on the one before #5718.
ls /dev/kvm
grep -m1 -i "implementer" /proc/cpuinfo; nproc
runs() {
    (cd "$1" && cargo test --locked -p carrick-ladder --test try_case --no-run 2>&1 | tail -1
    echo "== $2"
    TRY=preemptsigstorm timeout 250 cargo test --locked -p carrick-ladder --test try_case -- --nocapture 2>&1 | grep -E "SWEEP|RESULT|ended|cpu 0,|panicked")
}
date
runs . "with #5718"
# A clone of its own: a shallow fetch into this repository would cut off its history.
git init -q target/before
git -C target/before fetch -q --depth 1 https://github.com/carrick-sh/carrick ce4e607ccad6d64f29188092d1f1734be12d4712
git -C target/before checkout -q FETCH_HEAD
cp crates/carrick-ladder/tests/try_case.rs target/before/crates/carrick-ladder/tests/
cp crates/carrick-ladder/programs/std-slice5-signals2."$(uname -m)".tar.xz target/before/crates/carrick-ladder/programs/
unset CARGO_TARGET_DIR
date
runs target/before "before #5718"
date
