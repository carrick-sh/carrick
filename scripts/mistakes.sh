#!/bin/sh
# Plants every mistake that our crates list, one at a time, and wants their tests to fail. CI runs this file
# too. To try one by hand, set these two variables and CARRICK_PLANTED=crate_name::Name for `cargo test`.
# `mistakes.sh miri` tries those that show only under Miri, and no others.
set -eu
cd "$(dirname "$0")/.."
export RUSTFLAGS="--cfg carrick_planted"
export CARGO_TARGET_DIR="$PWD/target/planted"
# Both, so that a hook with a wrong name doesn't build on any machine.
[ "${1-}" = miri ] || for cpu in x86_64-unknown-none aarch64-unknown-none-softfloat; do
    cargo build --locked --profile checked --target "$cpu" -p carrick-bare
done
exec cargo run --locked -p carrick-ladder --bin mistakes -- "$@"
