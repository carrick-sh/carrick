#!/bin/sh
# Plants every mistake that our crates list, one at a time, and wants their tests to fail. CI runs this file
# too. To try one by hand, set these two variables and CARRICK_PLANTED=crate_name::Name for `cargo test`.
# `mistakes.sh miri` tries those that show only under Miri, and no others.
set -eu
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target/planted"
planted="--cfg carrick_planted"
# `RUSTFLAGS` replaces what `.cargo/config.toml` says for the arm64 kernel, so that is here too.
arm="$planted -C target-feature=+lse"
# Both, so that a hook with a wrong name doesn't build on any machine. Miri runs no kernel.
if [ "${1-}" != miri ]; then
    RUSTFLAGS="$planted" cargo build --locked --profile checked --target x86_64-unknown-none -p carrick-bare
    RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-bare
fi
# The tests build the kernel of the machine that they run on.
case "$(uname -m)" in
arm64 | aarch64) planted="$arm" ;;
esac
export RUSTFLAGS="$planted"
exec cargo run --locked -p carrick-ladder --bin mistakes -- "$@"
