#!/bin/sh
# Plants every mistake that our crates list, one in each run, and wants their tests to fail. CI runs this file
# too. It builds all test programs once and starts them itself. Tests without a machine run side by side, and those
# with one run alone, or up to three at a time on a Mac. The mistakes that do nothing but wait for a limit share the CPUs with each other,
# and before that their tests do so with nothing planted (docs/design/SLICES.md, 1.0e).
# To try one by hand, set these two variables and CARRICK_PLANTED=crate_name::Name for `cargo test`.
# If its list wants words like `heirs: not as on Linux`, set CARRICK_CASE=heirs too, or an earlier case may notice it first.
# With `again at Clone: ...` that is CARRICK_CASE='again at Clone', or chance says where memory runs out first.
# `mistakes.sh miri` tries those that show only under Miri, one after the other, and no others.
# `mistakes.sh aarch64-linux` tries those of the soft arm64 CPU, which runs only there, and no others.
# `mistakes.sh list` tries none, and prints a line for each test that has to notice one.
# `mistakes.sh 1/8`, `2/8` and so on share a whole run between machines, as CI does. Any number of parts will do.
# `mistakes.sh LANE` tries what a change in that lane can lose, as `core`, `soft` or `files`. That is never a whole run.
# `--since COMMIT` behind any of these but `miri` leaves out what your change can't reach, committed or not: `src/reach.rs` in
# carrick-ladder has the rule. So `mistakes.sh --since origin/main` is for you, and `mistakes.sh list --since origin/main` says
# what that would try, and why. A full run of a pull request does the same. A batch and the night try them all.
# A program that is new then, or whose facts have changed, also stumbles at all of its places: `src/named.rs` in carrick-ladder.
# `--near` behind that leaves out the mistakes that the change can reach but isn't about. A quick run on GitHub does that too.
# `--all` behind that tries them all, and says of each one that nobody notices whether a pull request may have left it out.
# Prebuilt packs (`CARRICK_MISTAKES_PREBUILT_WRITE` / `CARRICK_MISTAKES_PREBUILT_READ`) are verified against `git rev-parse HEAD`,
# not uncommitted working-tree edits; on a local machine, rebuild the pack after editing files without committing.
set -eu
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target/planted"
# Nobody looks into these builds with a debugger. Without what it needs, they take three quarters of the time and a quarter
# of the space (#4994).
export CARGO_PROFILE_DEV_DEBUG=0
# Here the kernel's tests aren't optimised. Most models end soon after a planted mistake, and one job builds all these tests: optimised, that
# took it near its limit (#5935). `UNOPTIMISED` in plant.rs says the same for the tests, or the kernel would be built twice.
unoptimised="--config=profile.dev.package.carrick-kernel.opt-level=0"
# `RUSTFLAGS` replaces what `.cargo/config.toml` says for the kernels, so that is here too.
tables="-C force-unwind-tables=yes"
arm="--cfg carrick_planted -C target-feature=+lse $tables"
planted="--cfg carrick_planted $tables"
# Both, so that a hook with a wrong name doesn't build on any machine. Miri runs no kernel, the
# soft arm64 CPU only its own, and a list needs none.
# When invoking prebuilt binaries directly (without `cargo run`), preserve the pinned toolchain from rust-toolchain.toml.
toolchain() {
    sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml
}
if [ -n "${CARRICK_MISTAKES_PREBUILT_WRITE-}" ] && [ "${1-}" = "" ]; then
    set -- build
fi
case "${1-}" in
miri | list | check) ;;
build)
    RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-$(toolchain)}"
    export RUSTUP_TOOLCHAIN
    case "${CARRICK_MISTAKES_PREBUILT_SCOPE-}" in
    ladder)
        RUSTFLAGS="$planted" cargo build "$unoptimised" --locked -p carrick-ladder --bin mistakes
        ;;
    "" | all | core)
        RUSTFLAGS="$planted" cargo build --locked --profile checked --target x86_64-unknown-none -p carrick-bare
        RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-bare
        case "$(uname -m)" in
        arm64 | aarch64)
            RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-ladder --bin kernel-test --bin rows --bin memory
            ;;
        *)
            RUSTFLAGS="$planted" cargo build --locked --profile checked --target x86_64-unknown-none -p carrick-ladder --bin kernel-test --bin rows --bin memory
            ;;
        esac
        RUSTFLAGS="$planted" cargo build "$unoptimised" --locked -p carrick-ladder --bin mistakes --bin on-linux -p carrick-frames --bin large-frames
        ;;
    *)
        echo "CARRICK_MISTAKES_PREBUILT_SCOPE must be core, ladder, or all, got \"${CARRICK_MISTAKES_PREBUILT_SCOPE}\"" >&2
        exit 1
        ;;
    esac
    exec env CARRICK_MISTAKES_PREBUILT_WRITE="${CARRICK_MISTAKES_PREBUILT_WRITE:-$CARGO_TARGET_DIR/manifest.json}" \
        CARRICK_MISTAKES_PREBUILT_FILES="${CARRICK_MISTAKES_PREBUILT_FILES:-$CARGO_TARGET_DIR/manifest.files}" \
        RUSTUP_TOOLCHAIN="$RUSTUP_TOOLCHAIN" \
        RUSTFLAGS="$planted" "$CARGO_TARGET_DIR/debug/mistakes"
    ;;
aarch64-linux) RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-bare ;;
*)
    if [ -n "${CARRICK_MISTAKES_PREBUILT_READ-}" ]; then
        case "$(uname -m)" in
        arm64 | aarch64) planted="$arm" ;;
        esac
        mkdir -p "$CARGO_TARGET_DIR/tmp"
        RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-$(toolchain)}"
        export RUSTUP_TOOLCHAIN RUSTFLAGS="$planted"
        exec "$CARGO_TARGET_DIR/debug/mistakes" "$@"
    fi
    RUSTFLAGS="$planted" cargo build --locked --profile checked --target x86_64-unknown-none -p carrick-bare
    RUSTFLAGS="$arm" cargo build --locked --profile checked --target aarch64-unknown-none-softfloat -p carrick-bare
    RUSTFLAGS="$planted" cargo build "$unoptimised" --locked -p carrick-frames --bin large-frames
    ;;
esac
# The tests build the kernel of the machine that they run on.
case "$(uname -m)" in
arm64 | aarch64) planted="$arm" ;;
esac
export RUSTFLAGS="$planted"
exec cargo run "$unoptimised" --locked -p carrick-ladder --bin mistakes -- "$@"
