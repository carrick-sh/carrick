#!/bin/sh
# Every lint that a pull request must pass. CI runs this file too. DESIGN.md 3.1 has the reasons.
# Each crate says in its own Cargo.toml as whom it is linted, beside being linted as a test:
#   [package.metadata.carrick]
#   linted = ["host", "guest"]
# `carrick-ladder/tests/habits.rs` has the words. It checks that each set of flags finds what it should, and
# that every crate is linted as it says. A new word, target or set of flags goes into its tables too.
#
# Usage:
#   scripts/lint.sh [all|normal|planted-x86-mac|planted-arm-bare|kernels]
#   scripts/lint.sh --crates CRATE...
set -eu
cd "$(dirname "$0")/.."
only_crates=""
if [ "${1:-}" = "--crates" ]; then
    shift
    if [ "$#" -eq 0 ]; then
        echo "usage: $0 --crates CRATE..." >&2
        exit 2
    fi
    only_crates="$*"
    part="all"
else
    # `cargo fmt` doesn't know the ladder's programs, because no crate has them as modules.
    rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs
fi
all="-D warnings -A clippy::todo"
# Tests may stop, cast, index and throw away as they like. The other rules hold for them too, BYTES above all.
tests="$all -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::indexing_slicing -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap
    -A clippy::cast_sign_loss -A clippy::fn_params_excessive_bools"
# In guest code, `carrick_wire::stop` is the only way to stop. And kernel stacks are small.
guest="$all -W clippy::panic -W clippy::expect_used -W clippy::unreachable -W clippy::unimplemented
    -W clippy::disallowed_macros -W clippy::large_stack_frames"
# Here every number may have come from a program or from the guest, or the embedder's profile lets a sum wrap.
door="-W clippy::arithmetic_side_effects"
# It runs in somebody else's process, so it gives back an error and says nothing.
library="$door -W clippy::expect_used -W clippy::panic -W clippy::exit -W clippy::print_stdout
    -W clippy::print_stderr"

# Everything twice: as it is, and with the planted mistakes, which nobody compiles otherwise. A hook
# without a line in its crate's list doesn't build then. `scripts/mistakes.sh` uses the same directory.
# `RUSTFLAGS` replaces what `.cargo/config.toml` says for the kernels, so that is here too.
# CI runs each part in a job of its own, because all of them together would take too long there. Without an argument all run.
parts="normal planted-x86-mac planted-arm-bare kernels"
if [ -z "$only_crates" ]; then
    part="${1:-all}"
    case " all $parts " in
    *" $part "*) ;;
    *)
        echo "usage: $0 [all|$(echo "$parts" | tr ' ' '|')]" >&2
        exit 2
        ;;
    esac
fi
# Is this part asked for?
runs() { [ "$part" = all ] || [ "$part" = "$1" ]; }

lint() {
    if runs normal; then
        cargo clippy --locked "$@"
    fi
    case " $* " in
    *" x86_64-unknown-linux-gnu "* | *" aarch64-apple-darwin "*) its=planted-x86-mac ;;
    *) its=planted-arm-bare ;;
    esac
    if runs $its; then
        planted="--cfg carrick_planted"
        case " $* " in
        *" aarch64-unknown-none-softfloat "*) planted="$planted -C target-feature=+lse" ;;
        esac
        planted="$planted -C force-unwind-tables=yes"
        RUSTFLAGS="$planted" CARGO_TARGET_DIR=target/planted cargo clippy --locked "$@"
    fi
}

# The crates that say this word, for cargo.
as() {
    grep -l "^linted = .*\"$1\"" */*/Cargo.toml | sed 's,.*/\(.*\)/Cargo.toml$,-p \1,'
}

# Filtered to $only_crates, for `--crates` mode (batched `-p` per role).
as_only() {
    found=$(grep -l "^linted = .*\"$1\"" */*/Cargo.toml | sed 's,.*/\(.*\)/Cargo.toml$,\1,')
    for pkg in $found; do
        case " $only_crates " in
        *" $pkg "*) printf -- '-p %s ' "$pkg" ;;
        esac
    done
}

in_only() {
    case " $only_crates " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
    esac
}

if [ -n "$only_crates" ]; then
    os=$(uname -s)
    arch=$(uname -m)
    case "$os:$arch" in
    Linux:x86_64) ht="x86_64-unknown-linux-gnu" ;;
    Linux:aarch64 | Linux:arm64) ht="aarch64-unknown-linux-gnu" ;;
    Darwin:arm64 | Darwin:aarch64) ht="aarch64-apple-darwin" ;;
    *) ht="x86_64-unknown-linux-gnu" ;;
    esac
    host_pkgs=""
    for pkg in $only_crates; do
        host_pkgs="$host_pkgs -p $pkg"
    done
    lint --no-deps $host_pkgs --all-targets --target "$ht" -- $tests
    pkgs=$(as_only host)
    [ -z "$pkgs" ] || lint --no-deps --lib --bins --target "$ht" $pkgs -- $all
    pkgs=$(as_only embedder)
    [ -z "$pkgs" ] || lint --no-deps --target "$ht" $pkgs -- $all $door
    pkgs=$(as_only library)
    [ -z "$pkgs" ] || lint --no-deps --target "$ht" $pkgs -- $all $library
    for target in x86_64-unknown-none aarch64-unknown-none-softfloat; do
        if in_only carrick-bare; then
            lint --target "$target" -p carrick-bare -- $tests
        fi
        if in_only carrick-toy; then
            lint --target "$target" -p carrick-toy -- $tests
        fi
        if in_only carrick-ladder; then
            lint --target "$target" -p carrick-ladder --lib --bin kernel-test --bin memory --bin rows -- $tests
        fi
        pkgs=$(as_only guest)
        [ -z "$pkgs" ] || lint --no-deps --target "$target" $pkgs -- $guest
        pkgs=$(as_only leaf)
        [ -z "$pkgs" ] || lint --no-deps --target "$target" $pkgs -- $guest -A clippy::indexing_slicing
        pkgs=$(as_only personality)
        [ -z "$pkgs" ] || lint --no-deps --target "$target" $pkgs -- $guest $door -W clippy::disallowed_types
        pkgs=$(as_only kernel)
        [ -z "$pkgs" ] || lint --no-deps --target "$target" $pkgs -- $guest -W clippy::disallowed_types
    done
    exit 0
fi

# Every line names its target, or `carrick-kvm` would go unseen on a Mac, where it is empty.
# Not here: `carrick-ladder/programs`, because none of them belongs to this workspace.
lint --workspace --all-targets --target x86_64-unknown-linux-gnu -- $tests
lint --no-deps --lib --bins --target x86_64-unknown-linux-gnu $(as host) -- $all
# The Mac's adapter is empty anywhere else, and so are its tests.
lint --workspace --all-targets --target aarch64-apple-darwin -- $tests
# Some tests ask the Linux that they run on, each on its own CPU.
lint --workspace --all-targets --target aarch64-unknown-linux-gnu -- $tests
# What an embedder builds with their own profile, where a sum that is too big may wrap without a word.
for target in x86_64-unknown-linux-gnu aarch64-apple-darwin; do
    lint --no-deps --target $target $(as embedder) -- $all $door
    lint --no-deps --target $target $(as library) -- $all $library
done
for target in x86_64-unknown-none aarch64-unknown-none-softfloat; do
    # Without `--no-deps`, because only this one switches on the leaves' `programs`.
    lint --target $target -p carrick-bare -- $tests
    # Not the ladder's other programs, which are for the host.
    lint --target $target -p carrick-toy -p carrick-ladder --lib --bin kernel-test --bin memory --bin rows -- $tests
    lint --no-deps --target $target $(as guest) -- $guest
    # A CPU's own tables are indexed by what the CPU says. For the other CPU, a leaf is empty.
    lint --no-deps --target $target $(as leaf) -- $guest -A clippy::indexing_slicing
    # Whoever takes a program's numbers.
    lint --no-deps --target $target $(as personality) -- $guest $door -W clippy::disallowed_types
    lint --no-deps --target $target $(as kernel) -- $guest -W clippy::disallowed_types
done
# Clippy counts large frames before the optimizer runs. This looks at the kernels themselves: the tests' own one with the planted
# mistakes, whose frames are larger, and the one that ships, for both CPUs.
if runs kernels; then
    cargo run --locked -p carrick-frames --bin large-frames -- with-mistakes
    cargo run --locked -p carrick-frames --bin object-sizes -- with-mistakes
    cargo run --locked -p carrick-frames --bin large-frames
    cargo run --locked -p carrick-frames --bin object-sizes
fi
# The documentation too. A link that leads nowhere, or to something private, is an error only here.
if runs normal; then
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
fi
