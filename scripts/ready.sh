#!/bin/sh
# Is what is here ready for its review? `ready.sh` compares it with origin/main, and `ready.sh BASE` with an open batch or whatever it has
# to go into. It says what a review would find first, and what nobody has checked. Put the text at its end into the mail that asks for the
# review.
#
# It takes seconds until it says that the base is missing, a file isn't committed, a record isn't there, `cargo fmt --all --check` fails,
# GitHub's lints or quick set are red or haven't finished for this commit, a new test has no planted mistake, or `scripts/mistakes.sh list`
# finds a misplaced or unrunnable mistake. Everything else takes minutes, and it tries that only once nothing above is wrong: all tests of
# the workspace, scripts/mistakes.sh --since, each new program at every place where it can stumble, and new tests beside busy processes.
# Where a change reaches very many mistakes, it tries those that the change is about, and says how many it leaves to GitHub.
#
# Commit nothing and change nothing while it runs, or it says "WRONG" at its end. Its last line names the commit that it speaks for.
#
# A new test that no planted mistake can show to be useful says why, in a line above it: `/// No mistake: ...`
set -eu
cd "$(dirname "$0")/.."
# As scripts/mistakes.sh builds its own programs, so nothing is built twice.
export CARGO_TARGET_DIR="$PWD/target/planted"
export CARGO_PROFILE_DEV_DEBUG=0
planted="--cfg carrick_planted"
case "$(uname -m)" in
arm64 | aarch64) planted="$planted -C target-feature=+lse" ;;
esac
planted="$planted -C force-unwind-tables=yes"
export RUSTFLAGS="$planted"
exec cargo run --quiet --locked -p carrick-ladder --bin ready -- "$@"
