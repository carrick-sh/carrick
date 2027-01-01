#!/bin/sh
# Runs the fast checks that catch format, clippy, list, and planted-mistake defects before pushing:
#   scripts/before-push.sh [BASE]
# BASE defaults to `origin/main`.
#
# 1. Format (`cargo fmt --all --check`, and `rustfmt --edition 2024 --check` on
#    `crates/carrick-ladder/programs/*.rs` and `crates/carrick-ladder/programs/std/src/**/*.rs`).
# 2. Clippy on the crates touched since BASE, plain and planted (`--cfg carrick_planted`), using
#    the same `[package.metadata.carrick] linted = [...]` roles and flags as `scripts/lint.sh`,
#    including both bare-metal kernel targets (`x86_64-unknown-none`, `aarch64-unknown-none-softfloat`)
#    when a touched crate has a kernel/guest role.
#    Disk note: clippy keeps its own build files under `target/<host-target>/`,
#    `target/x86_64-unknown-none/`, `target/aarch64-unknown-none-softfloat/`, and `target/planted/`
#    (shared with `scripts/mistakes.sh`) — about 5.7 GB total on a clean tree (2.2 GB host +
#    0.4 GB bare-metal + 3.1 GB planted).
# 3. The tests of our lists (`facts`, `soft_arm64`, `plant`, `workflows`, plus `take_records --records`
#    when `scripts/tier.sh` says the change touches `crates/carrick-ladder/`).
# 4. The planted mistakes that the change against BASE adds or touches (`scripts/mistakes.sh list --since BASE --near`).
#    When at most CARRICK_BEFORE_PUSH_CAP (default 20) are selected, runs them locally; above the cap,
#    skips the run so GitHub's parallel runners try them and records `N-not-tried` in the receipt.
#
# Takes HEAD and `git status --porcelain` at the start and again at the end; writes a receipt
# (`<SHA> <all|N-not-tried> <BASE>`) to `$(git rev-parse --git-common-dir)/carrick-before-push`
# (shared across worktrees, never in the tree) only if the tree was clean and HEAD did not move.
# Turn on the matching pre-push hook once per clone:
#   git config core.hooksPath scripts/hooks
#
# Uses `scripts/tier.sh` and `scripts/mistakes.sh` directly, with no second list of its own.
# Text-only changes (as judged by `scripts/tier.sh`) skip the Rust steps and still earn a receipt.
# Compatible with POSIX sh, bash 3.2, and BSD/macOS tools.
set -eu

cd "$(dirname "$0")/.."

base="${1:-origin/main}"
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [BASE]" >&2
    exit 2
fi

cap="${CARRICK_BEFORE_PUSH_CAP:-20}"

wrong() {
    echo "before-push.sh: $1" >&2
    exit 1
}

git rev-parse --verify "$base" >/dev/null 2>&1 || wrong "unknown base commit or ref: $base"
merge_base=$(git merge-base "$base" HEAD 2>/dev/null) || wrong "no common ancestor with $base"
start_head=$(git rev-parse HEAD)
start_dirty=$(git status --porcelain)

write_receipt() {
    kind="$1"
    end_head=$(git rev-parse HEAD)
    end_dirty=$(git status --porcelain)
    if [ -n "$start_dirty" ] || [ -n "$end_dirty" ]; then
        echo "before-push.sh: working tree is dirty; commit first and re-run to write a push receipt."
        return 0
    fi
    if [ "$start_head" != "$end_head" ]; then
        echo "before-push.sh: HEAD changed while checks ran ($start_head -> $end_head); re-run to write a push receipt."
        return 0
    fi
    common_dir=$(git rev-parse --git-common-dir)
    receipt="$common_dir/carrick-before-push"
    printf '%s %s %s\n' "$end_head" "$kind" "$base" >> "$receipt"
    echo "before-push.sh: receipt written ($end_head $kind $base)"
}

branch=$(git symbolic-ref --short HEAD 2>/dev/null || echo "detached")

# Collect changed files against BASE's merge-base (committed + unstaged + staged + untracked)
# in the format `scripts/tier.sh` expects: one path per line, renames as `old<TAB>new`.
files_list=$(
    {
        git diff --name-status "$merge_base" | awk -F '\t' '
            substr($1, 1, 1) == "R" || substr($1, 1, 1) == "C" { print $2 "\t" $3; next }
            NF >= 2 { print $2 }
        '
        git ls-files --others --exclude-standard
    } | awk 'NF > 0 && !seen[$0]++'
)

if [ -n "$files_list" ]; then
    tier_out=$(printf '%s\n' "$files_list" | sh scripts/tier.sh "$branch" true)
else
    tier_out=$(sh scripts/tier.sh "$branch" true </dev/null)
fi
code=true
later=false
records=false
while IFS='=' read -r key val; do
    case "$key" in
    code) code="$val" ;;
    later) later="$val" ;;
    records) records="$val" ;;
    esac
done <<EOF
$tier_out
EOF

if [ "$code" = "false" ]; then
    echo "before-push.sh: text-only change against $base (per scripts/tier.sh); skipping Rust checks."
    write_receipt "all"
    echo "before-push.sh: did not try: format, list tests, planted mistakes, scripts/lint.sh, full test suites, soft-arm64, miri, or real Linux records."
    exit 0
fi

echo "before-push.sh: [1/4] format"
cargo fmt --all --check
rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs
find crates/carrick-ladder/programs/std/src -name '*.rs' -exec rustfmt --edition 2024 --check {} +

# Clippy flags matching `scripts/lint.sh`.
clippy_all="-D warnings -A clippy::todo"
clippy_tests="$clippy_all -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::indexing_slicing -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap
    -A clippy::cast_sign_loss -A clippy::fn_params_excessive_bools"
clippy_guest="$clippy_all -W clippy::panic -W clippy::expect_used -W clippy::unreachable -W clippy::unimplemented
    -W clippy::disallowed_macros -W clippy::large_stack_frames"
clippy_door="-W clippy::arithmetic_side_effects"
clippy_library="$clippy_door -W clippy::expect_used -W clippy::panic -W clippy::exit -W clippy::print_stdout
    -W clippy::print_stderr"

host_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os:$arch" in
    Linux:x86_64) echo "x86_64-unknown-linux-gnu" ;;
    Linux:aarch64 | Linux:arm64) echo "aarch64-unknown-linux-gnu" ;;
    Darwin:arm64 | Darwin:aarch64) echo "aarch64-apple-darwin" ;;
    *) echo "x86_64-unknown-linux-gnu" ;;
    esac
}

run_clippy_both() {
    cargo clippy --locked "$@"
    planted="--cfg carrick_planted"
    case " $* " in
    *" aarch64-unknown-none-softfloat "*) planted="$planted -C target-feature=+lse" ;;
    esac
    planted="$planted -C force-unwind-tables=yes"
    RUSTFLAGS="$planted" CARGO_TARGET_DIR=target/planted cargo clippy --locked "$@"
}

touched_crates=$(
    printf '%s\n' "$files_list" | tr '\t' '\n' | awk -F '/' '
        $1 == "crates" && NF >= 2 && !seen[$2]++ { print $2 }
    '
)
# Keep only directories that have a Cargo.toml.
clippy_crates=""
for crate in $touched_crates; do
    if [ -f "crates/$crate/Cargo.toml" ]; then
        clippy_crates="$clippy_crates $crate"
    fi
done

if [ -n "$clippy_crates" ]; then
    ht=$(host_target)
    echo "before-push.sh: [2/4] clippy on touched crates:$clippy_crates"
    for pkg in $clippy_crates; do
        roles=$(grep "^linted =" "crates/$pkg/Cargo.toml" || true)
        # Always lint all host targets of the touched crate with the test flag set.
        run_clippy_both --no-deps -p "$pkg" --all-targets --target "$ht" -- $clippy_tests
        case "$roles" in
        *'"host"'*)
            run_clippy_both --no-deps --lib --bins -p "$pkg" --target "$ht" -- $clippy_all
            ;;
        esac
        case "$roles" in
        *'"embedder"'*)
            run_clippy_both --no-deps -p "$pkg" --target "$ht" -- $clippy_all $clippy_door
            ;;
        esac
        case "$roles" in
        *'"library"'*)
            run_clippy_both --no-deps -p "$pkg" --target "$ht" -- $clippy_all $clippy_library
            ;;
        esac
        for bt in x86_64-unknown-none aarch64-unknown-none-softfloat; do
            case "$roles" in
            *'"guest"'*)
                run_clippy_both --no-deps -p "$pkg" --target "$bt" -- $clippy_guest
                ;;
            esac
            case "$roles" in
            *'"leaf"'*)
                run_clippy_both --no-deps -p "$pkg" --target "$bt" -- $clippy_guest -A clippy::indexing_slicing
                ;;
            esac
            case "$roles" in
            *'"personality"'*)
                run_clippy_both --no-deps -p "$pkg" --target "$bt" -- $clippy_guest $clippy_door -W clippy::disallowed_types
                ;;
            esac
            case "$roles" in
            *'"kernel"'*)
                run_clippy_both --no-deps -p "$pkg" --target "$bt" -- $clippy_guest -W clippy::disallowed_types
                ;;
            esac
            case "$roles" in
            *'"guest-tests"'*)
                if [ "$pkg" = "carrick-ladder" ]; then
                    run_clippy_both --no-deps -p carrick-ladder --lib --bin kernel-test --bin memory --bin rows --target "$bt" -- $clippy_tests
                else
                    run_clippy_both -p "$pkg" --target "$bt" -- $clippy_tests
                fi
                ;;
            esac
        done
    done
else
    echo "before-push.sh: [2/4] no crates touched since $base; skipping clippy."
fi

echo "before-push.sh: [3/4] list tests"
cargo test --locked -p carrick-ladder --test facts --test soft_arm64 --test plant --test workflows
if [ "$records" = "true" ]; then
    echo "before-push.sh: [3/4] records check (tier.sh: records=true)"
    cargo run --locked -p carrick-ladder --bin take_records -- --records "$branch"
fi

echo "before-push.sh: [4/4] planted mistakes touched since $base (--near)"
mistakes_list=$(sh scripts/mistakes.sh list --since "$base" --near)
try_count=$(printf '%s\n' "$mistakes_list" | awk '/^(try|new) / { n++ } END { print n + 0 }')
receipt_kind="all"
skipped_note=""
if [ "$try_count" -eq 0 ]; then
    echo "before-push.sh: [4/4] no planted mistakes touched since $base (--near); skipping run."
elif [ "$try_count" -gt "$cap" ]; then
    echo "before-push.sh: [4/4] $try_count --near mistakes (over cap $cap); skipping run (GitHub will run them)."
    receipt_kind="${try_count}-not-tried"
    skipped_note="${try_count} --near mistakes (over cap $cap), "
else
    first_new=$(printf '%s\n' "$mistakes_list" | awk '/^new / { sub(/.*,[ ]*/, ""); print; exit }')
    if [ -n "$first_new" ]; then
        echo "before-push.sh: [4/4] new program(s) in stumble; to check fast first, try: CARRICK_CASE=$first_new cargo test --locked -p carrick-ladder --test stumble"
    fi
    sh scripts/mistakes.sh --since "$base" --near
fi

write_receipt "$receipt_kind"
echo "before-push.sh: ok (base: $base, tier: code=$code later=$later records=$records)"
echo "before-push.sh: did not try: ${skipped_note}untouched crates / cross-host targets / rustdoc / large-frames / object-sizes (scripts/lint.sh), full test suites, soft-arm64, miri, mistakes left out by --near (full set / batch / night), or real Linux records."
