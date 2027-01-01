#!/bin/sh
# Runs the fast checks that catch list and planted-mistake defects before pushing:
#   scripts/before-push.sh [BASE]
# BASE defaults to `origin/main`.
#
# 1. Format (`cargo fmt --all --check`, and `rustfmt --edition 2024 --check` on
#    `crates/carrick-ladder/programs/*.rs` and `crates/carrick-ladder/programs/std/src/**/*.rs`).
# 2. The tests of our lists (`facts`, `soft_arm64`, `plant`, `workflows`, plus `take_records --records`
#    when `scripts/tier.sh` says the change touches `crates/carrick-ladder/`).
# 3. The planted mistakes that the change against BASE adds or touches, each with nothing planted
#    and planted (`scripts/mistakes.sh --since BASE --near`).
#
# Uses `scripts/tier.sh` and `scripts/mistakes.sh` directly, with no second list of its own.
# Text-only changes (as judged by `scripts/tier.sh`) skip the Rust steps.
# Compatible with POSIX sh, bash 3.2, and BSD/macOS tools.
set -eu

cd "$(dirname "$0")/.."

base="${1:-origin/main}"
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [BASE]" >&2
    exit 2
fi

wrong() {
    echo "before-push.sh: $1" >&2
    exit 1
}

git rev-parse --verify "$base" >/dev/null 2>&1 || wrong "unknown base commit or ref: $base"
merge_base=$(git merge-base "$base" HEAD 2>/dev/null) || wrong "no common ancestor with $base"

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
    echo "before-push.sh: did not try: format, list tests, planted mistakes, scripts/lint.sh, full test suites, soft-arm64, miri, or real Linux records."
    exit 0
fi

echo "before-push.sh: [1/3] format"
cargo fmt --all --check
rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs
find crates/carrick-ladder/programs/std/src -name '*.rs' -exec rustfmt --edition 2024 --check {} +

echo "before-push.sh: [2/3] list tests"
cargo test --locked -p carrick-ladder --test facts --test soft_arm64 --test plant --test workflows
if [ "$records" = "true" ]; then
    echo "before-push.sh: [2/3] records check (tier.sh: records=true)"
    cargo run --locked -p carrick-ladder --bin take_records -- --records "$branch"
fi

echo "before-push.sh: [3/3] planted mistakes touched since $base (--near)"
mistakes_list=$(sh scripts/mistakes.sh list --since "$base" --near)
if printf '%s\n' "$mistakes_list" | grep -qE '^(try|new) '; then
    sh scripts/mistakes.sh --since "$base" --near
else
    echo "before-push.sh: [3/3] no planted mistakes touched since $base (--near); skipping run."
fi

echo "before-push.sh: ok (base: $base, tier: code=$code later=$later records=$records)"
echo "before-push.sh: did not try: scripts/lint.sh (clippy, rustdoc, large-frames, object-sizes), full test suites, soft-arm64, miri, mistakes left out by --near (full set / batch / night), or real Linux records."
