#!/bin/sh
# Runs the fast checks that catch format, clippy, list, and planted-mistake defects before pushing:
#   scripts/before-push.sh [BASE]
# BASE defaults to `origin/main`.
#
# 1. Format (`cargo fmt --all --check`, and `rustfmt --edition 2024 --check` on
#    `crates/carrick-ladder/programs/*.rs` and `crates/carrick-ladder/programs/std/src/**/*.rs`).
# 2. The tests of our lists (`facts`, `soft_arm64`, `plant`, `workflows`, plus `take_records --records`
#    when `scripts/tier.sh` says the change touches `crates/carrick-ladder/`).
# 3. Mistakes list & witness check (`scripts/mistakes.sh check --since BASE --near`): reads the
#    tree once, lists touched mistakes, and verifies every touched witness test exists in the
#    compiled test list before clippy or slow tests run (even when above the local cap).
# 4. Clippy on the crates touched since BASE via `scripts/lint.sh --crates ...` (plain and
#    planted, batched `-p` per role, including both bare-metal kernel targets when a touched
#    crate has a kernel/guest role).
#    Disk note: clippy keeps its own build files under `target/<host-target>/`,
#    `target/x86_64-unknown-none/`, `target/aarch64-unknown-none-softfloat/`, and `target/planted/`
#    (shared with `scripts/mistakes.sh`) — about 5.7 GB total on a clean tree (2.2 GB host +
#    0.4 GB bare-metal + 3.1 GB planted).
# 5. The planted mistakes that the change against BASE adds or touches (`scripts/mistakes.sh --since BASE --near`).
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

current_step="init"
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "before-push.sh: FAILED at step [$current_step] (exit $rc)" >&2; fi' EXIT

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

current_step="1/5 format"
echo "before-push.sh: [1/5] format"
cargo fmt --all --check
rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs
find crates/carrick-ladder/programs/std/src -name '*.rs' -exec rustfmt --edition 2024 --check {} +

current_step="2/5 list tests"
echo "before-push.sh: [2/5] list tests"
cargo test --locked -p carrick-ladder --test facts --test soft_arm64 --test plant --test workflows
touches_guest_src=$(
    printf '%s\n' "$files_list" | tr '\t' '\n' | awk '
        /^crates\/carrick-guest-linux\/src\// { print; exit }
    '
)
if [ -n "$touches_guest_src" ]; then
    current_step="2/5 any_calls source check"
    echo "before-push.sh: [2/5] any_calls source check (carrick-guest-linux/src changed)"
    cargo test --locked -p carrick-ladder --test any_calls -- --exact \
        the_source_says_what_each_call_takes \
        a_seed_is_a_list_and_no_call_is_left_out
fi
touches_calls_or_facts=$(
    printf '%s\n' "$files_list" | tr '\t' '\n' | awk '
        /^crates\/carrick-guest-linux\/src\// ||
        /^crates\/carrick-linux-abi\/src\// ||
        /^crates\/carrick-ladder\/programs\/facts\// ||
        /^crates\/carrick-ladder\/calls\// ||
        $0 == "crates/carrick-ladder/src/facts.rs" ||
        $0 == "crates/carrick-ladder/src/programs.rs" { print; exit }
    '
)
if [ -n "$touches_calls_or_facts" ]; then
    current_step="2/5 native early list checks"
    echo "before-push.sh: [2/5] native early list checks (calls or facts changed)"
    cargo test --locked -p carrick-ladder --test native -- --exact \
        early::the_lists_are_the_page \
        early::every_early_case_has_its_program \
        early::what_must_pass_isnt_only_recorded \
        early::every_program_of_ours_has_a_case \
        early::a_record_of_another_runner_is_refused \
        early::a_lost_call_is_seen \
        early::a_slice_whose_calls_are_here_isnt_early \
        early::whoever_has_all_its_calls_has_to_pass \
        early::a_case_for_later_keeps_no_slice_early \
        early::every_source_is_on_a_list
fi
if [ "$records" = "true" ]; then
    current_step="2/5 records check"
    echo "before-push.sh: [2/5] records check (tier.sh: records=true)"
    cargo run --locked -p carrick-ladder --bin take_records -- --records "$branch"
fi

current_step="3/5 mistakes check"
echo "before-push.sh: [3/5] mistakes list & witness check (--since $base --near)"
if ! mistakes_list=$(sh scripts/mistakes.sh check --since "$base" --near); then
    [ -n "$mistakes_list" ] && printf '%s\n' "$mistakes_list" >&2
    exit 1
fi
try_count=$(printf '%s\n' "$mistakes_list" | awk '/^(try|new) / { n++ } END { print n + 0 }')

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
# A type growing in a core kernel crate can push a frame in carrick-guest-linux over clippy's
# frame-size lints even when carrick-guest-linux itself wasn't touched.
case " $clippy_crates " in
*" carrick-mem "* | *" carrick-files "* | *" carrick-net "* | *" carrick-kernel "*)
    case " $clippy_crates " in
    *" carrick-guest-linux "*) ;;
    *) clippy_crates="$clippy_crates carrick-guest-linux" ;;
    esac
    ;;
esac

workspace_lint_files=$(
    printf '%s\n' "$files_list" | tr '\t' '\n' | awk '
        $0 == "clippy.toml" || $0 == "Cargo.toml" || $0 == "Cargo.lock" { print }
    '
)

current_step="4/5 clippy"
if [ -n "$clippy_crates" ]; then
    echo "before-push.sh: [4/5] clippy on touched crates:$clippy_crates"
    sh scripts/lint.sh --crates $clippy_crates
elif [ -n "$workspace_lint_files" ]; then
    echo "before-push.sh: [4/5] top-level workspace/lint config changed ($workspace_lint_files) without a crate edit; run scripts/lint.sh for full workspace clippy."
else
    echo "before-push.sh: [4/5] no crates touched since $base; skipping clippy."
fi

current_step="5/5 planted mistakes"
echo "before-push.sh: [5/5] planted mistakes touched since $base (--near)"
receipt_kind="all"
skipped_note=""
if [ "$try_count" -eq 0 ]; then
    echo "before-push.sh: [5/5] no planted mistakes touched since $base (--near); skipping run."
elif [ "$try_count" -gt "$cap" ]; then
    echo "before-push.sh: [5/5] $try_count --near mistakes (over cap $cap); skipping run (GitHub will run them)."
    receipt_kind="${try_count}-not-tried"
    skipped_note="${try_count} --near mistakes (over cap $cap), "
else
    first_new_line=$(printf '%s\n' "$mistakes_list" | awk '/^new / { print; exit }')
    if [ -n "$first_new_line" ]; then
        first_new_test=$(printf '%s\n' "$first_new_line" | awk '{ sub(/^new[[:space:]]+/, ""); sub(/,.*/, ""); sub(/^[^[:space:]]+[[:space:]]+/, ""); print }')
        first_new_case=$(printf '%s\n' "$first_new_line" | awk '{ sub(/.*,[[:space:]]*/, ""); print }')
        stumble_flags="--cfg carrick_planted -C force-unwind-tables=yes"
        case "$(uname -m)" in
        arm64 | aarch64) stumble_flags="--cfg carrick_planted -C target-feature=+lse -C force-unwind-tables=yes" ;;
        esac
        echo "before-push.sh: [5/5] new program(s) in stumble; to check fast first, try: CARGO_TARGET_DIR=target/planted RUSTFLAGS=\"$stumble_flags\" CARRICK_CASE=$first_new_case CARRICK_ALONE=1 cargo test --locked -p carrick-ladder --test stumble -- --exact $first_new_test"
    fi
    sh scripts/mistakes.sh --since "$base" --near
fi

write_receipt "$receipt_kind"
echo "before-push.sh: ok (base: $base, tier: code=$code later=$later records=$records)"
echo "before-push.sh: did not try: ${skipped_note}untouched crates / cross-host targets / rustdoc / large-frames / object-sizes (scripts/lint.sh), full test suites, soft-arm64, miri, mistakes left out by --near (full set / batch / night), or real Linux records."
