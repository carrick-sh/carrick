#!/bin/sh
# Runs fast source/list checks before pushing, with an opt-in `deep` mode for local clippy and
# planted mistakes:
#   scripts/before-push.sh [BASE]        # default (what the pre-push hook asks for): format + all source/list tests
#   scripts/before-push.sh deep [BASE]   # also runs mistakes witness check, clippy, and --near planted mistakes
# BASE defaults to `origin/main`.
#
# Default (fast) steps:
# 1. Format (`cargo fmt --all --check`, and `rustfmt --edition 2024 --check` on
#    `crates/carrick-ladder/programs/*.rs` and `crates/carrick-ladder/programs/std/src/**/*.rs`).
# 2. All tests that only read source, docs, workflows, or lists (`carrick-linux-abi` `every_number`
#    and `features`, `carrick-guest-linux` `door` and `order`, `carrick-ladder` `--bin sort_probes`,
#    `bare`, `facts`, `layers`, `limits`, `plant`, `soft_arm64`, `tiers`, `workflows`, `any_calls`
#    source checks, `native` early list checks, plus `take_records --records` when `scripts/tier.sh`
#    says the change touches `crates/carrick-ladder/`).
#
# Opt-in `deep` steps (stay as they are on GitHub regardless):
# 3. Mistakes list & witness check (`scripts/mistakes.sh check --since BASE --near`).
# 4. Clippy on the crates touched since BASE via `scripts/lint.sh --crates ...` (including
#    `carrick-guest-linux` whenever `carrick-mem`, `carrick-files`, `carrick-net`, or
#    `carrick-kernel` is touched).
# 5. The planted mistakes that the change against BASE adds or touches (`scripts/mistakes.sh --since BASE --near`)
#    up to CARRICK_BEFORE_PUSH_CAP (default 20).
#
# Takes HEAD and `git status --porcelain` at the start and again at the end; writes a receipt
# (`<SHA> <fast|all|N-not-tried> <BASE>`) to `$(git rev-parse --git-common-dir)/carrick-before-push`
# (shared across worktrees, never in the tree) only if the tree was clean and HEAD did not move.
# Turn on the matching pre-push hook once per clone:
#   git config core.hooksPath scripts/hooks
#
# Uses `scripts/tier.sh` and `scripts/mistakes.sh` directly, with no second list of its own.
# Text-only changes (as judged by `scripts/tier.sh`) skip the Rust steps and still earn a receipt.
# Compatible with POSIX sh, bash 3.2, and BSD/macOS tools.
set -eu

cd "$(dirname "$0")/.."

mode="fast"
if [ "${1:-}" = "deep" ] || [ "${1:-}" = "--deep" ]; then
    mode="deep"
    shift
fi
base="${1:-origin/main}"
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [deep] [BASE]" >&2
    exit 2
fi

cap="${CARRICK_BEFORE_PUSH_CAP:-20}"

wrong() {
    echo "before-push.sh: $1" >&2
    exit 1
}

current_step="init"
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "before-push.sh: FAILED at step [$current_step] (exit $rc)" >&2; fi' EXIT

# Warn (without failing) when fewer than 40 GB are free where `target` lives.
disk_dir="."
if [ -d target ]; then
    disk_dir="target"
fi
avail_kb=$(df -Pk "$disk_dir" 2>/dev/null | awk 'NR == 2 { print $4 }')
case "$avail_kb" in
"" | *[!0-9]*) ;;
*)
    if [ "$avail_kb" -lt 41943040 ]; then
        avail_gb=$((avail_kb / 1048576))
        echo "before-push.sh: warning: only ${avail_gb} GB free on disk (under 40 GB); consider running 'cargo clean'" >&2
    fi
    ;;
esac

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
    echo "before-push.sh: did not try: format, source/list tests, clippy, planted mistakes, full test suites, soft-arm64, miri, or real Linux records."
    exit 0
fi

total_steps=2
if [ "$mode" = "deep" ]; then
    total_steps=5
fi

current_step="1/$total_steps format"
echo "before-push.sh: [1/$total_steps] format"
cargo fmt --all --check
rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs
find crates/carrick-ladder/programs/std/src -name '*.rs' -exec rustfmt --edition 2024 --check {} +

# Runs a set of tests by exact name and fails if fewer passed than were named (Cargo exits 0 when
# an `--exact` filter matches nothing after a test is renamed or removed).
run_exact_tests() {
    pkg="$1"
    target="$2"
    shift 2
    want="$#"
    rc=0
    out=$(cargo test --locked -p "$pkg" --test "$target" -- --exact "$@") || rc=$?
    if [ -n "$out" ]; then
        printf '%s\n' "$out"
    fi
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi
    ran=$(printf '%s\n' "$out" | awk '/^test result: ok\./ { sum += $4 } END { print sum + 0 }')
    if [ "$ran" -lt "$want" ]; then
        echo "before-push.sh: $pkg --test $target ran $ran of $want named test(s); a test may have been renamed or removed." >&2
        return 1
    fi
}

current_step="2/$total_steps source and list tests"
echo "before-push.sh: [2/$total_steps] source and list tests"
cargo test --locked -p carrick-linux-abi --test every_number --test features
cargo test --locked -p carrick-guest-linux --test door --test order
cargo test --locked -p carrick-ladder --bin sort_probes \
    --test bare --test facts --test layers --test limits --test plant --test soft_arm64 --test tiers --test workflows
run_exact_tests carrick-ladder any_calls \
    the_source_says_what_each_call_takes \
    a_seed_is_a_list_and_no_call_is_left_out
run_exact_tests carrick-ladder native \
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
if [ "$records" = "true" ]; then
    current_step="2/$total_steps records check"
    echo "before-push.sh: [2/$total_steps] records check (tier.sh: records=true)"
    cargo run --locked -p carrick-ladder --bin take_records -- --records "$branch"
fi

if [ "$mode" = "fast" ]; then
    write_receipt "fast"
    echo "before-push.sh: ok (mode: fast, base: $base, tier: code=$code later=$later records=$records)"
    echo "before-push.sh: did not try: clippy / planted mistakes (run 'sh scripts/before-push.sh deep' locally, or let GitHub run them), cross-host targets / rustdoc / large-frames / object-sizes (scripts/lint.sh), full test suites, soft-arm64, miri, or real Linux records."
    exit 0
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
echo "before-push.sh: ok (mode: deep, base: $base, tier: code=$code later=$later records=$records)"
echo "before-push.sh: did not try: ${skipped_note}untouched crates / cross-host targets / rustdoc / large-frames / object-sizes (scripts/lint.sh), full test suites, soft-arm64, miri, mistakes left out by --near (full set / batch / night), or real Linux records."
