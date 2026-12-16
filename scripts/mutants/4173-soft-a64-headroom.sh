#!/usr/bin/env bash
# #4173 known-answer mutants for soft-aarch64-native single-build headroom and
# nested ring-image release debug-assertions scrubbing (ARM EL1 + x86 CPL0).
#   M1 el1-image: stop scrubbing CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS in nested_image_build.
#   M2 cpl0: stop scrubbing CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS in cpl0_build::nested_image_build.
#   M3 workflow: raise soft-aarch64-native timeout-minutes from 20 to 30.
#   M4 workflow: drop CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS from soft-aarch64-native env.
#   M5 workflow: reintroduce standalone `cargo build -p carrick-el1-image` in boot probe step.
#   M6 cache-warm.sh: drop CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true from linux-arm64:soft.
set -euo pipefail

if ! (git diff --quiet HEAD && git diff --cached --quiet); then
    echo "refusing to run mutants on a dirty tree" >&2
    exit 1
fi

LOG_DIR="${LOG_DIR:-${TMPDIR:-/tmp}/4173-soft-a64-headroom-mutants}"
mkdir -p "$LOG_DIR"
RESTORE_FILES=(
    crates/carrick-el1-image/build.rs
    crates/carrick-vmm-kvm/cpl0_build.rs
    scripts/ci/cache-warm.sh
    .github/workflows/ci.yml
)
PATCH="docs/ci/patches/4173-soft-aarch64-headroom.patch"
restore_all() {
    git checkout HEAD -- "${RESTORE_FILES[@]}" 2>/dev/null || true
    if git ls-files --error-unmatch "$PATCH" >/dev/null 2>&1; then
        git checkout HEAD -- "$PATCH" 2>/dev/null || true
    fi
}
trap restore_all EXIT

run_el1_witness() {
    local log="$1"
    CARGO_NET_OFFLINE=true cargo --locked --offline --config 'build.rustc-wrapper=""' \
        test --locked -p carrick-xtask --features carrick-xtask/default,carrick-xtask/impact,carrick-xtask/smoke-signed \
        --test el1_image_sysroot -- --exact nested_image_build_strips_release_debug_assertions --nocapture > "$log" 2>&1
}

run_cpl0_witness() {
    local log="$1"
    CARGO_NET_OFFLINE=true cargo --locked --offline --config 'build.rustc-wrapper=""' \
        test --locked -p carrick-vmm-kvm --test cpl0_image_inputs \
        -- --exact budget_tests::cpl0_nested_image_build_strips_release_debug_assertions --nocapture > "$log" 2>&1
}

run_ci_cache_witness() {
    local test="$1" log="$2"
    CARGO_NET_OFFLINE=true cargo --locked --offline --config 'build.rustc-wrapper=""' \
        test --locked -p carrick-xtask --features carrick-xtask/default,carrick-xtask/impact,carrick-xtask/smoke-signed \
        --test ci_cache -- --exact "$test" --nocapture > "$log" 2>&1
}

mutate() {
    local file="$1" from="$2" to="$3"
    grep -F -q -- "$from" "$file" || { echo "MUTANT-SITE-MISSING $file: $from" >&2; exit 1; }
    FROM="$from" TO="$to" perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
    ! git diff --quiet -- "$file" || { echo "MUTANT-NO-CHANGE $file" >&2; exit 1; }
}

# Baselines
run_el1_witness "$LOG_DIR/baseline-el1.log" || { echo "BASELINE-FAILED el1" >&2; exit 1; }
echo "PASS baseline el1_image_sysroot::nested_image_build_strips_release_debug_assertions"
run_cpl0_witness "$LOG_DIR/baseline-cpl0.log" || { echo "BASELINE-FAILED cpl0" >&2; exit 1; }
echo "PASS baseline cpl0_image_inputs::budget_tests::cpl0_nested_image_build_strips_release_debug_assertions"
run_ci_cache_witness soft_aarch64_native_unifies_single_release_build_within_existing_timeout "$LOG_DIR/baseline-ci-soft.log" || { echo "BASELINE-FAILED ci-soft" >&2; exit 1; }
echo "PASS baseline ci_cache::soft_aarch64_native_unifies_single_release_build_within_existing_timeout"
run_ci_cache_witness cache_warm_script_dispatches_all_shards_and_refuses_unknown_pairs "$LOG_DIR/baseline-ci-warm.log" || { echo "BASELINE-FAILED ci-warm" >&2; exit 1; }
echo "PASS baseline ci_cache::cache_warm_script_dispatches_all_shards_and_refuses_unknown_pairs"

check_killed() {
    local name="$1" rc="$2" expected="$3" log="$4"
    restore_all
    if [ "$rc" -eq 0 ]; then
        echo "SURVIVED $name (log: $log)" >&2
        exit 1
    fi
    if ! grep -F -q -- "$expected" "$log"; then
        echo "WRONG-REASON $name (rc=$rc without '$expected'; log: $log)" >&2
        exit 1
    fi
    echo "KILLED $name rc=$rc ($expected)"
}

# M1: stop scrubbing CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS in EL1 nested_image_build.
mutate crates/carrick-el1-image/build.rs \
    '.env_remove("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS");' \
    ';'
rc=0
run_el1_witness "$LOG_DIR/M1.log" || rc=$?
check_killed M1 "$rc" "expected CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS stripped from nested EL1 build" "$LOG_DIR/M1.log"

# M2: stop scrubbing CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS in CPL0 nested_image_build.
mutate crates/carrick-vmm-kvm/cpl0_build.rs \
    '.env_remove("CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS");' \
    ';'
rc=0
run_cpl0_witness "$LOG_DIR/M2.log" || rc=$?
check_killed M2 "$rc" "must env_remove(CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS)" "$LOG_DIR/M2.log"

# Helper to test workflow mutants against the effective ci.yml (whether patch is
# still pending in docs/ci/patches/ or already applied to .github/workflows/ci.yml).
apply_patch_if_pending() {
    if [ -f "$PATCH" ] && ! git apply --reverse --check "$PATCH" >/dev/null 2>&1; then
        git apply "$PATCH"
        rm -f "$PATCH"
    fi
}

# M3: raise soft-aarch64-native timeout-minutes from 20 to 30.
apply_patch_if_pending
mutate .github/workflows/ci.yml \
    $'  soft-aarch64-native:\n    name: soft aarch64 · copy-through engine (Linux ARM64)\n    runs-on: ubuntu-24.04-arm\n    timeout-minutes: 20' \
    $'  soft-aarch64-native:\n    name: soft aarch64 · copy-through engine (Linux ARM64)\n    runs-on: ubuntu-24.04-arm\n    timeout-minutes: 30'
rc=0
run_ci_cache_witness soft_aarch64_native_unifies_single_release_build_within_existing_timeout "$LOG_DIR/M3.log" || rc=$?
check_killed M3 "$rc" "must keep its existing 20-minute budget" "$LOG_DIR/M3.log"

# M4: drop CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS from soft-aarch64-native env.
apply_patch_if_pending
mutate .github/workflows/ci.yml \
    '      CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS: "true"' \
    '      # mutated: dropped CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS'
rc=0
run_ci_cache_witness soft_aarch64_native_unifies_single_release_build_within_existing_timeout "$LOG_DIR/M4.log" || rc=$?
check_killed M4 "$rc" "must enable debug assertions on its unified release build" "$LOG_DIR/M4.log"

# M5: reintroduce standalone `cargo build -p carrick-el1-image` in probe step.
apply_patch_if_pending
mutate .github/workflows/ci.yml \
    '          [ -n "${CARRICK_A64_ELF:-}" ] && [ -f "$CARRICK_A64_ELF" ] || { echo "production EL1 ELF not exported by build step" >&2; exit 1; }' \
    '          cargo build -p carrick-el1-image'
rc=0
run_ci_cache_witness soft_aarch64_native_unifies_single_release_build_within_existing_timeout "$LOG_DIR/M5.log" || rc=$?
check_killed M5 "$rc" "must reuse CARRICK_A64_ELF" "$LOG_DIR/M5.log"

# M6: drop CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true in scripts/ci/cache-warm.sh linux-arm64:soft.
mutate scripts/ci/cache-warm.sh \
    '        CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \' \
    '        env \'
rc=0
run_ci_cache_witness cache_warm_script_dispatches_all_shards_and_refuses_unknown_pairs "$LOG_DIR/M6.log" || rc=$?
check_killed M6 "$rc" "must warm exact release+debug-assertions soft-aarch64-native union" "$LOG_DIR/M6.log"

echo "ALL 6 MUTANTS KILLED"
