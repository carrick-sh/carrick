#!/usr/bin/env bash
# #4118 round-2 P0 #4: prove that on real soft AArch64 (`carrick-softcpu-aarch64-host`
# `--test soft_high_va`), restoring either the `is_high_va` address threshold or
# the `protections.owner().is_some()` gate in `Aarch64EngineCore::first_touch_external_va`
# fails the exact soft-carrier witness.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
engine=crates/carrick-aarch64/src/engine.rs
logs=${LOG_DIR:-$(mktemp -d)}
mkdir -p "$logs"
if [[ -n $(git status --porcelain --untracked-files=no -- "$engine") ]]; then
    echo "refusing to mutate a dirty tree" >&2
    exit 2
fi
restore() { git checkout -- "$engine"; }
trap restore EXIT

LOW_ROW=soft_low_outside_va_map_fixed_stays_lazy_and_reclaims_aliases
HIGH_ROW=soft_high_va_go_arena_map_fixed_stays_lazy_and_reclaims_aliases

run_rows() {
    cargo test --locked -p carrick-softcpu-aarch64-host --test soft_high_va -- --nocapture --test-threads=1
}
replace() {
    local file=$1 from=$2 to=$3 count
    count=$(FROM=$from perl -0ne 'print scalar(() = /\Q$ENV{FROM}\E/g)' "$file")
    [[ "$count" == 1 ]] || {
        echo "mutant pattern matched $count times in $file: $from" >&2
        exit 2
    }
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$file"
}

failed=0
base_rc=0
run_rows > "$logs/base.log" 2>&1 || base_rc=$?
if [[ "$base_rc" != 0 ]]; then
    echo "baseline: soft_high_va not green on head" >&2
    tail -n 40 "$logs/base.log" >&2
    exit 1
fi
echo "baseline: all soft_high_va tests green"

# Mutant 1: restore `is_high_va(address)` inside `first_touch_external_va`.
replace "$engine" \
    '        len > 0
            && self.external_first_touch_capable()
            && address >= carrick_mem::memory::LINUX_NULL_GUARD_END' \
    '        len > 0
            && self.external_first_touch_capable()
            && carrick_mem::memory::is_high_va(address)
            && address >= carrick_mem::memory::LINUX_NULL_GUARD_END'
rc=0
run_rows > "$logs/m_is_high_va.log" 2>&1 || rc=$?
restore
if [[ "$rc" == 0 ]]; then
    echo "mutant is_high_va: SURVIVED" >&2
    failed=1
elif grep -q "test $LOW_ROW \.\.\. FAILED" "$logs/m_is_high_va.log"; then
    echo "mutant is_high_va: killed ($LOW_ROW FAILED)"
else
    echo "mutant is_high_va: $LOW_ROW did not fail" >&2
    tail -n 30 "$logs/m_is_high_va.log" >&2
    failed=1
fi

# Mutant 2: restore `self.protections.owner().is_some()` inside `first_touch_external_va`.
replace "$engine" \
    '        len > 0
            && self.external_first_touch_capable()
            && address >= carrick_mem::memory::LINUX_NULL_GUARD_END' \
    '        len > 0
            && self.external_first_touch_capable()
            && self.protections.owner().is_some()
            && address >= carrick_mem::memory::LINUX_NULL_GUARD_END'
rc=0
run_rows > "$logs/m_owner_some.log" 2>&1 || rc=$?
restore
if [[ "$rc" == 0 ]]; then
    echo "mutant owner_some: SURVIVED" >&2
    failed=1
elif grep -q "test $HIGH_ROW \.\.\. FAILED" "$logs/m_owner_some.log" && grep -q "test $LOW_ROW \.\.\. FAILED" "$logs/m_owner_some.log"; then
    echo "mutant owner_some: killed ($HIGH_ROW and $LOW_ROW FAILED)"
else
    echo "mutant owner_some: expected rows did not fail" >&2
    tail -n 30 "$logs/m_owner_some.log" >&2
    failed=1
fi

exit "$failed"
