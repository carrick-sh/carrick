#!/usr/bin/env bash
# Single-site removal mutant runner for #4078 Factor #1: shared 4,096-entry
# heap-boxed BlockCache L1 + shared block_cache_l1_hash (soft-x86 & soft-a64)
# and 65,536-slot TargetTable (CHAIN_INDEX_BITS=16, CHAIN_PAGE_XOR_SHIFT=16,
# zero-sentinel occupied_pos swap-remove).
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

if [[ -n $(git status --porcelain --untracked-files=no) ]]; then
    echo "refusing dirty tree before mutant run" >&2
    exit 2
fi

LOG_DIR=${LOG_DIR:-/tmp/4078-factor1-mutants}
mkdir -p "$LOG_DIR"

TOUCHED=(
    crates/carrick-softmmu/src/block_cache.rs
    crates/carrick-softcpu-x86/src/cpu.rs
    crates/carrick-softcpu-aarch64/src/dispatch.rs
    crates/carrick-softcpu-aarch64/src/translate.rs
)

restore() {
    git checkout -- "${TOUCHED[@]}"
}
trap restore EXIT

replace_once() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, 'r', encoding='utf-8') as f:
    src = f.read()
count = src.count(old)
if count != 1:
    raise SystemExit(f"{path}: expected 1 match for {old!r}, found {count}")
with open(path, 'w', encoding='utf-8') as f:
    f.write(src.replace(old, new, 1))
PY
}

expect_killed() {
    local name="$1"; shift
    local pattern="$1"; shift
    local log="$LOG_DIR/${name}.log"
    echo "=== ${name}: $* ==="
    set +e
    "$@" >"$log" 2>&1
    local rc=$?
    set -e
    echo "${name} rc=${rc}"
    if [[ $rc -eq 0 ]]; then
        echo "MUTANT SURVIVED: ${name} (rc=0)" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq -- "$pattern" "$log"; then
        echo "MUTANT FAILED FOR UNEXPECTED REASON: ${name} (missing: ${pattern})" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    echo "KILLED: ${name} (matched: ${pattern})"
}

# F1: revert shared BLOCK_CACHE_L1_BITS from 12 (4,096) back to 8 (256).
replace_once crates/carrick-softmmu/src/block_cache.rs \
    "pub const BLOCK_CACHE_L1_BITS: u32 = 12;" \
    "pub const BLOCK_CACHE_L1_BITS: u32 = 8;"
expect_killed F1_l1_256_softmmu \
    "4K BlockCache L1 must achieve >=70% steady-state hit rate on 2,048 hot blocks" \
    cargo test --locked -p carrick-softmmu --lib -- --exact block_cache::tests::l1_holds_2048_hot_blocks_without_thrashing_and_stats_are_sealed
expect_killed F1_l1_256_a64 \
    "soft-a64 DispatchCache L1 must hit >=75% on 1,024 hot blocks" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::dispatch_cache_l1_holds_1024_hot_blocks_without_thrashing
if [[ $(uname -s)/$(uname -m) == Linux/x86_64 ]]; then
    expect_killed F1_l1_256_x86 \
        "soft-x86 BlockCache L1 must hit >=70% on 1,024 indirect targets" \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_level0 -- --exact indirect_dispatch_of_1024_targets_hits_4k_block_cache_l1
fi
restore

# F2 (x86 host): revert soft-x86 block_key_hash to >> 56 (truncating 4K L1 to 256 buckets).
if [[ $(uname -s)/$(uname -m) == Linux/x86_64 ]]; then
    replace_once crates/carrick-softcpu-x86/src/cpu.rs \
        "const fn block_key_hash(rip: u64, mode: ModeKey) -> usize {
    block_cache_l1_hash(rip, mode.0)
}" \
        "const fn block_key_hash(rip: u64, mode: ModeKey) -> usize {
    ((rip ^ mode.0.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as usize
}"
    expect_killed F2_x86_hash_shift_56 \
        "soft-x86 BlockCache L1 must hit >=70% on 1,024 indirect targets" \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_level0 -- --exact indirect_dispatch_of_1024_targets_hits_4k_block_cache_l1
    restore
fi

# F3: revert soft-a64 dispatch key_hash to >> 56 (truncating 4K L1 to 256 buckets).
replace_once crates/carrick-softcpu-aarch64/src/dispatch.rs \
    "            let key_hash = block_cache_l1_hash(cpu.pc.0, u64::from(key.el1));" \
    "            let key_hash = ((cpu.pc.0.wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 56) as usize;"
expect_killed F3_a64_hash_shift_56 \
    "soft-a64 DispatchCache L1 must hit >=75% on 1,024 hot blocks" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact dispatch::tests::dispatch_cache_l1_holds_1024_hot_blocks_without_thrashing
restore

# F4: revert soft-a64 CHAIN_INDEX_BITS from 16 (65,536) back to 12 (4,096).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "    pub const CHAIN_INDEX_BITS: u32 = 16;" \
    "    pub const CHAIN_INDEX_BITS: u32 = 12;"
expect_killed F4_chain_bits_12_unit \
    "chain target table must hold at least 65536 slots" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::chain_table_holds_65536_slots_and_folds_16bit_pages
if [[ $(uname -s)/$(uname -m) == Linux/aarch64 ]]; then
    expect_killed F4_chain_bits_12_arm64 \
        "8,192-block loop must only suffer cold table misses in 64K TargetTable" \
        cargo test --locked -p carrick-softcpu-aarch64-host --test inline_pair_span -- --exact chain_table_holds_8192_hot_blocks_without_thrashing
fi
restore

# F5: revert CHAIN_PAGE_XOR_SHIFT from 16 back to 14 (leaves upper 16-bit fold gap).
replace_once crates/carrick-softcpu-aarch64/src/translate.rs \
    "    pub const CHAIN_PAGE_XOR_SHIFT: u32 = 16;" \
    "    pub const CHAIN_PAGE_XOR_SHIFT: u32 = 14;"
expect_killed F5_page_xor_shift_14 \
    "chain target table must fold bits [18..34) into [2..18) via CHAIN_PAGE_XOR_SHIFT == 16" \
    cargo test --locked -p carrick-softcpu-aarch64 --lib -- --exact translate::inline_pair_tests::chain_table_holds_65536_slots_and_folds_16bit_pages
restore

# F6: omit occupied_pos swap-remove update in TargetTable::unlink_where.
replace_once crates/carrick-softmmu/src/block_cache.rs \
    "                self.occupied.swap_remove(pos);
                if let Some(&moved) = self.occupied.get(pos) {
                    self.occupied_pos[moved] = (pos + 1) as u32;
                }" \
    "                self.occupied.swap_remove(pos);"
expect_killed F6_target_table_swap_remove_pos \
    "target_table_64k_unlink_all_and_swap_remove_unlink_where" \
    cargo test --locked -p carrick-softmmu --lib -- --exact block_cache::tests::target_table_64k_unlink_all_and_swap_remove_unlink_where
restore

# F7: omit L1 seeding in BlockCache::insert_hashed_link.
replace_once crates/carrick-softmmu/src/block_cache.rs \
    "        if link != BlockLink::NONE {
            self.l1[hash & BLOCK_CACHE_L1_MASK].set(link.0);
        }" \
    "        let _ = hash;"
expect_killed F7_insert_hashed_skip_seed_softmmu \
    "insert_hashed must seed L1 slots for immediate first-pass hits" \
    cargo test --locked -p carrick-softmmu --lib -- --exact block_cache::tests::insert_hashed_seeds_l1_on_first_lookup
if [[ $(uname -s)/$(uname -m) == Linux/x86_64 ]]; then
    expect_killed F7_insert_hashed_skip_seed_x86 \
        "soft-x86 BlockCache L1 must hit >=70% on 1,024 indirect targets" \
        cargo test --locked -p carrick-softcpu-x86 --test softcpu_level0 -- --exact indirect_dispatch_of_1024_targets_hits_4k_block_cache_l1
fi
restore

echo "ALL #4078 FACTOR #1 (4K L1 + 64K TARGET TABLE) SINGLE-SITE MUTANTS KILLED"
