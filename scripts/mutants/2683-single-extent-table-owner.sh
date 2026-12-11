#!/usr/bin/env bash
# #2683 mutants of single ExtentTable ownership in carrick-softcpu-aarch64-host:
#   M1: SoftMemory::code_cache_domain drops delegation to SoftStage2.
#   M2: SoftMemory::fetch routes to read, bypassing stage-2 execute permission.
#   M3: SoftMemory::map_zero drops the has_mapped_frame idempotency guard.
#   M4: memory.rs constructs a second ExtentTable::new().
#   M5: SoftStage2::inline_ram_slots drops read-frame page alignment check.
#   M6: SoftMemory::write routes to write_gpa_bytes, bypassing stage-2 write permission.
#   M7: facade.rs adds a type-aliased stored & populated mirror ExtentTable on SoftStage2.
set -uo pipefail
repo=$(git rev-parse --show-toplevel) || exit 2
base_sha=$(git -C "$repo" rev-parse HEAD) || exit 2
mem=$repo/crates/carrick-softcpu-aarch64-host/src/memory.rs
fac=$repo/crates/carrick-softcpu-aarch64-host/src/facade.rs
out=${MUTANT_OUT:-$repo/target/mutants-2683}
mkdir -p "$out"
dirty=$(git -C "$repo" status --porcelain -- "$mem" "$fac") || exit 2
if [ -n "$dirty" ]; then
    echo "refusing: uncommitted edits in mutated files; commit them first" >&2
    exit 2
fi
restore() { git -C "$repo" checkout "$base_sha" -- "$mem" "$fac"; }
cleanup() {
    local rc=$?
    if ! restore; then
        echo "error: failed to restore mutated files to $base_sha" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT

if ! (cd "$repo" && cargo test --locked -p carrick-softcpu-aarch64-host --lib memory::tests) > "$out/baseline.log" 2>&1; then
    echo "baseline FAILED; refusing to score mutants" >&2
    exit 2
fi
echo "baseline PASS"

replace() {
    FROM=$1 TO=$2 perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$3"
}

mutate() {
    case $1 in
    M1) replace '        self.stage2.code_cache_domain()' '        None' "$mem" ;;
    M2) replace '        self.stage2.fetch(address, bytes)' '        self.stage2.read(address, bytes)' "$mem" ;;
    M3) replace '        if self.stage2.has_mapped_frame(frame) {
            return Ok(());
        }' '        let _ = self.stage2.has_mapped_frame(frame);' "$mem" ;;
    M4) replace '    pub fn new() -> Result<Self, TrapError> {
        Ok(Self {
            stage2: SoftStage2::new()?,
        })
    }' '    pub fn new() -> Result<Self, TrapError> {
        let _shadow = carrick_softmmu::ExtentTable::new();
        Ok(Self {
            stage2: SoftStage2::new()?,
        })
    }' "$mem" ;;
    M5) replace '        let resolve_read = |slot: Option<FrameGpa>| -> Option<*const [u8; PAGE_BYTES_USIZE]> {
            let frame = slot?;
            if !frame.raw().is_multiple_of(GUEST_PAGE_BYTES) {
                return None;
            }' '        let resolve_read = |slot: Option<FrameGpa>| -> Option<*const [u8; PAGE_BYTES_USIZE]> {
            let frame = slot?;' "$fac" ;;
    M6) replace '        self.stage2.write(address, bytes)' '        self.stage2.write_gpa_bytes(address.0, bytes).map_err(|_| MemoryFault { address })' "$mem" ;;
    M7) replace 'pub struct SoftStage2 {
    geometry: MappingGeometry,
    extents: ExtentTable,' 'type MirrorExtents = ExtentTable;
pub struct SoftStage2 {
    geometry: MappingGeometry,
    extents: ExtentTable,
    mirror_extents: MirrorExtents,' "$fac"
        replace '            extents,
            core,' '            extents,
            mirror_extents: MirrorExtents::new().map_err(|e| TrapError::Hypervisor(format!("mirror: {e:?}")))?,
            core,' "$fac"
        replace '        if self.extents.install(ExtentRecord::new(' '        let _ = self.mirror_extents.install(ExtentRecord::new(FrameGpa::new(extent.ipa()), extent.len().get(), OWNER));
        if self.extents.install(ExtentRecord::new(' "$fac" ;;
    *) echo "unknown mutant $1" >&2; return 2 ;;
    esac
    if git -C "$repo" diff --quiet -- "$mem" "$fac"; then
        echo "mutant $1 did not apply" >&2
        return 2
    fi
}

status=0
if [ "$#" -gt 0 ]; then mutants=("$@"); else mutants=(M1 M2 M3 M4 M5 M6 M7); fi
for m in "${mutants[@]}"; do
    if ! restore; then
        echo "error: restore before $m failed" >&2
        status=1
        break
    fi
    mutate "$m" || { status=1; continue; }
    log=$out/$m.log
    case $m in
    M1 | M2 | M3 | M5 | M6) (cd "$repo" && cargo test --locked -p carrick-softcpu-aarch64-host --lib memory::tests::soft_memory_shares_single_extent_table_domain_with_soft_stage2) > "$log" 2>&1 ;;
    M4 | M7) (cd "$repo" && cargo test --locked -p carrick-softcpu-aarch64-host --lib memory::tests::soft_stage2_is_the_only_extent_table_owner_in_crate) > "$log" 2>&1 ;;
    esac
    rc=$?
    if grep -q '^test result: FAILED' "$log" || grep -q '\.\.\. FAILED$' "$log"; then
        echo "$m KILLED ($(grep -c '\.\.\. FAILED$' "$log") failed)"
    elif [ $rc != 0 ]; then
        echo "$m NOT RUN (rc=$rc)"; status=1
    else
        echo "$m SURVIVED"; status=1
    fi
done
exit $status
