//! AArch64 translation geometry, fork census, copy, and rollback tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use carrick_core::mm::fork::{
    ForkCensus, ForkChildRoot, ForkError, ForkParentRoot, ForkScratch, ForkTableCursor, Mapping,
    MappingInheritancePolicy, Policy, PreparedOwnerFork, census_table, copy_table, rollback,
};
use carrick_core_abi::{
    El1MmHandle, PortalForkCustody, PortalForkRequest, PortalForkTableArena, PortalOperation,
    ReservationGeneration, ReservationMm, ReservationNodeFlags, ReservationProtection,
    ReservationRange,
};
use carrick_mmu_core::aarch64::descriptor_txn::{DescriptorRefusal, LiveDescriptorWords};
use carrick_mmu_core::aarch64::owner_fork::{
    GRANULE_SIZE, IDENTITY_PAGE_BASE, IDENTITY_PAGE_OFFSET, IDENTITY_PAGE_SIZE,
    KERNEL_CONTROL_BASE, KERNEL_CONTROL_SPAN, LEVELS, SHIFTS, STAGE1_TABLES_ALIAS_BASE,
    STAGE1_TABLES_ALIAS_OFFSET, STAGE1_TABLES_PRIMARY_SIZE, VA_BITS,
};
use carrick_mmu_core::owner_mmu::{Aarch64Mmu, OwnerForkMmu};
use core::num::NonZeroU64;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

// AArch64 descriptor bits
// Hardware bits (matching memory.rs / aarch64.rs)
const TYPE_TABLE_OR_PAGE: u64 = 0b11;
const TYPE_BLOCK: u64 = 0b01;
const AP_RW: u64 = 0b01 << 6;
const AP_RO: u64 = 0b11 << 6;
const SH_IS: u64 = 0b11 << 8;
const AF: u64 = 1 << 10;
const NON_GLOBAL: u64 = 1 << 11;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

// Software bits (matching aarch64.rs)
const SW_EL1_COW: u64 = 1 << 55;
const SW_EL1_PRIVATE: u64 = 1 << 56;
const SW_EL1_MAY_WRITE: u64 = 1 << 57;

const USER_BLOCK_FLAGS: u64 = PXN | AF | SH_IS | AP_RW | TYPE_BLOCK;
const USER_PAGE_FLAGS: u64 = PXN | AF | SH_IS | AP_RW | TYPE_TABLE_OR_PAGE;
const KERNEL_PAGE_FLAGS: u64 = UXN | AF | SH_IS | TYPE_TABLE_OR_PAGE;

struct TestMemory {
    words: Mutex<BTreeMap<u64, u64>>,
}

impl TestMemory {
    fn new() -> Self {
        Self {
            words: Mutex::new(BTreeMap::new()),
        }
    }

    fn store(&self, addr: u64, val: u64) {
        self.words.lock().unwrap().insert(addr, val);
    }

    fn snapshot(&self) -> BTreeMap<u64, u64> {
        self.words.lock().unwrap().clone()
    }
}

impl LiveDescriptorWords for TestMemory {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        Ok(self.words.lock().unwrap().get(&pa).copied().unwrap_or(0))
    }

    fn compare_exchange(
        &self,
        pa: u64,
        before: u64,
        after: u64,
    ) -> Result<bool, DescriptorRefusal> {
        let mut map = self.words.lock().unwrap();
        let val = map.entry(pa).or_insert(0);
        if *val == before {
            *val = after;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
        self.store(pa, value);
        Ok(())
    }

    fn publish_barrier(&self) {}
    fn invalidate_range(&self, _va: u64, _len: u64) {}
}

#[derive(Clone)]
struct TestChildRoot {
    incarnation: u64,
    admitted: bool,
    authorized: bool,
    origin: Arc<Mutex<Option<PortalForkRequest>>>,
    finished: bool,
    retired: Arc<AtomicBool>,
}

impl ForkChildRoot for TestChildRoot {
    fn incarnation(&self) -> u64 {
        self.incarnation
    }
    fn is_admitted(&self) -> bool {
        self.admitted
    }
    fn fork_write_authorized(&mut self, _sequence: Option<NonZeroU64>) -> bool {
        self.authorized
    }
    fn authenticate_fork_origin(&mut self, request: PortalForkRequest) -> bool {
        self.origin.lock().unwrap().is_some_and(|o| o == request)
    }
    fn set_fork_origin(&mut self, request: PortalForkRequest) -> Result<(), ForkError> {
        *self.origin.lock().unwrap() = Some(request);
        Ok(())
    }
    fn clear_fork_origin(&mut self) {
        *self.origin.lock().unwrap() = None;
    }
    fn publish_fork_child(&mut self, _request: PortalForkRequest) -> Result<(), ForkError> {
        Ok(())
    }
    fn finish_fork_publication(&mut self, _operation: PortalOperation) -> Result<(), ForkError> {
        self.finished = true;
        Ok(())
    }
    fn retire(self) -> Result<(), ForkError> {
        self.retired.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Clone)]
struct TestParentRoot {
    incarnation: u64,
    generation: Arc<Mutex<ReservationGeneration>>,
    sequence: u64,
    ready: bool,
    authorized: bool,
    finished: bool,
}

impl ForkParentRoot<TestChildRoot> for TestParentRoot {
    fn incarnation(&self) -> u64 {
        self.incarnation
    }
    fn generation(&self) -> ReservationGeneration {
        *self.generation.lock().unwrap()
    }
    fn operation_sequence(&self) -> u64 {
        self.sequence
    }
    fn fork_ready(&mut self) -> bool {
        self.ready
    }
    fn fork_write_authorized(&mut self, _sequence: Option<NonZeroU64>) -> bool {
        self.authorized
    }
    fn reserve_fork_certificate(&mut self, _request: PortalForkRequest) -> Result<(), ForkError> {
        Ok(())
    }
    fn clone_into(&mut self, _child: &mut TestChildRoot) -> Result<(), ForkError> {
        Ok(())
    }
    fn publish_fork_parent(
        &mut self,
        _request: PortalForkRequest,
    ) -> Result<ReservationGeneration, ForkError> {
        let mut current_gen = self.generation.lock().unwrap();
        let next = ReservationGeneration::new(current_gen.raw() + 1).unwrap();
        *current_gen = next;
        Ok(next)
    }
    fn finish_fork_publication(&mut self, _operation: PortalOperation) -> Result<(), ForkError> {
        self.finished = true;
        Ok(())
    }
    fn commit_fork_generation(&mut self) -> Result<ReservationGeneration, ForkError> {
        let mut current_gen = self.generation.lock().unwrap();
        let next = ReservationGeneration::new(current_gen.raw() + 1).unwrap();
        *current_gen = next;
        Ok(next)
    }
}

struct LinuxForkPolicy;

impl MappingInheritancePolicy for LinuxForkPolicy {
    fn inheritance_policy(&self, mapping: &Mapping) -> Policy {
        if mapping.flags.contains(ReservationNodeFlags::DONTFORK) {
            Policy::Omit
        } else if mapping.flags.contains(ReservationNodeFlags::WIPEONFORK) {
            Policy::Wipe
        } else if mapping.flags.contains(ReservationNodeFlags::PRIVATE) {
            Policy::Private
        } else {
            Policy::Keep
        }
    }

    fn is_shared(&self, mapping: &Mapping) -> bool {
        !mapping.flags.contains(ReservationNodeFlags::PRIVATE)
    }
}

fn sample_arm_request(parent_gen: u64) -> PortalForkRequest {
    PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::new(1).unwrap(),
            mm: ReservationMm::new(10).unwrap(),
            incarnation: NonZeroU64::new(1).unwrap(),
            sequence: NonZeroU64::new(1).unwrap(),
        },
        parent_generation: ReservationGeneration::new(parent_gen).unwrap(),
        child_mm: ReservationMm::new(20).unwrap(),
        child_tables: PortalForkTableArena::new(0x40_0000, 0x4_0000).unwrap(),
        parent_tables: PortalForkTableArena::new(0x50_0000, 0x4_0000).unwrap(),
        kernel_control_ipa: 0x60_0000,
    }
}

fn sample_child_handle(mm: u64) -> El1MmHandle {
    unsafe {
        El1MmHandle::from_admitted_owner(
            NonZeroU64::new(1).unwrap(),
            ReservationMm::new(mm).unwrap(),
            NonZeroU64::new(1).unwrap(),
        )
    }
}

#[test]
fn test_arm_translation_regime_facts() {
    // Citations for authoritative ARM translation geometry:
    // TCR_EL1: crates/carrick-mem/src/arch_sysregs.rs:43-58
    // Kernel region: crates/carrick-mem/src/memory.rs:220-222
    // Memory layout: crates/carrick-mem/src/memory.rs:3369-3540
    assert_eq!(VA_BITS, 48);
    assert_eq!(GRANULE_SIZE, 4096);
    assert_eq!(LEVELS, 4);
    assert_eq!(SHIFTS, [39, 30, 21, 12]);
    assert_eq!(KERNEL_CONTROL_BASE, 180 << 30);
    assert_eq!(KERNEL_CONTROL_SPAN, 1 << 21);
    assert_eq!(STAGE1_TABLES_ALIAS_BASE, KERNEL_CONTROL_BASE + 0x2_0000);
    assert_eq!(STAGE1_TABLES_PRIMARY_SIZE, 0x1C_0000);
    assert_eq!(IDENTITY_PAGE_BASE, KERNEL_CONTROL_BASE + 0x1E_4000);
    assert_eq!(IDENTITY_PAGE_SIZE, 0x4000);
    assert_eq!(Aarch64Mmu::ADDRESS_MASK, 0x0000_ffff_ffff_f000);
    assert!(!Aarch64Mmu::is_shared_root_entry(0));
    assert!(!Aarch64Mmu::is_shared_root_entry(511));
}

#[test]
fn test_arm_fork_geometry_and_cow_lifecycle() {
    let req = sample_arm_request(1);
    let mem = TestMemory::new();

    // Four-level table hierarchy using authoritative geometry:
    // L0: 512 GiB / entry (shift 39)
    // L1: 1 GiB / entry (shift 30)
    // L2: 2 MiB / entry (shift 21)
    // L3: 4 KiB / entry (shift 12)
    let root_pa = 0x10_0000;
    let l1_pa = 0x10_1000;
    let l2_user_pa = 0x10_2000;
    let l2_kernel_pa = 0x10_3000;
    let l3_user_pa = 0x10_4000;
    let l3_kernel_pa = 0x10_5000;

    // L0[0] -> L1
    mem.store(root_pa, l1_pa | TYPE_TABLE_OR_PAGE);

    // L1[0] -> L2 user table (covers 0..1 GiB)
    mem.store(l1_pa, l2_user_pa | TYPE_TABLE_OR_PAGE);

    // L1[180] -> L2 kernel table (covers 180 GiB = KERNEL_CONTROL_BASE)
    let kernel_l1_idx = (KERNEL_CONTROL_BASE >> SHIFTS[1]) as usize;
    assert_eq!(kernel_l1_idx, 180);
    mem.store(
        l1_pa + kernel_l1_idx as u64 * 8,
        l2_kernel_pa | TYPE_TABLE_OR_PAGE,
    );

    // L2 user table:
    // Entry 0 (VA 0..2 MiB) -> L3 user table
    mem.store(l2_user_pa, l3_user_pa | TYPE_TABLE_OR_PAGE);
    // Entry 1 (VA 2 MiB..4 MiB) -> A VALID BLOCK DESCRIPTOR!
    let block_va = 1u64 << SHIFTS[2]; // 0x20_0000 (2 MiB)
    let block_output = 0x70_0000;
    let original_block = block_output | USER_BLOCK_FLAGS | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE;
    mem.store(l2_user_pa + 8, original_block);

    // L3 user table:
    // Entry 16 (VA 0x1_0000, 64 KiB) -> A PRIVATE ANONYMOUS LEAF
    let priv_va = 0x1_0000u64;
    let priv_output = 0x80_0000;
    let original_priv_leaf = priv_output | USER_PAGE_FLAGS | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE;
    mem.store(l3_user_pa + 16 * 8, original_priv_leaf);

    // Entry 17 (VA 0x1_1000, 68 KiB) -> A SHARED/GLOBAL MAPPING
    let shared_va = 0x1_1000u64;
    let shared_output = 0x80_1000;
    let original_shared_leaf = shared_output | USER_PAGE_FLAGS;
    mem.store(l3_user_pa + 17 * 8, original_shared_leaf);

    // L2 kernel table:
    // Entry 0 covers KERNEL_CONTROL_BASE (0x2D_0000_0000..0x2D_0020_0000) -> L3 kernel table
    mem.store(l2_kernel_pa, l3_kernel_pa | TYPE_TABLE_OR_PAGE);

    // L3 kernel table:
    // Stage-1 tables alias entry
    let alias_idx = (STAGE1_TABLES_ALIAS_OFFSET >> SHIFTS[3]) as usize; // 32
    let alias_output = 0x90_0000;
    mem.store(
        l3_kernel_pa + alias_idx as u64 * 8,
        alias_output | KERNEL_PAGE_FLAGS,
    );

    // Identity page entry
    let identity_idx = (IDENTITY_PAGE_OFFSET >> SHIFTS[3]) as usize; // 484
    let identity_output = 0x95_0000;
    mem.store(
        l3_kernel_pa + identity_idx as u64 * 8,
        identity_output | KERNEL_PAGE_FLAGS,
    );

    // Mappings setup
    let mappings = vec![
        Mapping {
            range: ReservationRange::new(priv_va, priv_va + 4096).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            anonymous: true,
            flags: ReservationNodeFlags::PRIVATE,
            generation: ReservationGeneration::new(1).unwrap(),
            host_backing: None,
        },
        Mapping {
            range: ReservationRange::new(shared_va, shared_va + 4096).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            anonymous: false,
            flags: ReservationNodeFlags::EMPTY,
            generation: ReservationGeneration::new(1).unwrap(),
            host_backing: None,
        },
        Mapping {
            range: ReservationRange::new(block_va, block_va + (1 << SHIFTS[2])).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            anonymous: true,
            flags: ReservationNodeFlags::PRIVATE,
            generation: ReservationGeneration::new(1).unwrap(),
            host_backing: None,
        },
    ];

    // 1. Run census
    let mut census = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        &mappings,
        root_pa,
        0,
        0,
        &mut census,
    )
    .unwrap();

    // 2. Run copy
    let mut scratch = ForkScratch::bounded(
        req,
        mappings.len(),
        census.child,
        census.parent,
        census.live,
        census.custody,
    )
    .unwrap();
    scratch.mappings = mappings;

    let pre_fork_memory = mem.snapshot();

    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        req,
        &mut scratch,
        ForkTableCursor {
            table: root_pa,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();

    // Assert exact census counts
    assert_eq!(scratch.child_used, census.child, "child table budget exact");
    assert_eq!(
        scratch.parent_used, census.parent,
        "parent table budget exact"
    );
    assert_eq!(scratch.reads.len(), census.live, "live reads budget exact");
    assert_eq!(scratch.custody.len(), census.custody, "custody count exact");

    // Assert child tables are distinct from parent tables
    let child_arena_start = req.child_tables.base;
    let child_arena_end = child_arena_start + req.child_tables.len;
    fn check_child_table(
        table_offset: usize,
        level: usize,
        scratch: &ForkScratch,
        child_arena_start: u64,
        child_arena_end: u64,
    ) {
        for i in 0..512 {
            let word = scratch.child[table_offset + i];
            if level < 3 && Aarch64Mmu::is_table(word, level) {
                let next_table = word & Aarch64Mmu::ADDRESS_MASK;
                assert!(
                    next_table >= child_arena_start && next_table < child_arena_end,
                    "child table word at index {} must point to child arena: {:#x}",
                    table_offset + i,
                    next_table
                );
                assert!(
                    !(0x10_0000..=0x10_6000).contains(&next_table),
                    "child table pointer must be distinct from parent table addresses"
                );
                let next_offset = ((next_table - child_arena_start) / 8) as usize;
                check_child_table(
                    next_offset,
                    level + 1,
                    scratch,
                    child_arena_start,
                    child_arena_end,
                );
            }
        }
    }
    check_child_table(0, 0, &scratch, child_arena_start, child_arena_end);

    // Assert private leaves are COW-armed in parent edits and child table:
    // L3 private page:
    let priv_edit = scratch
        .edits
        .iter()
        .find(|e| e.pa == l3_user_pa + 16 * 8)
        .expect("private leaf edit recorded");
    assert_eq!(priv_edit.before, original_priv_leaf);
    assert_eq!(
        priv_edit.after & AP_RO,
        AP_RO,
        "parent private leaf armed read-only"
    );
    assert_ne!(
        priv_edit.after & SW_EL1_COW,
        0,
        "parent private leaf has SW_EL1_COW"
    );
    assert_ne!(
        priv_edit.after & NON_GLOBAL,
        0,
        "parent private leaf has NON_GLOBAL"
    );

    // L2 private block: armed in place, at block granularity. Its first COW
    // write splits it; fork links no table for it (#2276).
    let block_edit = scratch
        .edits
        .iter()
        .find(|e| e.pa == l2_user_pa + 8)
        .expect("private block edit recorded");
    assert_eq!(block_edit.before, original_block);
    assert_eq!(
        block_edit.after & TYPE_TABLE_OR_PAGE,
        0b01,
        "parent private block stays a block"
    );
    assert_eq!(
        block_edit.after & AP_RO,
        AP_RO,
        "parent private block armed read-only"
    );
    assert_ne!(
        block_edit.after & SW_EL1_COW,
        0,
        "parent private block has SW_EL1_COW"
    );
    assert_ne!(
        block_edit.after & SW_EL1_PRIVATE,
        0,
        "parent private block keeps EL1-private authority"
    );
    assert_ne!(
        block_edit.after & NON_GLOBAL,
        0,
        "parent private block has NON_GLOBAL"
    );

    // Assert shared leaf is NOT edited in parent
    assert!(
        !scratch.edits.iter().any(|e| e.pa == l3_user_pa + 17 * 8),
        "shared leaf must not have parent edits"
    );

    // Assert custody records
    assert!(
        scratch.custody.iter().any(|c| matches!(c, PortalForkCustody::Frame { ipa, shared: false, .. } if *ipa == priv_output)),
        "private page frame custody retained"
    );
    assert!(
        scratch.custody.iter().any(|c| matches!(c, PortalForkCustody::Frame { ipa, shared: true, .. } if *ipa == shared_output)),
        "shared page frame custody retained"
    );
    assert!(
        scratch.custody.iter().any(|c| matches!(c, PortalForkCustody::StructuralCopy { source_ipa, destination_ipa, len, .. }
            if *source_ipa == identity_output
                && *destination_ipa == req.kernel_control_ipa + IDENTITY_PAGE_OFFSET
                && *len == 4096)),
        "identity page structural copy custody retained"
    );

    // Publish fork
    let child_retired = Arc::new(AtomicBool::new(false));
    let child_root = TestChildRoot {
        incarnation: 1,
        admitted: false,
        authorized: true,
        origin: Arc::new(Mutex::new(None)),
        finished: false,
        retired: child_retired.clone(),
    };
    let parent_root = TestParentRoot {
        incarnation: 1,
        generation: Arc::new(Mutex::new(ReservationGeneration::new(1).unwrap())),
        sequence: 1,
        ready: true,
        authorized: true,
        finished: false,
    };
    let prepared = PreparedOwnerFork::<Aarch64Mmu>::new(req, root_pa, scratch.clone());
    let unpublished = prepared
        .publish(
            &mem,
            parent_root.clone(),
            child_root.clone(),
            sample_child_handle(20),
        )
        .unwrap();

    // Verify parent edits are live
    assert_eq!(mem.load(l3_user_pa + 16 * 8).unwrap(), priv_edit.after);
    assert_eq!(mem.load(l2_user_pa + 8).unwrap(), block_edit.after);

    // Abort and test rollback
    let mut abort_child = unpublished;
    abort_child.abort(&mem, parent_root, child_root).unwrap();

    // Bit-for-bit restoration check
    let post_rollback_memory = mem.snapshot();
    for (addr, original_word) in &pre_fork_memory {
        let current_word = post_rollback_memory.get(addr).copied().unwrap_or(0);
        assert_eq!(
            current_word, *original_word,
            "rollback must restore parent memory bit-for-bit at {addr:#x}: expected {original_word:#x}, found {current_word:#x}"
        );
    }
}

#[test]
fn test_arm_fork_break_before_make_on_block_split() {
    let req = sample_arm_request(1);
    let mem = TestMemory::new();

    let root_pa = 0x10_0000;
    let l1_pa = 0x10_1000;
    let l2_pa = 0x10_2000;

    mem.store(root_pa, l1_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l1_pa, l2_pa | TYPE_TABLE_OR_PAGE);

    // Block descriptor at L2 covering 0..2 MiB
    let block_desc = 0x70_0000 | USER_BLOCK_FLAGS;
    mem.store(l2_pa, block_desc);

    // Partial private mapping covering only 0x1_0000..0x2_0000 (forces Policy::Mixed on the 2 MiB block)
    let mappings = vec![Mapping {
        range: ReservationRange::new(0x1_0000, 0x1_0000 + 4096).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        anonymous: true,
        flags: ReservationNodeFlags::PRIVATE,
        generation: ReservationGeneration::new(1).unwrap(),
        host_backing: None,
    }];

    let mut census = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        &mappings,
        root_pa,
        0,
        0,
        &mut census,
    )
    .unwrap();

    let mut scratch = ForkScratch::bounded(
        req,
        mappings.len(),
        census.child,
        census.parent,
        census.live,
        census.custody,
    )
    .unwrap();
    scratch.mappings = mappings;

    let pre_fork_memory = mem.snapshot();

    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        req,
        &mut scratch,
        ForkTableCursor {
            table: root_pa,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();

    // Verify BBM entry was generated for the block-to-table transition in parent
    let bbm_edit = scratch
        .edits
        .iter()
        .find(|e| e.pa == l2_pa)
        .expect("parent edit for split block");
    assert_eq!(bbm_edit.before, block_desc);
    assert!(
        Aarch64Mmu::is_table(bbm_edit.after, 2),
        "after must be table descriptor"
    );
    assert_eq!(
        bbm_edit.bbm_len,
        1 << SHIFTS[2],
        "BBM length must equal block span (2 MiB)"
    );
    assert_eq!(bbm_edit.bbm_va, 0);

    // Apply edits to parent memory so rollback can roll them back
    for edit in &scratch.edits {
        mem.store(edit.pa, edit.after);
    }

    // Rollback test
    rollback::<Aarch64Mmu, _>(&mem, &scratch.edits).unwrap();
    let post_rollback_memory = mem.snapshot();
    for (addr, original_word) in &pre_fork_memory {
        let current_word = post_rollback_memory.get(addr).copied().unwrap_or(0);
        assert_eq!(
            current_word, *original_word,
            "BBM rollback must restore parent memory bit-for-bit at {addr:#x}"
        );
    }
}

/// #2276 P0-1: a block fork must split (a mixed policy) links its new
/// tables with table attributes only. Leaf upper bits mean other things in
/// a table descriptor: leaf bit 59 is PXNTable, and APTable/XNTable would
/// restrict every page under the table.
#[test]
fn arm_fork_split_tables_never_inherit_leaf_upper_bits() {
    const PBHA0: u64 = 1 << 59;
    let req = sample_arm_request(1);
    let mem = TestMemory::new();
    let [root_pa, l1_pa, l2_pa] = [0x10_0000, 0x10_1000, 0x10_2000];
    mem.store(root_pa, l1_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l1_pa, l2_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l2_pa, 0x70_0000 | USER_BLOCK_FLAGS | UXN | PBHA0);
    let mappings = vec![Mapping {
        range: ReservationRange::new(0x1_0000, 0x1_0000 + 4096).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        anonymous: true,
        flags: ReservationNodeFlags::PRIVATE,
        generation: ReservationGeneration::new(1).unwrap(),
        host_backing: None,
    }];
    let mut census = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        &mappings,
        root_pa,
        0,
        0,
        &mut census,
    )
    .unwrap();
    let mut scratch = ForkScratch::bounded(
        req,
        mappings.len(),
        census.child,
        census.parent,
        census.live,
        census.custody,
    )
    .unwrap();
    scratch.mappings = mappings;
    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        req,
        &mut scratch,
        ForkTableCursor {
            table: root_pa,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();
    let parent = scratch
        .edits
        .iter()
        .find(|edit| edit.pa == l2_pa)
        .expect("parent edit for the split block")
        .after;
    assert_eq!(
        parent & !Aarch64Mmu::ADDRESS_MASK,
        TYPE_TABLE_OR_PAGE,
        "parent split table descriptor: {parent:#x}"
    );
    // The child's L2 table is its third (root, L1, L2); entry 0 is the split.
    let child = scratch.child[2 * 512];
    assert!(Aarch64Mmu::is_table(child, 2));
    assert_eq!(
        child & !Aarch64Mmu::ADDRESS_MASK,
        TYPE_TABLE_OR_PAGE,
        "child split table descriptor: {child:#x}"
    );
}

/// #3415: what a native child inherits for a page the parent's host left
/// absent on a host-owned stage-1 (soft-a64), where hiding a page clears
/// only VALID and keeps its identity output.
///
/// The word alone does not say whether that frame holds bytes the parent
/// stored (a written page made `PROT_NONE`) or none (first-touch arming of a
/// fresh page), so only the host's untouched tag lets the child take its own
/// first touch. A private page without it keeps the word, on which the
/// child's `mprotect` or first touch is refused: never zeros for the
/// parent's bytes. Inside a shared mapping with no host source the child
/// shares the frame: the output published valid with the mapping's
/// protection, under shared frame custody, as a touched page's is; a shared
/// mapping that grants no access, or one with a host source, keeps the word.
/// Past every mapping (an untouched `[heap]` page) it is inherited as it is.
/// A block partly inside a shared mapping is split in the child only, and
/// the parent keeps every word.
#[test]
fn arm_fork_child_inherits_absent_leaves_by_their_evidence() {
    const VALID: u64 = 1;
    let req = sample_arm_request(1);
    let mem = TestMemory::new();
    let [root_pa, l1_pa, l2_pa, l3_pa] = [0x10_0000, 0x10_1000, 0x10_2000, 0x10_3000];
    mem.store(root_pa, l1_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l1_pa, l2_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l2_pa, l3_pa | TYPE_TABLE_OR_PAGE);
    // The word the host's first-touch arming leaves: VALID clear, the
    // identity output and every other attribute kept, nG set.
    let armed = |va: u64| (va | USER_PAGE_FLAGS | UXN | NON_GLOBAL) & !VALID;
    let armed_block = |va: u64| (va | USER_BLOCK_FLAGS | UXN | NON_GLOBAL) & !VALID;
    // The tag the host adds where nothing stored to the page
    // (`UntouchedTag::Set`; the mmu-core witness pins the bit).
    const UNTOUCHED: u64 = 1 << 62;
    let page = |index: u64| index * GRANULE_SIZE;
    // L3[1], L3[2]: untouched private pages, RW and PROT_NONE. L3[3]: a
    // shared RW page. L3[4], L3[9]: private pages without the tag, PROT_NONE
    // (written, then made inaccessible) and RW (its only store was the
    // host's). L3[5]: past every mapping. L3[6]: a shared read-only page.
    // L3[7]: a shared PROT_NONE page. L3[8]: a shared page with a host
    // source.
    for index in 1..=9 {
        let tag = if index <= 2 { UNTOUCHED } else { 0 };
        mem.store(l3_pa + index * 8, armed(page(index)) | tag);
    }
    // L2[1]: a 2 MiB block whose second page a shared mapping covers and
    // third a private one. L2[2], L2[3]: 2 MiB blocks wholly inside a
    // private mapping, untouched and not known to be.
    let block_va = 1u64 << SHIFTS[2];
    mem.store(l2_pa + 8, armed_block(block_va));
    mem.store(l2_pa + 2 * 8, armed_block(2 << SHIFTS[2]) | UNTOUCHED);
    mem.store(l2_pa + 3 * 8, armed_block(3 << SHIFTS[2]));
    let mapping = |start: u64, len: u64, protection, flags| Mapping {
        range: ReservationRange::new(start, start + len).unwrap(),
        protection,
        anonymous: true,
        flags,
        generation: ReservationGeneration::new(1).unwrap(),
        host_backing: None,
    };
    let private = ReservationNodeFlags::ANONYMOUS_PRIVATE;
    let shared = ReservationNodeFlags::SHARED_ANONYMOUS;
    let rw = ReservationProtection::READ_WRITE;
    let mut sourced = mapping(page(8), GRANULE_SIZE, rw, ReservationNodeFlags::FILE);
    sourced.host_backing = Some(carrick_core_abi::HostBackingIdentity::new(
        NonZeroU64::new(7).unwrap(),
        NonZeroU64::new(1).unwrap(),
        0,
    ));
    let mappings = vec![
        mapping(page(1), GRANULE_SIZE, rw, private),
        mapping(page(2), GRANULE_SIZE, ReservationProtection::NONE, private),
        mapping(page(3), GRANULE_SIZE, rw, shared),
        mapping(page(4), GRANULE_SIZE, ReservationProtection::NONE, private),
        mapping(page(6), GRANULE_SIZE, ReservationProtection::READ, shared),
        mapping(page(7), GRANULE_SIZE, ReservationProtection::NONE, shared),
        sourced,
        mapping(page(9), GRANULE_SIZE, rw, private),
        mapping(block_va + GRANULE_SIZE, GRANULE_SIZE, rw, shared),
        mapping(block_va + 2 * GRANULE_SIZE, GRANULE_SIZE, rw, private),
        mapping(2 << SHIFTS[2], 2 << SHIFTS[2], rw, private),
    ];
    let mut census = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        &mappings,
        root_pa,
        0,
        0,
        &mut census,
    )
    .unwrap();
    let mut scratch = ForkScratch::bounded(
        req,
        mappings.len(),
        census.child,
        census.parent,
        census.live,
        census.custody,
    )
    .unwrap();
    scratch.mappings = mappings;
    let before = mem.snapshot();
    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &mem,
        req,
        &mut scratch,
        ForkTableCursor {
            table: root_pa,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();
    assert_eq!(scratch.child_used, census.child, "child table budget exact");
    assert_eq!(scratch.parent_used, 0, "no parent table");
    assert!(scratch.edits.is_empty(), "the parent keeps every word");
    assert_eq!(mem.snapshot(), before);
    // Only the three shared pages that grant access are shared frames.
    let shared_frame = |va: u64| PortalForkCustody::Frame {
        va,
        ipa: va,
        len: GRANULE_SIZE,
        shared: true,
    };
    assert_eq!(
        scratch.custody,
        vec![
            shared_frame(page(3)),
            shared_frame(page(6)),
            shared_frame(block_va + GRANULE_SIZE)
        ]
    );
    assert_eq!(scratch.custody.len(), census.custody, "custody count exact");
    let offset = |word: u64| ((word & Aarch64Mmu::ADDRESS_MASK) - req.child_tables.base) / 8;
    let child_l1 = offset(scratch.child[0]) as usize;
    let child_l2 = offset(scratch.child[child_l1]) as usize;
    let child_l3 = offset(scratch.child[child_l2]) as usize;
    let child = |table: usize, index: u64| scratch.child[table + index as usize];
    assert_eq!(child(child_l3, 1), 0, "an untouched private RW page");
    assert_eq!(child(child_l3, 2), 0, "an untouched private PROT_NONE page");
    assert_eq!(
        child(child_l3, 4),
        armed(page(4)),
        "a private PROT_NONE page that may hold the parent's bytes"
    );
    assert_eq!(
        child(child_l3, 9),
        armed(page(9)),
        "a private RW page that may hold the parent's bytes"
    );
    // A shared page is the parent's frame, valid with the mapping's
    // protection: EL0 read/write (AP 01) or read-only (AP 11), UXN kept.
    assert_eq!(
        child(child_l3, 3),
        armed(page(3)) | VALID,
        "a shared RW page"
    );
    assert_eq!(
        child(child_l3, 6),
        (armed(page(6)) & !AP_RW) | AP_RO | VALID,
        "a shared read-only page"
    );
    assert_eq!(
        child(child_l3, 7),
        armed(page(7)),
        "a shared PROT_NONE page"
    );
    assert_eq!(
        child(child_l3, 8),
        armed(page(8)),
        "a shared page with a host source"
    );
    assert_eq!(child(child_l3, 5), armed(page(5)), "past every mapping");
    assert_eq!(child(child_l2, 2), 0, "an untouched private block");
    assert_eq!(
        child(child_l2, 3),
        armed_block(3 << SHIFTS[2]),
        "a private block that may hold the parent's bytes"
    );
    let split = child(child_l2, 1);
    assert!(Aarch64Mmu::is_table(split, 2), "{split:#x}");
    let split_l3 = offset(split) as usize;
    for index in 0..512 {
        let original = Aarch64Mmu::split(armed_block(block_va), 2, index as usize).unwrap();
        let expected = if index == 1 {
            original | VALID
        } else {
            original
        };
        assert_eq!(child(split_l3, index), expected, "split page {index}");
    }
    assert!(Aarch64Mmu::is_absent_unowned(child(split_l3, 0)));
}

#[test]
fn arm_fork_aliases_only_the_admitted_child_table_prefix() {
    let memory = TestMemory::new();
    let [root, l1, l2, l3] = [0x100000, 0x101000, 0x102000, 0x103000];
    memory.store(root, l1 | TYPE_TABLE_OR_PAGE);
    memory.store(
        l1 + ((KERNEL_CONTROL_BASE >> SHIFTS[1]) & 511) * 8,
        l2 | TYPE_TABLE_OR_PAGE,
    );
    memory.store(l2, l3 | TYPE_TABLE_OR_PAGE);
    let first_alias = STAGE1_TABLES_ALIAS_OFFSET / GRANULE_SIZE;
    let aliases = STAGE1_TABLES_PRIMARY_SIZE / GRANULE_SIZE;
    for page in 0..aliases {
        memory.store(
            l3 + (first_alias + page) * 8,
            (root + page * GRANULE_SIZE) | KERNEL_PAGE_FLAGS,
        );
    }
    let before = memory.snapshot();
    let mut count = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(&LinuxForkPolicy, &memory, &[], root, 0, 0, &mut count)
        .unwrap();
    let request = PortalForkRequest {
        child_tables: PortalForkTableArena::new(0x400000, count.child as u64 * 8).unwrap(),
        parent_tables: PortalForkTableArena::new(0x500000, (count.parent as u64 * 8).max(4096))
            .unwrap(),
        ..sample_arm_request(1)
    };
    assert!(request.child_tables.len < STAGE1_TABLES_PRIMARY_SIZE);
    let mut scratch = ForkScratch::bounded(
        request,
        0,
        count.child,
        count.parent,
        count.live,
        count.custody,
    )
    .unwrap();
    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        &memory,
        request,
        &mut scratch,
        ForkTableCursor {
            table: root,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();
    let table_offset =
        |word: u64| ((word & Aarch64Mmu::ADDRESS_MASK) - request.child_tables.base) as usize / 8;
    let child_l1 = table_offset(scratch.child[0]);
    let child_l2 =
        table_offset(scratch.child[child_l1 + ((KERNEL_CONTROL_BASE >> SHIFTS[1]) & 511) as usize]);
    let child_l3 = table_offset(scratch.child[child_l2]);
    for page in 0..aliases {
        let descriptor = scratch.child[child_l3 + (first_alias + page) as usize];
        if page * GRANULE_SIZE < request.child_tables.len {
            assert_eq!(
                descriptor,
                (request.child_tables.base + page * GRANULE_SIZE) | KERNEL_PAGE_FLAGS
            );
        } else {
            assert_eq!(
                descriptor, 0,
                "ungranted alias page {page} must stay inaccessible"
            );
        }
    }
    assert_eq!(
        scratch.child_used, count.child,
        "exact census budget, no alias-tail allocation"
    );
    assert_eq!(scratch.parent_used, count.parent);
    assert_eq!(scratch.reads.len(), count.live);
    assert!(scratch.custody.is_empty());
    assert_eq!(memory.snapshot(), before, "parent aliases remain unchanged");
}

/// Table words held a page at a time, as a backend that admits a whole page
/// through one resolution does (#3894). With `resident` it answers
/// [`LiveDescriptorWords::resident_table_page`]; either way it counts the
/// per-word `load`/`store_unlinked` calls the fork made.
struct PagedMemory {
    pages: Mutex<BTreeMap<u64, &'static [core::sync::atomic::AtomicU64; 512]>>,
    resident: bool,
    word_calls: core::sync::atomic::AtomicUsize,
}

impl PagedMemory {
    fn new(resident: bool) -> Self {
        Self {
            pages: Mutex::new(BTreeMap::new()),
            resident,
            word_calls: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn page(&self, pa: u64) -> &'static [core::sync::atomic::AtomicU64; 512] {
        self.pages
            .lock()
            .unwrap()
            .entry(pa & !0xfff)
            .or_insert_with(|| {
                Box::leak(Box::new(
                    [const { core::sync::atomic::AtomicU64::new(0) }; 512],
                ))
            })
    }

    fn word(&self, pa: u64) -> &'static core::sync::atomic::AtomicU64 {
        &self.page(pa)[((pa & 0xfff) / 8) as usize]
    }

    fn store(&self, pa: u64, value: u64) {
        self.word(pa).store(value, Ordering::SeqCst);
    }

    fn snapshot(&self) -> BTreeMap<u64, u64> {
        let pages = self.pages.lock().unwrap();
        let mut words = BTreeMap::new();
        for (page, table) in pages.iter() {
            for (index, word) in table.iter().enumerate() {
                let value = word.load(Ordering::SeqCst);
                if value != 0 {
                    words.insert(page + index as u64 * 8, value);
                }
            }
        }
        words
    }

    fn word_calls(&self) -> usize {
        self.word_calls.load(Ordering::SeqCst)
    }
}

impl LiveDescriptorWords for PagedMemory {
    fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
        self.word_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.word(pa).load(Ordering::Acquire))
    }

    fn compare_exchange(
        &self,
        pa: u64,
        before: u64,
        after: u64,
    ) -> Result<bool, DescriptorRefusal> {
        Ok(self
            .word(pa)
            .compare_exchange(before, after, Ordering::AcqRel, Ordering::Acquire)
            .is_ok())
    }

    fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
        self.word_calls.fetch_add(1, Ordering::SeqCst);
        self.word(pa)
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| DescriptorRefusal::Contended)
    }

    fn publish_barrier(&self) {}
    fn invalidate_range(&self, _va: u64, _len: u64) {}

    fn resident_table_page(
        &self,
        page: carrick_mmu_core::live_descriptor_words::TablePagePa,
    ) -> Option<carrick_mmu_core::live_descriptor_words::ResidentTablePage<'_>> {
        self.resident.then(|| {
            carrick_mmu_core::live_descriptor_words::ResidentTablePage::new(self.page(page.raw()))
        })
    }
}

/// The 2 MiB-aligned output of `fork_paged`'s wholly private block. An
/// unaligned base would leave its low bits in the descriptor's attributes,
/// where a split could fold distinct pages onto one output.
const PRIVATE_BLOCK_OUTPUT: u64 = 0x60_0000;
/// The 2 MiB-aligned output of `fork_paged`'s half-shared block.
const SPLIT_BLOCK_OUTPUT: u64 = 0xa0_0000;

/// The output pages of a split block's 512 page descriptors, in order.
fn split_outputs(table: &[u64]) -> Vec<u64> {
    table
        .iter()
        .map(|word| word & 0x0000_ffff_ffff_f000)
        .collect()
}

/// A word the fork must find zero, poisoned before the publish stores it.
#[derive(Clone, Copy)]
enum Poison {
    Child(u64),
    Parent(u64),
}

/// One fork of a four-level parent with a private and a shared leaf, a
/// wholly private block (armed in place) and a block half private and half
/// shared (split into a child and a parent table), through census, copy and
/// publish: what each step decided. `words` is the view the fork is handed,
/// `mem` itself or a forwarding wrapper of it.
fn fork_paged<W: LiveDescriptorWords + ?Sized>(
    mem: &PagedMemory,
    words: &W,
    poison: Option<Poison>,
) -> (
    [usize; 4],
    ForkScratch,
    Result<(), ForkError>,
    BTreeMap<u64, u64>,
) {
    let req = sample_arm_request(1);
    let (root_pa, l1_pa, l2_pa, l3_pa) = (0x10_0000u64, 0x10_1000u64, 0x10_2000u64, 0x10_4000u64);
    mem.store(root_pa, l1_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l1_pa, l2_pa | TYPE_TABLE_OR_PAGE);
    mem.store(l2_pa, l3_pa | TYPE_TABLE_OR_PAGE);
    mem.store(
        l2_pa + 8,
        PRIVATE_BLOCK_OUTPUT | USER_BLOCK_FLAGS | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE,
    );
    mem.store(
        l3_pa + 16 * 8,
        0x80_0000 | USER_PAGE_FLAGS | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE,
    );
    mem.store(l3_pa + 17 * 8, 0x80_1000 | USER_PAGE_FLAGS);
    mem.store(
        l2_pa + 16,
        SPLIT_BLOCK_OUTPUT | USER_BLOCK_FLAGS | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE,
    );
    let mapping = |start: u64, len: u64, flags| Mapping {
        range: ReservationRange::new(start, start + len).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        anonymous: true,
        flags,
        generation: ReservationGeneration::new(1).unwrap(),
        host_backing: None,
    };
    let mappings = vec![
        mapping(0x1_0000, 4096, ReservationNodeFlags::PRIVATE),
        mapping(0x1_1000, 4096, ReservationNodeFlags::EMPTY),
        mapping(0x20_0000, 0x20_0000, ReservationNodeFlags::PRIVATE),
        mapping(0x40_0000, 0x10_0000, ReservationNodeFlags::PRIVATE),
        mapping(0x50_0000, 0x10_0000, ReservationNodeFlags::EMPTY),
    ];
    match poison {
        Some(Poison::Child(word)) => mem.store(req.child_tables.base + 8 * 7, word),
        Some(Poison::Parent(word)) => mem.store(req.parent_tables.base + 8 * 7, word),
        None => {}
    }
    let mut census = ForkCensus {
        child: 0,
        parent: 0,
        live: 0,
        custody: 0,
    };
    census_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        words,
        &mappings,
        root_pa,
        0,
        0,
        &mut census,
    )
    .unwrap();
    let mut scratch = ForkScratch::bounded(
        req,
        mappings.len(),
        census.child,
        census.parent,
        census.live,
        census.custody,
    )
    .unwrap();
    scratch.mappings = mappings;
    copy_table::<Aarch64Mmu, _, _>(
        &LinuxForkPolicy,
        words,
        req,
        &mut scratch,
        ForkTableCursor {
            table: root_pa,
            level: 0,
            base: 0,
            child_offset: 0,
        },
    )
    .unwrap();
    let child_root = TestChildRoot {
        incarnation: 1,
        admitted: false,
        authorized: true,
        origin: Arc::new(Mutex::new(None)),
        finished: false,
        retired: Arc::new(AtomicBool::new(false)),
    };
    let parent_root = TestParentRoot {
        incarnation: 1,
        generation: Arc::new(Mutex::new(ReservationGeneration::new(1).unwrap())),
        sequence: 1,
        ready: true,
        authorized: true,
        finished: false,
    };
    let published = PreparedOwnerFork::<Aarch64Mmu>::new(req, root_pa, scratch.clone())
        .publish(words, parent_root, child_root, sample_child_handle(20))
        .map(|_| ());
    (
        [census.child, census.parent, census.live, census.custody],
        scratch,
        published,
        mem.snapshot(),
    )
}

/// #3894: a backend that holds whole table pages resident gives the fork
/// census, copy, publish verification, child stores and parent stores
/// exactly what the per-word path gives, with no per-word `load` or
/// `store_unlinked` call; a backend that does not (`None`, the default)
/// keeps every per-word call.
#[test]
fn resident_table_pages_fork_exactly_as_per_word_loads() {
    let per_word = PagedMemory::new(false);
    let resident = PagedMemory::new(true);
    let (census, scratch, published, memory) = fork_paged(&per_word, &per_word, None);
    let (resident_census, resident_scratch, resident_published, resident_memory) =
        fork_paged(&resident, &resident, None);
    assert_eq!(published, Ok(()));
    assert_eq!(resident_published, Ok(()));
    assert_eq!(resident_census, census);
    // The half-shared block is split: the publish stores a parent table too.
    assert_eq!(census[1], 512);
    assert_eq!(scratch.parent_used, 512);
    assert!(scratch.parent.iter().any(|word| *word != 0));
    // Both halves of the split map the block's 512 distinct pages in order:
    // a fold across the split boundary would show as a repeated output.
    let pages: Vec<u64> = (0..512).map(|i| SPLIT_BLOCK_OUTPUT + i * 4096).collect();
    assert_eq!(split_outputs(&scratch.parent[..512]), pages, "parent split");
    assert!(
        scratch
            .child
            .chunks(512)
            .any(|table| split_outputs(table) == pages),
        "child split"
    );
    assert_eq!(resident_scratch.reads, scratch.reads);
    assert_eq!(resident_scratch.child, scratch.child);
    assert_eq!(resident_scratch.parent, scratch.parent);
    assert_eq!(resident_scratch.edits, scratch.edits);
    assert_eq!(resident_memory, memory);
    // The census and copy each load 4 tables of 512 words, the publish
    // verifies the copy's 2,048 reads and stores the child and parent tables.
    assert!(
        per_word.word_calls() >= 4 * 512 * 4 + 512,
        "{}",
        per_word.word_calls()
    );
    assert_eq!(resident.word_calls(), 0);
}

/// #3894: the forwarding views a fork may be handed (`&W` and
/// `ObservedDescriptorWords`) pass the backend's resident page through, so
/// the fork through either makes no per-word call and decides exactly what
/// the fork through the backend itself decides.
#[test]
fn forwarding_views_keep_the_resident_table_page() {
    use carrick_mmu_core::live_descriptor_words::ObservedDescriptorWords;
    let direct = PagedMemory::new(true);
    let expected = fork_paged(&direct, &direct, None);
    assert_eq!(expected.2, Ok(()));

    let by_ref = PagedMemory::new(true);
    let by_ref_view: &PagedMemory = &by_ref;
    let through_ref = fork_paged(&by_ref, &by_ref_view, None);
    assert_eq!(by_ref.word_calls(), 0, "&W must forward the resident page");

    let observed = PagedMemory::new(true);
    let observed_view = ObservedDescriptorWords {
        words: &observed,
        observe: None,
    };
    let through_observed = fork_paged(&observed, &observed_view, None);
    assert_eq!(
        observed.word_calls(),
        0,
        "ObservedDescriptorWords must forward the resident page"
    );

    for (name, (census, scratch, published, memory)) in
        [("&W", through_ref), ("observed", through_observed)]
    {
        assert_eq!(published, expected.2, "{name}");
        assert_eq!(census, expected.0, "{name}");
        assert_eq!(scratch.reads, expected.1.reads, "{name}");
        assert_eq!(scratch.child, expected.1.child, "{name}");
        assert_eq!(scratch.parent, expected.1.parent, "{name}");
        assert_eq!(memory, expected.3, "{name}");
    }
}

/// #3894 negative: a resident child- or parent-table word that is not zero
/// refuses the publication (as `store_unlinked` refuses it), on both paths,
/// and the poisoned word is left as it was.
#[test]
fn a_resident_nonzero_table_word_refuses_publication() {
    let poison = 0x5a5a_0000_0000_0003;
    let req = sample_arm_request(1);
    for (site, at, base) in [
        ("child", Poison::Child(poison), req.child_tables.base),
        ("parent", Poison::Parent(poison), req.parent_tables.base),
    ] {
        for resident in [false, true] {
            let mem = PagedMemory::new(resident);
            let (_, _, published, memory) = fork_paged(&mem, &mem, Some(at));
            assert_eq!(
                published.unwrap_err(),
                ForkError::Core,
                "{site} resident {resident}"
            );
            assert_eq!(
                memory.get(&(base + 8 * 7)),
                Some(&poison),
                "{site} resident {resident}"
            );
            if resident {
                assert_eq!(mem.word_calls(), 0, "{site}");
            }
        }
    }
}
