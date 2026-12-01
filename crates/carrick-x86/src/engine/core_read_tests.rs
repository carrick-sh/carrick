use super::tests::{TestKick, TestVcpu, test_layout};
use super::*;
use crate::vmm::{ForkRamStrategy, WindowPlan};
use carrick_hal::{GenericVcpuRegistry, GuestVmBackend, VcpuRegistry};
use std::sync::Arc;

const CORE_BACKING_BYTE: u8 = 0x5a;

#[repr(align(4096))]
struct AlignedPage([u8; 0x1000]);

/// Live guest page-table words backed by page-aligned host buffers, used to
/// drive the production x86 descriptor executor (`execute_descriptor_txn`)
/// on live words and expose those same live words to `X86Vmm::stable_leaf`.
struct LiveRelinkTables {
    root: u64,
    pages: std::sync::Mutex<std::collections::BTreeMap<u64, Box<AlignedPage>>>,
}

impl LiveRelinkTables {
    fn new(root: u64) -> Self {
        let mut pages = std::collections::BTreeMap::new();
        pages.insert(root, Box::new(AlignedPage([0u8; 0x1000])));
        Self {
            root,
            pages: std::sync::Mutex::new(pages),
        }
    }

    fn ensure_table_path(&self, va: u64, next_table_gpa: &mut u64) {
        use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, PRESENT, USER, WRITE};
        let mut pages = self.pages.lock().unwrap();
        let mut table = self.root;
        for level in 0..3 {
            let idx = ((va >> (39 - level * 9)) & 511) as usize;
            let off = idx * 8;
            let entry = {
                let page = pages.get(&table).expect("table page");
                u64::from_le_bytes(page.0[off..off + 8].try_into().unwrap())
            };
            if entry & PRESENT != 0 {
                table = entry & ADDRESS;
            } else {
                let child = *next_table_gpa;
                *next_table_gpa += 0x1000;
                pages.insert(child, Box::new(AlignedPage([0u8; 0x1000])));
                let new_entry = child | PRESENT | WRITE | USER;
                let page = pages.get_mut(&table).expect("table page");
                page.0[off..off + 8].copy_from_slice(&new_entry.to_le_bytes());
                table = child;
            }
        }
    }

    fn load_word(&self, pa: u64) -> Option<u64> {
        let base = pa & !0xfff;
        let off = usize::try_from(pa - base).ok()?;
        if off + 8 > 0x1000 || (off & 7) != 0 {
            return None;
        }
        let pages = self.pages.lock().ok()?;
        let page = pages.get(&base)?;
        // SAFETY: `page` is an aligned 4 KiB heap allocation and `off + 8 <= 0x1000`.
        unsafe { crate::vmm::load_live_descriptor_word(page.0.as_ptr().add(off)) }
    }

    fn execute(
        &self,
        txn_id: u64,
        op: carrick_mmu_core::x86::descriptor_txn::DescriptorOp,
    ) -> carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome {
        use carrick_mmu_core::x86::descriptor_txn::{
            DescriptorTxn, DescriptorTxnId, InlineJournal, execute_descriptor_txn,
        };
        let root =
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(self.root))
                .unwrap();
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: std::num::NonZeroU64::new(88).unwrap(),
                generation: std::num::NonZeroU64::new(txn_id).unwrap(),
            },
            root,
            op,
            tables: &[],
        };
        let mut journal = InlineJournal::new();
        execute_descriptor_txn(self, &txn, root, &mut journal).outcome
    }
}

impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords for LiveRelinkTables {
    fn load(
        &self,
        pa: u64,
    ) -> Result<u64, carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
        self.load_word(pa)
            .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)
    }

    fn compare_exchange(
        &self,
        pa: u64,
        current: u64,
        new: u64,
    ) -> Result<bool, carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
        let base = pa & !0xfff;
        let off = usize::try_from(pa - base)
            .map_err(|_| carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange)?;
        if off + 8 > 0x1000 || (off & 7) != 0 {
            return Err(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange);
        }
        let mut pages = self.pages.lock().unwrap();
        let page = pages
            .get_mut(&base)
            .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)?;
        let existing = u64::from_le_bytes(page.0[off..off + 8].try_into().unwrap());
        if existing != current {
            return Ok(false);
        }
        page.0[off..off + 8].copy_from_slice(&new.to_le_bytes());
        Ok(true)
    }

    fn store_unlinked(
        &self,
        pa: u64,
        value: u64,
    ) -> Result<(), carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal> {
        let base = pa & !0xfff;
        let off = usize::try_from(pa - base)
            .map_err(|_| carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange)?;
        if off + 8 > 0x1000 || (off & 7) != 0 {
            return Err(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::BadRange);
        }
        let mut pages = self.pages.lock().unwrap();
        let page = pages
            .get_mut(&base)
            .ok_or(carrick_mmu_core::x86::descriptor_txn::DescriptorRefusal::MissingTable)?;
        page.0[off..off + 8].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }

    fn publish_barrier(&self) {}

    fn invalidate_range(&self, _va: u64, _len: u64) {}
}

struct LiveRelinkVmm {
    tables: std::sync::Arc<LiveRelinkTables>,
    /// GPA-keyed guest-physical backing frames (resolved by `guest_physical_host_ptr`).
    backing_pages: std::collections::BTreeMap<u64, Box<[u8; 0x1000]>>,
    /// VA-keyed host window backing (resolved by `syscall_buffer_host_ptr`, mirroring
    /// compact-GPA backends like bhyve and NVMM).
    va_windows: std::collections::BTreeMap<u64, Box<[u8; 0x1000]>>,
    reserved_pages: std::collections::BTreeSet<u64>,
    translated_reads: std::sync::Mutex<Vec<(u64, u64)>>,
    va_window_reads: std::sync::Mutex<Vec<(u64, u64)>>,
}

impl LiveRelinkVmm {
    fn new(tables: std::sync::Arc<LiveRelinkTables>, frame_gpa: u64) -> Self {
        let mut backing_pages = std::collections::BTreeMap::new();
        backing_pages.insert(frame_gpa, Box::new([CORE_BACKING_BYTE; 0x1000]));
        Self {
            tables,
            backing_pages,
            va_windows: std::collections::BTreeMap::new(),
            reserved_pages: std::collections::BTreeSet::new(),
            translated_reads: std::sync::Mutex::new(Vec::new()),
            va_window_reads: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn va_window_ptr(&self, va: u64, len: usize) -> Option<*mut u8> {
        let base = va & !0xfff;
        let offset = usize::try_from(va - base).ok()?;
        (offset.checked_add(len)? <= 0x1000).then(|| {
            let page = self.va_windows.get(&base)?;
            Some(unsafe { page.as_ptr().add(offset) as *mut u8 })
        })?
    }
}

impl GuestVmBackend for LiveRelinkVmm {
    fn write_gpa(&self, _gpa: u64, _bytes: &[u8]) -> Result<(), TrapError> {
        Ok(())
    }

    fn host_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let base = gpa & !0xfff;
        let offset = usize::try_from(gpa - base).ok()?;
        (offset.checked_add(len)? <= 0x1000).then(|| {
            let page = self.backing_pages.get(&base)?;
            Some(unsafe { page.as_ptr().add(offset) as *mut u8 })
        })?
    }

    fn fork_ram_strategy(&self) -> ForkRamStrategy {
        ForkRamStrategy::Cow
    }
}

impl X86Vmm for LiveRelinkVmm {
    type KickHandle = TestKick;
    type SiblingBuilder = ();
    type Vcpu = TestVcpu;

    fn setup_memory(&mut self, _plan: &WindowPlan) -> Result<(), TrapError> {
        Ok(())
    }

    fn translate_va(&self, va: u64) -> Option<u64> {
        // Mirror KVM/bhyve `translate_va`: present leaves only.
        let leaf = match self.stable_leaf(va)? {
            carrick_guest_arch::LeafRead::Settled(leaf) => leaf,
            carrick_guest_arch::LeafRead::InFlight => return None,
        };
        leaf.present_output(GuestVa::new(va)).map(Gpa::raw)
    }

    fn stable_leaf(
        &self,
        va: u64,
    ) -> Option<carrick_guest_arch::LeafRead<crate::vmm::SettledX86Leaf>> {
        crate::vmm::read_live_stable_leaf(Gpa::new(self.tables.root), GuestVa::new(va), |pa| {
            self.tables.load_word(pa)
        })
    }

    fn syscall_buffer_host_ptr(&self, va: GuestVa, gpa: Gpa, len: usize) -> Option<*mut u8> {
        // Mirror compact-GPA backends (bhyve, NVMM): resolve VA-keyed windows
        // via `va_windows`, and shared-aperture translations via `backing_pages`.
        let (ptr, key) = if carrick_mem::memory::needs_stage1_translation(va.raw(), len as u64) {
            (self.host_ptr(gpa.raw(), len)?, gpa.raw())
        } else {
            (self.va_window_ptr(gpa.raw(), len)?, gpa.raw())
        };
        self.va_window_reads.lock().unwrap().push((va.raw(), key));
        Some(ptr)
    }

    fn guest_physical_host_ptr(&self, gpa: Gpa, len: usize) -> Option<*mut u8> {
        let ptr = self.host_ptr(gpa.raw(), len)?;
        self.translated_reads
            .lock()
            .unwrap()
            .push((gpa.raw(), gpa.raw()));
        Some(ptr)
    }

    fn is_guest_reserved(&self, va: u64) -> bool {
        self.reserved_pages.contains(&(va & !0xfff))
    }

    fn add_vcpu(&mut self) -> Result<Self::Vcpu, TrapError> {
        Ok(TestVcpu::default())
    }

    fn kick_handle(&self) -> Self::KickHandle {
        TestKick
    }

    fn build_sibling_builder(&self) -> Result<Self::SiblingBuilder, TrapError> {
        Ok(())
    }

    fn materialize_sibling(
        _builder: Self::SiblingBuilder,
    ) -> Result<(Self, Self::Vcpu), TrapError> {
        Err(TrapError::Hypervisor("unused live-relink sibling".into()))
    }

    fn set_guest_sp(&self, _vcpu: &Self::Vcpu, _sp: u64) -> Result<(), TrapError> {
        Ok(())
    }

    fn fresh_fork_kicker(&self) -> Arc<dyn VcpuRegistry> {
        Arc::new(GenericVcpuRegistry::default())
    }

    fn shared_futex_location(&self, _gpa: Gpa, _len: usize) -> Option<SharedFutexLocation> {
        None
    }
}

/// #3369: x86 twin of aarch64's `core_read_refuses_a_staged_relink_leaf_under_capture_exclusion`.
/// Stages a relink with the production x86 descriptor executor on live table words
/// (both in an identity window and in the shared aperture, and with/without
/// `is_guest_reserved` as on bhyve), then enters `read_core_bytes` with the MM
/// excluded. Every staged case must return `StagedUnderExclusion { va }` with zero
/// backing reads; after `ExposeRelink`, the same page reads the moved frame.
#[test]
fn core_read_refuses_a_staged_relink_leaf_under_capture_exclusion() {
    use carrick_mmu_core::x86::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, PageSpan, Permissions,
    };
    use std::num::NonZeroU64;

    let nz = |v| NonZeroU64::new(v).unwrap();
    let layout = test_layout();
    let tables = std::sync::Arc::new(LiveRelinkTables::new(layout.pml4_base));
    let mut next_table_gpa = layout.pml4_base + 0x1000;

    let identity_src = carrick_mem::memory::LINUX_MMAP_BASE + 0x80_0000;
    let identity_dst = identity_src + 16 * 0x1000;
    let shared_src = carrick_mem::memory::LINUX_SHARED_FILE_BASE + 0x80_0000;
    let shared_dst = shared_src + 16 * 0x1000;
    let frame_gpa = 0x0002_0000_0000u64;

    for va in [identity_src, identity_dst, shared_src, shared_dst] {
        tables.ensure_table_path(va, &mut next_table_gpa);
    }

    let backing = BackingIdentity {
        frame_id: nz(3),
        mapping_id: nz(4),
        owner_generation: nz(5),
        inventory_revision: nz(6),
    };
    let perms = Permissions {
        writable: true,
        executable: false,
        user: true,
    };

    for (txn_base, (src, dst)) in [
        (10u64, (identity_src, identity_dst)),
        (20u64, (shared_src, shared_dst)),
    ] {
        let prep = tables.execute(
            txn_base,
            DescriptorOp::Prepare {
                span: PageSpan::new(src, 0x1000),
                output: carrick_guest_arch::FrameGpa::new(frame_gpa),
                permissions: perms,
                resident: PageSpan::new(src, 0x1000),
                backing,
            },
        );
        assert!(
            matches!(prep, DescriptorOutcome::Applied { .. }),
            "prepare failed: {prep:?}"
        );
        let relink = tables.execute(
            txn_base + 1,
            DescriptorOp::Relink {
                src: PageSpan::new(src, 0x1000),
                dst,
            },
        );
        assert!(
            matches!(relink, DescriptorOutcome::Applied { .. }),
            "relink failed: {relink:?}"
        );
    }

    let mut vm = LiveRelinkVmm::new(std::sync::Arc::clone(&tables), frame_gpa);
    // Also map an unrelated page at `identity_dst` GPA so a broken identity fallback
    // would read bogus bytes instead of refusing.
    vm.va_windows.insert(identity_dst, Box::new([0xee; 0x1000]));
    let mut engine = X86EngineCore::from_parts(vm, TestVcpu::default(), layout);
    const MM: u64 = 88;
    engine.mm_generation = MM;

    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let index = spaces.publish_closed(MM, 0x1000, 0).unwrap();

    // Check both KVM (not reserved) and bhyve (reserved -> would zero-fill on None).
    for reserve in [false, true] {
        engine.vm.reserved_pages.clear();
        if reserve {
            engine.vm.reserved_pages.insert(identity_dst);
            engine.vm.reserved_pages.insert(shared_dst);
        }
        for dst in [identity_dst, shared_dst] {
            {
                let excluded = spaces.raise_and_wait_for_editor(index, || {});
                let read = carrick_hal::core_read::read_core_bytes(&engine, &excluded, dst, 16);
                assert!(
                    matches!(
                        read,
                        Err(carrick_hal::core_read::CoreReadError::StagedUnderExclusion { va })
                            if va == GuestVa::new(dst)
                    ),
                    "a staged relink leaf (dst=0x{dst:x}, reserved={reserve}) read as settled: {read:?}"
                );
                assert_eq!(
                    engine.vm.translated_reads.lock().unwrap().as_slice(),
                    &[],
                    "the core read copied backing for a staged leaf (dst=0x{dst:x}, reserved={reserve})"
                );
            }
            spaces.lower(index);
        }
    }

    // Expose both staged leaves, then verify core read copies the moved frame.
    for (txn_id, dst) in [(30u64, identity_dst), (31u64, shared_dst)] {
        let expose = tables.execute(
            txn_id,
            DescriptorOp::ExposeRelink(PageSpan::new(dst, 0x1000)),
        );
        assert!(
            matches!(expose, DescriptorOutcome::Applied { .. }),
            "expose failed: {expose:?}"
        );
        engine.vm.translated_reads.lock().unwrap().clear();
        {
            let excluded = spaces.raise_and_wait_for_editor(index, || {});
            let read = carrick_hal::core_read::read_core_bytes(&engine, &excluded, dst, 16)
                .expect("the exposed page reads");
            assert_eq!(read, vec![CORE_BACKING_BYTE; 16]);
            assert_eq!(
                engine.vm.translated_reads.lock().unwrap().as_slice(),
                &[(frame_gpa, frame_gpa)],
                "the exposed page must read the moved physical frame at 0x{frame_gpa:x}"
            );
            assert_eq!(
                engine.vm.va_window_reads.lock().unwrap().as_slice(),
                &[],
                "the exposed private page must not fall back to VA-window lookup"
            );
        }
        spaces.lower(index);
    }
}

#[test]
fn read_live_stable_leaf_handles_all_x86_leaf_sizes_and_absent_tables() {
    use carrick_mmu_core::x86::descriptor_txn::{
        HUGE, NO_ACCESS, PRESENT, PRIVATE, RELINK_STAGED, USER, WRITE,
    };

    let root = 0x1000u64;
    let pdpt = 0x2000u64;
    let pd = 0x3000u64;
    let pt = 0x4000u64;
    let mut words = std::collections::BTreeMap::<u64, u64>::new();

    // PML4[0] -> pdpt
    words.insert(root, pdpt | PRESENT | WRITE | USER);
    // PDPT[0] -> pd (4K / 2M branch)
    words.insert(pdpt, pd | PRESENT | WRITE | USER);
    // PDPT[1] -> 1 GiB huge page at GPA 0x4000_0000
    words.insert(pdpt + 8, 0x4000_0000 | PRESENT | WRITE | USER | HUGE);
    // PD[0] -> pt (4K branch)
    words.insert(pd, pt | PRESENT | WRITE | USER);
    // PD[1] -> 2 MiB huge page at GPA 0x0080_0000
    words.insert(pd + 8, 0x0080_0000 | PRESENT | WRITE | USER | HUGE);
    // PT[0] -> 4 KiB present leaf at GPA 0x0009_0000
    words.insert(pt, 0x0009_0000 | PRESENT | WRITE | USER);
    // PT[1] -> settled non-present NO_ACCESS private leaf
    words.insert(pt + 8, 0x000a_0000 | PRIVATE | NO_ACCESS | USER);
    // PT[2] -> staged relink leaf
    words.insert(pt + 16, 0x000b_0000 | PRIVATE | RELINK_STAGED | USER);

    let load = |pa: u64| Some(*words.get(&pa).unwrap_or(&0));

    // 4 KiB present leaf preserves offset
    let va_4k = GuestVa::new(0x0123);
    let leaf_4k = match crate::vmm::read_live_stable_leaf(Gpa::new(root), va_4k, load) {
        Some(crate::vmm::LeafRead::Settled(leaf)) => leaf,
        other => panic!("expected settled 4K leaf, got {other:?}"),
    };
    assert_eq!(leaf_4k.span_bytes(), 0x1000);
    assert_eq!(leaf_4k.present_output(va_4k), Some(Gpa::new(0x0009_0123)));

    // 2 MiB huge leaf preserves 21-bit offset
    let va_2m = GuestVa::new(0x0020_0000 + 0x12_3456);
    let leaf_2m = match crate::vmm::read_live_stable_leaf(Gpa::new(root), va_2m, load) {
        Some(crate::vmm::LeafRead::Settled(leaf)) => leaf,
        other => panic!("expected settled 2M leaf, got {other:?}"),
    };
    assert_eq!(leaf_2m.span_bytes(), 1 << 21);
    assert_eq!(leaf_2m.present_output(va_2m), Some(Gpa::new(0x0092_3456)));

    // 1 GiB huge leaf preserves 30-bit offset
    let va_1g = GuestVa::new(0x4000_0000 + 0x1234_5678);
    let leaf_1g = match crate::vmm::read_live_stable_leaf(Gpa::new(root), va_1g, load) {
        Some(crate::vmm::LeafRead::Settled(leaf)) => leaf,
        other => panic!("expected settled 1G leaf, got {other:?}"),
    };
    assert_eq!(leaf_1g.span_bytes(), 1 << 30);
    assert_eq!(leaf_1g.present_output(va_1g), Some(Gpa::new(0x5234_5678)));

    // Non-present NO_ACCESS leaf is settled with no present output
    let va_na = GuestVa::new(0x1000);
    let leaf_na = match crate::vmm::read_live_stable_leaf(Gpa::new(root), va_na, load) {
        Some(crate::vmm::LeafRead::Settled(leaf)) => leaf,
        other => panic!("expected settled NO_ACCESS leaf, got {other:?}"),
    };
    assert_eq!(leaf_na.present_output(va_na), None);

    // Staged relink leaf is InFlight
    assert_eq!(
        crate::vmm::read_live_stable_leaf(Gpa::new(root), GuestVa::new(0x2000), load),
        Some(crate::vmm::LeafRead::InFlight)
    );

    // Absent intermediate table returns None
    assert_eq!(
        crate::vmm::read_live_stable_leaf(Gpa::new(root), GuestVa::new(0x80_0000_0000), load),
        None
    );

    // Unaligned root returns None
    assert_eq!(
        crate::vmm::read_live_stable_leaf(Gpa::new(root + 8), va_4k, load),
        None
    );
}

/// Non-private host-installed leaves (e.g. NVMM compact GPAs or KVM high-VA
/// aliases, which never carry `PRIVATE`) must preserve the VA-keyed host window
/// resolution rather than redirecting `syscall_buffer_host_ptr` to the raw
/// physical slot GPA.
#[test]
fn core_read_preserves_va_keyed_backing_for_non_private_host_leaves() {
    use carrick_mmu_core::x86::descriptor_txn::{PRESENT, USER, WRITE};

    let layout = test_layout();
    let tables = std::sync::Arc::new(LiveRelinkTables::new(layout.pml4_base));
    let mut next_table_gpa = layout.pml4_base + 0x1000;

    let va = carrick_mem::memory::LINUX_MMAP_BASE + 0x90_0000;
    let compact_gpa = 0x0001_0000_0000u64;
    tables.ensure_table_path(va, &mut next_table_gpa);

    // Install a non-PRIVATE host leaf mapping `va -> compact_gpa` (as NVMM
    // compact GPAs and KVM high-VA aliases do).
    let root = layout.pml4_base;
    let pml4e = tables.load_word(root + ((va >> 39) & 511) * 8).unwrap();
    let pdpte = tables
        .load_word(
            (pml4e & carrick_mmu_core::x86::descriptor_txn::ADDRESS) + ((va >> 30) & 511) * 8,
        )
        .unwrap();
    let pde = tables
        .load_word(
            (pdpte & carrick_mmu_core::x86::descriptor_txn::ADDRESS) + ((va >> 21) & 511) * 8,
        )
        .unwrap();
    let pt_pa = (pde & carrick_mmu_core::x86::descriptor_txn::ADDRESS) + ((va >> 12) & 511) * 8;
    carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords::store_unlinked(
        tables.as_ref(),
        pt_pa,
        compact_gpa | PRESENT | WRITE | USER,
    )
    .unwrap();

    let mut vm = LiveRelinkVmm::new(std::sync::Arc::clone(&tables), compact_gpa);
    // Backing is keyed by VA (as on NVMM compact GPA and KVM high-VA alias),
    // NOT by compact_gpa.
    vm.backing_pages.remove(&compact_gpa);
    vm.va_windows.insert(va, Box::new([0x77; 0x1000]));

    let mut engine = X86EngineCore::from_parts(vm, TestVcpu::default(), layout);
    const MM: u64 = 99;
    engine.mm_generation = MM;

    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let index = spaces.publish_closed(MM, 0x1000, 0).unwrap();
    {
        let excluded = spaces.raise_and_wait_for_editor(index, || {});
        let bytes = carrick_hal::core_read::read_core_bytes(&engine, &excluded, va, 16)
            .expect("non-private host leaf preserves VA-keyed backing");
        assert_eq!(bytes, vec![0x77; 16]);
        assert_eq!(
            engine.vm.va_window_reads.lock().unwrap().as_slice(),
            &[(va, va)],
            "non-private host leaf must resolve via VA-keyed syscall_buffer_host_ptr"
        );
        assert_eq!(
            engine.vm.translated_reads.lock().unwrap().as_slice(),
            &[],
            "non-private host leaf must not call guest_physical_host_ptr"
        );
    }
    spaces.lower(index);
}

/// #3369 (rv3448 P0): an exposed `PRIVATE` leaf whose physical frame GPA equals
/// its destination VA numerically (`frame_gpa == dst`) must still resolve
/// through `guest_physical_host_ptr`, never through VA-keyed
/// `syscall_buffer_host_ptr` (which on compact-GPA backends like bhyve/NVMM
/// would read the VA window instead of the live physical frame).
#[test]
fn core_read_uses_physical_backing_for_exposed_private_leaf_even_when_gpa_equals_va() {
    use carrick_mmu_core::x86::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, PageSpan, Permissions,
    };
    use std::num::NonZeroU64;

    let nz = |v| NonZeroU64::new(v).unwrap();
    let layout = test_layout();
    let tables = std::sync::Arc::new(LiveRelinkTables::new(layout.pml4_base));
    let mut next_table_gpa = layout.pml4_base + 0x1000;

    let src = carrick_mem::memory::LINUX_MMAP_BASE + 0xa0_0000;
    let dst = src + 16 * 0x1000;
    // Choose a physical frame GPA numerically equal to `dst` (`gpa == va`).
    let frame_gpa = dst;
    for va in [src, dst] {
        tables.ensure_table_path(va, &mut next_table_gpa);
    }

    let prep = tables.execute(
        40,
        DescriptorOp::Prepare {
            span: PageSpan::new(src, 0x1000),
            output: carrick_guest_arch::FrameGpa::new(frame_gpa),
            permissions: Permissions {
                writable: true,
                executable: false,
                user: true,
            },
            resident: PageSpan::new(src, 0x1000),
            backing: BackingIdentity {
                frame_id: nz(7),
                mapping_id: nz(8),
                owner_generation: nz(9),
                inventory_revision: nz(10),
            },
        },
    );
    assert!(matches!(prep, DescriptorOutcome::Applied { .. }));
    let relink = tables.execute(
        41,
        DescriptorOp::Relink {
            src: PageSpan::new(src, 0x1000),
            dst,
        },
    );
    assert!(matches!(relink, DescriptorOutcome::Applied { .. }));
    let expose = tables.execute(42, DescriptorOp::ExposeRelink(PageSpan::new(dst, 0x1000)));
    assert!(matches!(expose, DescriptorOutcome::Applied { .. }));

    let mut vm = LiveRelinkVmm::new(std::sync::Arc::clone(&tables), frame_gpa);
    // Seed a distinct sentinel byte in the VA-keyed window at the exact same
    // numeric address `dst` so any fallback to `syscall_buffer_host_ptr` reads
    // `0xee` instead of the physical frame's `CORE_BACKING_BYTE` (`0x5a`).
    vm.va_windows.insert(dst, Box::new([0xee; 0x1000]));

    let mut engine = X86EngineCore::from_parts(vm, TestVcpu::default(), layout);
    const MM: u64 = 101;
    engine.mm_generation = MM;

    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let index = spaces.publish_closed(MM, 0x1000, 0).unwrap();
    {
        let excluded = spaces.raise_and_wait_for_editor(index, || {});
        let bytes = carrick_hal::core_read::read_core_bytes(&engine, &excluded, dst, 16)
            .expect("exposed private leaf with gpa == va reads physical frame");
        assert_eq!(bytes, vec![CORE_BACKING_BYTE; 16]);
        assert_eq!(
            engine.vm.translated_reads.lock().unwrap().as_slice(),
            &[(frame_gpa, frame_gpa)],
            "must resolve through guest_physical_host_ptr even when gpa == va"
        );
        assert_eq!(
            engine.vm.va_window_reads.lock().unwrap().as_slice(),
            &[],
            "must not fall back to VA-keyed syscall_buffer_host_ptr"
        );
    }
    spaces.lower(index);
}
