//! The production reservation/permit owner, exercised over x86 descriptors.
use super::test_support::*;
use super::*;
use carrick_el1::fault::{NoopCowResolver, NoopPreparedResolver};
use carrick_mmu_core::aarch64::descriptor_txn::CallerInvalidatesAsid;
use carrick_mmu_core::x86::descriptor_txn::{NX, PRESENT, USER, WRITE};
use carrick_sched_core::AddressSpaces;
use core::sync::atomic::Ordering;

struct X86ForkWords<'a> {
    arenas: &'a [&'a Tables],
}
impl X86ForkWords<'_> {
    fn word(
        &self,
        pa: u64,
    ) -> Result<
        &core::sync::atomic::AtomicU64,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        self.arenas
            .iter()
            .find_map(|arena| {
                pa.checked_sub(arena.base)
                    .filter(|offset| offset.is_multiple_of(8))
                    .and_then(|offset| arena.words.get(offset as usize / 8))
            })
            .ok_or(carrick_mmu_core::descriptor_refusal::DescriptorRefusal::TableOutsidePrimary)
    }
}
impl carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords for X86ForkWords<'_> {
    fn load(
        &self,
        pa: u64,
    ) -> Result<u64, carrick_mmu_core::descriptor_refusal::DescriptorRefusal> {
        Ok(self.word(pa)?.load(Ordering::Acquire))
    }
    fn compare_exchange(
        &self,
        pa: u64,
        before: u64,
        after: u64,
    ) -> Result<bool, carrick_mmu_core::descriptor_refusal::DescriptorRefusal> {
        Ok(self
            .word(pa)?
            .compare_exchange(before, after, Ordering::AcqRel, Ordering::Acquire)
            .is_ok())
    }
    fn store_unlinked(
        &self,
        pa: u64,
        value: u64,
    ) -> Result<(), carrick_mmu_core::descriptor_refusal::DescriptorRefusal> {
        self.word(pa)?.store(value, Ordering::Release);
        Ok(())
    }
    fn publish_barrier(&self) {}
    fn invalidate_range(&self, _: u64, _: u64) {}
}

#[test]
fn x86_maintenance_reads_only_an_invalid_retired_leaf() {
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, PREPARED, RETIRED};
    let tables = Tables::new(ROOT, 0, 0);
    for (entry, offset) in [(0, 4096), (512, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Release);
    }
    tables.words[1536].store(IPA | RETIRED | USER, Ordering::Release);
    let arenas = [&tables];
    let words = X86ForkWords { arenas: &arenas };
    assert_eq!(
        super::maintenance::retired_page_x86(&words, SubstrateGpa(ROOT), 0, 4096).unwrap(),
        (Some(IPA & ADDRESS), 4096)
    );
    tables.words[1536].store(IPA | PREPARED | USER, Ordering::Release);
    assert_eq!(
        super::maintenance::retired_page_x86(&words, SubstrateGpa(ROOT), 0, 4096),
        Err(MmError::Fault)
    );
}

struct X86RetiredOwner;
impl carrick_core::mm::cow::OwnerCowMmu for X86RetiredOwner {
    const CARRIER_MAINT_ROOT_BASE: u64 = 0;
    const DEFAULT_COW_COPY_BASE: u64 = 0;

    fn classify_cow_write<
        W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        _: &W,
        _: u64,
        _: u64,
        _: bool,
    ) -> carrick_core::mm::cow::CowClassifyOutcome {
        carrick_core::mm::cow::CowClassifyOutcome::Declined(carrick_el1_abi::CowDecline::Unmapped)
    }

    fn plan_cow_repoint<W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords + ?Sized>(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> bool {
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::descriptor_txn::{
            DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, plan_descriptor_txn,
        };
        let root = RootGpa::page_aligned(FrameGpa::new(root)).unwrap();
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: NonZeroU64::new(op.mm_key).unwrap(),
                generation: NonZeroU64::new(op.grant_epoch).unwrap(),
            },
            root,
            op: DescriptorOp::CowRepoint {
                span: PageSpan::new(op.va, op.len),
                old: FrameGpa::new(op.old_ipa),
                new: FrameGpa::new(op.new_ipa),
                backing: op.backing,
            },
            tables: &[],
        };
        plan_descriptor_txn(words, &txn, root).is_ok()
    }

    fn with_copy_aliases<
        W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords + ?Sized,
        F: FnMut(u64, u64),
    >(
        _: &W,
        _: u64,
        _: u64,
        source: u64,
        destination: u64,
        effect: &mut F,
    ) -> Result<(), carrick_core::mm::cow::CowRepointOutcome> {
        effect(source, destination);
        Ok(())
    }

    fn execute_cow_repoint<
        W: carrick_mmu_core::x86::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> carrick_core::mm::cow::CowRepointOutcome {
        use carrick_core::mm::cow::CowRepointOutcome;
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, InlineJournal,
            PageSpan, execute_descriptor_txn,
        };
        let root = RootGpa::page_aligned(FrameGpa::new(root)).unwrap();
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: NonZeroU64::new(op.mm_key).unwrap(),
                generation: NonZeroU64::new(op.grant_epoch).unwrap(),
            },
            root,
            op: DescriptorOp::CowRepoint {
                span: PageSpan::new(op.va, op.len),
                old: FrameGpa::new(op.old_ipa),
                new: FrameGpa::new(op.new_ipa),
                backing: op.backing,
            },
            tables: &[],
        };
        match execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new()).outcome {
            DescriptorOutcome::Applied { .. } => CowRepointOutcome::Applied {
                flush_required: false,
                tables_linked: 0,
            },
            DescriptorOutcome::Refused(_) => CowRepointOutcome::Refused,
            DescriptorOutcome::RolledBack(_) => CowRepointOutcome::RolledBack,
            DescriptorOutcome::Indeterminate(_) => CowRepointOutcome::Indeterminate,
        }
    }
}

#[test]
fn x86_pending_brk_maintenance_scrubs_private_grant_and_keeps_leaf_invalid() {
    use carrick_core::mm::cow::{CowCopyWindow, GuestCowVenue};
    use carrick_el1::memory::reservations::{Decision, RootReleaseVenue};
    use carrick_el1_abi::{
        PortalBackingMaintenance, ReservationBackingReceipt, ReservationCompletion,
    };
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, RETIRED};
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let peer_mm = admit_notified(&region, 78, ROOT + 0x100000, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap()
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    for (entry, offset) in [(0, 4096), (512, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Release);
    }
    tables.words[1538].store(IPA | RETIRED | USER, Ordering::Release);
    let peer_tables = Tables::new(ROOT + 0x100000, IPA, 0);
    for (entry, offset) in [(0, 4096), (512, 8192), (1024, 12288)] {
        peer_tables.words[entry].store(
            (peer_tables.base + offset) | PRESENT | WRITE | USER,
            Ordering::Release,
        );
    }
    peer_tables.words[1538].store(IPA | PRESENT | USER, Ordering::Release);
    {
        let mut root = portal.root(mm, 1).unwrap();
        let Decision::Work(grow) = root.brk(0x3000).unwrap() else {
            panic!("heap growth proposal");
        };
        // SAFETY: the fixture has installed the owned backing under this root.
        root.complete(unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                grow,
                ReservationBackingReceipt {
                    receipt: 1,
                    granted_bytes: 8192,
                    returned_bytes: 0,
                },
            )
            .unwrap()
        })
        .unwrap();
    }
    let index = zone.spaces.find(mm.raw()).unwrap();
    let access = portal.space_access(1).unwrap();
    access.raise(index);
    let pending = {
        let venue = RootReleaseVenue::new(region.table(), access.venue().unwrap()).unwrap();
        let mut root = venue
            .lock_resolved(
                index.index(),
                mm,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        root.begin_host_proposal().unwrap();
        let Decision::Work(shrink) = root.brk(0x2000).unwrap() else {
            panic!("pending shrink proposal");
        };
        shrink
    };
    let request = PortalBackingMaintenance::new(handle, pending, 0x2000).unwrap();
    let arenas = [&tables];
    let words = X86ForkWords { arenas: &arenas };
    let pool = carrick_el1_abi::CowGrantPool::new();
    let resident = residency();
    let venue = GuestCowVenue::<X86RetiredOwner, _> {
        words: &words,
        root: SubstrateGpa(ROOT),
        pool: &pool,
        residency: &resident,
        copy_window: CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
        publish_executable: None,
    };
    assert_eq!(
        portal
            .begin_backing_maintenance(request, 0)
            .unwrap()
            .scrub_retired_x86(
                &venue,
                |_, _| panic!("no grant must not copy"),
                || panic!("fatal")
            )
            .unwrap(),
        BackingMaintenanceProgress::Supply
    );
    let nz = |value| NonZeroU64::new(value).unwrap();
    let aliased = pool
        .publish(
            mm.raw(),
            IPA,
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: nz(20),
                mapping_id: nz(21),
                owner_generation: nz(22),
                inventory_revision: nz(23),
            },
        )
        .unwrap();
    assert!(
        portal
            .begin_backing_maintenance(request, 0)
            .unwrap()
            .scrub_retired_x86(
                &venue,
                |_, _| panic!("shared predecessor must not be zeroed"),
                || panic!("fatal"),
            )
            .is_err()
    );
    {
        let excluded = access.raise_and_wait_for_editor(index, || panic!("editor did not drain"));
        assert!(pool.revoke(&excluded, &aliased));
    }
    access.lower(index);
    let grant = pool
        .publish(
            mm.raw(),
            IPA + 0x100000,
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: nz(10),
                mapping_id: nz(11),
                owner_generation: nz(12),
                inventory_revision: nz(13),
            },
        )
        .unwrap();
    let predecessor = [0xa5u8; 4096];
    let mut replacement = [0xcdu8; 4096];
    assert_eq!(
        portal
            .begin_backing_maintenance(request, 0)
            .unwrap()
            .scrub_retired_x86(
                &venue,
                |source, destination| {
                    assert_eq!((source, destination), (IPA, grant.physical_ipa));
                    assert_eq!(tables.words[1538].load(Ordering::Acquire) & PRESENT, 0);
                    replacement.fill(0);
                },
                || panic!("fatal"),
            )
            .unwrap(),
        BackingMaintenanceProgress::Complete { next: 0x3000 }
    );
    assert_eq!(
        tables.words[1538].load(Ordering::Acquire) & ADDRESS,
        grant.physical_ipa
    );
    assert_eq!(tables.words[1538].load(Ordering::Acquire) & PRESENT, 0);
    assert_eq!(predecessor, [0xa5; 4096]);
    assert_eq!(replacement, [0; 4096]);
    assert_eq!(
        peer_tables.words[1538].load(Ordering::Acquire) & (ADDRESS | PRESENT),
        IPA | PRESENT,
        "the other live MM retains the predecessor"
    );
    assert!(zone.spaces.find(peer_mm.raw()).is_some());
    let completions: Vec<_> = {
        let excluded = access.raise_and_wait_for_editor(index, || panic!("editor did not drain"));
        pool.completions(&excluded).collect()
    };
    assert_eq!(completions.len(), 1);
    assert_eq!(
        completions[0].purpose,
        carrick_el1_abi::CowGrantPurpose::RetiredBacking
    );
    assert_eq!(completions[0].old_ipa, IPA);
    assert_eq!(completions[0].new_ipa, grant.physical_ipa);
    portal
        .root(mm, 1)
        .unwrap()
        // SAFETY: the invalid retained leaf has been privately zeroed and
        // repointed under the exact admitted maintenance editor above.
        .complete(unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                pending,
                ReservationBackingReceipt {
                    receipt: 2,
                    granted_bytes: 4096,
                    returned_bytes: 4096,
                },
            )
            .unwrap()
        })
        .unwrap();
    assert!(portal.begin_backing_maintenance(request, 0).is_err());
    access.lower(index);
}

#[test]
fn x86_owner_fork_arms_private_parent_and_restores_on_abort() {
    for shape in [
        X86ForkLeaf::Page,
        X86ForkLeaf::Large,
        X86ForkLeaf::MixedLarge,
    ] {
        x86_owner_fork_arm_and_abort(shape, false);
    }
}

/// #3079 (B), x86: a sibling edited the parent while the fork's editor was
/// released for the stock crossing. The exact rule still refuses it as
/// `ParentChanged`; the loaned fork rebases under the held editor and
/// root instead, keeps its request's identity, and arms the same child.
#[test]
fn x86_loaned_fork_rebases_a_parent_moved_during_its_stock_crossing() {
    for shape in [X86ForkLeaf::Page, X86ForkLeaf::Large] {
        x86_owner_fork_arm_and_abort(shape, true);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum X86ForkLeaf {
    /// One private 4 KiB page.
    Page,
    /// A wholly private 2 MiB page: armed in place, no table (#2276).
    Large,
    /// A read-only, NX 2 MiB page only partly private: fork must split it,
    /// and the split directory entries carry directory attributes, never
    /// the leaf's NX or missing WRITE (#2276 P0-1).
    MixedLarge,
}

fn x86_owner_fork_arm_and_abort(shape: X86ForkLeaf, moved: bool) {
    use carrick_el1_abi::{
        PortalForkRequest, PortalForkTableArena, PortalOperation, ReservationMm,
    };
    use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, COW, HUGE, MAY_WRITE};
    let mut region = Region::new();
    region.add_bank();
    let spaces = AddressSpaces::new();
    let pages = if shape == X86ForkLeaf::Large { 512 } else { 1 };
    let parent = admit(&region, &spaces, 77, ROOT, pages, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let parent_tables = Tables::new(ROOT, IPA, 1);
    for (entry, offset) in [(0, 4096), (513, 8192)] {
        parent_tables.words[entry]
            .store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Release);
    }
    let (slot, original) = match shape {
        X86ForkLeaf::Page => {
            parent_tables.words[1024]
                .store((ROOT + 12288) | PRESENT | WRITE | USER, Ordering::Release);
            (1536, IPA | PRESENT | WRITE | USER | MAY_WRITE | NX)
        }
        X86ForkLeaf::Large => (1024, IPA | PRESENT | WRITE | USER | HUGE | MAY_WRITE | NX),
        X86ForkLeaf::MixedLarge => (1024, IPA | PRESENT | USER | HUGE | NX),
    };
    parent_tables.words[slot].store(original, Ordering::Release);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    for arena in [&child, &supply] {
        for word in arena.words.iter() {
            word.store(0, Ordering::Release);
        }
    }
    let child_index = spaces.publish_closed(78, child.base, child.base).unwrap();
    let mut root = region
        .table()
        .lock_el1_resolved(spaces.find(parent.raw()).unwrap().index(), parent, &view, 0)
        .unwrap();
    let request = PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm: ReservationMm::new(78).unwrap(),
        child_tables: PortalForkTableArena::new(child.base, child.words.len() as u64 * 8).unwrap(),
        parent_tables: PortalForkTableArena::new(supply.base, supply.words.len() as u64 * 8)
            .unwrap(),
        kernel_control_ipa: 0xa000_0000,
    };
    let layout = root.layout();
    drop(root);
    region
        .table()
        .publish(child_index.index(), request.child_mm, layout)
        .unwrap();
    let arenas = [&parent_tables, &child, &supply];
    let words = X86ForkWords { arenas: &arenas };
    let scratch = ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap();
    let mut unpublished = if moved {
        // A sibling's edit during the crossing claims the next sequence.
        let sibling = portal
            .root(parent, 0)
            .unwrap()
            .next_transfer_sequence()
            .unwrap();
        let parent_gen_before = portal.root(parent, 0).unwrap().generation();
        assert!(matches!(
            portal.prepare_fork(
                request,
                scratch.clone(),
                &words,
                &carrick_el1_abi::CowGrantPool::new(),
                0,
            ),
            Err(MmError::ParentChanged)
        ));
        // A census-sized scratch the moved parent outgrew is the one
        // fallback, typed as contention, never NoMemory (ENOMEM), and must
        // not advance the parent's operation sequence.
        assert_eq!(
            portal
                .prepare_and_publish_loaned_fork(
                    request,
                    ForkScratch::new(request, 0).unwrap(),
                    &words,
                    &carrick_el1_abi::CowGrantPool::new(),
                    0,
                )
                .err(),
            Some(crate::mm_portal::LoanedForkError::Prepare(
                MmError::RebaseOutgrewLoan
            ))
        );
        assert_eq!(
            portal.root(parent, 0).unwrap().operation_sequence(),
            sibling.get()
        );
        let unpublished = portal
            .prepare_and_publish_loaned_fork(
                request,
                scratch,
                &words,
                &carrick_el1_abi::CowGrantPool::new(),
                0,
            )
            .expect("a loaned fork rebases and publishes a moved parent under one editor");
        let rebased = unpublished.completion().request;
        assert_eq!(rebased.identity(), request.identity());
        assert!(
            rebased.operation.sequence > sibling,
            "{shape:?}: the rebase claims a fresh sequence past the sibling's"
        );
        assert_eq!(
            rebased.operation.sequence.get(),
            portal.root(parent, 0).unwrap().operation_sequence()
        );
        assert_eq!(rebased.parent_generation, parent_gen_before);
        unpublished
    } else {
        let plan = portal
            .prepare_fork(
                request,
                scratch,
                &words,
                &carrick_el1_abi::CowGrantPool::new(),
                0,
            )
            .unwrap();
        portal.publish_fork(plan, &words, 0).unwrap()
    };
    if shape != X86ForkLeaf::MixedLarge {
        assert_eq!(unpublished.completion().parent_tables_used, 0, "{shape:?}");
    }
    if shape == X86ForkLeaf::MixedLarge {
        let directory = child.words[1024].load(Ordering::Acquire);
        assert_eq!(
            directory & !ADDRESS,
            PRESENT | WRITE | USER,
            "the child's split directory entry restricts nothing: {directory:#x}"
        );
        assert_eq!(
            parent_tables.words[1024].load(Ordering::Acquire),
            original,
            "an unchanged read-only parent keeps its large page"
        );
    } else {
        let parent_leaf = parent_tables.words[slot].load(Ordering::Acquire);
        let child_leaf = child.words[slot].load(Ordering::Acquire);
        for leaf in [parent_leaf, child_leaf] {
            assert_eq!(
                leaf & (COW | MAY_WRITE | WRITE),
                COW | MAY_WRITE,
                "{shape:?}"
            );
            assert_eq!(leaf & HUGE, original & HUGE, "armed in place: {shape:?}");
        }
    }
    assert!(spaces.grant(child_index, 78).is_none());
    unpublished.abort(&portal, &words, 0).unwrap();
    assert_eq!(parent_tables.words[slot].load(Ordering::Acquire), original);
    assert!(
        !region
            .table()
            .admitted(child_index.index(), request.child_mm)
    );
}

/// #3623 on x86: an outgrown copy against an unmoved parent (generation
/// and operation sequence unchanged since census) must refuse as `NoMemory`,
/// never `ParentChanged`/`Busy` with no release edge. A fresh census
/// counting the extra table still prepares.
#[test]
fn x86_owner_fork_refuses_unmoved_outgrown_tables_without_busy() {
    use carrick_el1_abi::{
        PortalForkRequest, PortalForkTableArena, PortalOperation, ReservationMm,
    };
    let mut region = Region::new();
    region.add_bank();
    let spaces = AddressSpaces::new();
    // A 4 MiB mapping: the extra table lands in its second 2 MiB.
    let parent = admit(&region, &spaces, 77, ROOT, 1024, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let parent_tables = Tables::new(ROOT, IPA, 1);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        parent_tables.words[entry]
            .store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Release);
    }
    parent_tables.words[1536].store(IPA | PRESENT | WRITE | USER | NX, Ordering::Release);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    for arena in [&child, &supply] {
        for word in arena.words.iter() {
            word.store(0, Ordering::Release);
        }
    }
    let child_index = spaces.publish_closed(78, child.base, child.base).unwrap();
    let mut root = region
        .table()
        .lock_el1_resolved(spaces.find(parent.raw()).unwrap().index(), parent, &view, 0)
        .unwrap();
    let request = PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm: ReservationMm::new(78).unwrap(),
        child_tables: PortalForkTableArena::new(child.base, child.words.len() as u64 * 8).unwrap(),
        parent_tables: PortalForkTableArena::new(supply.base, supply.words.len() as u64 * 8)
            .unwrap(),
        kernel_control_ipa: 0xa000_0000,
    };
    let layout = root.layout();
    drop(root);
    region
        .table()
        .publish(child_index.index(), request.child_mm, layout)
        .unwrap();
    let arenas = [&parent_tables, &child, &supply];
    let words = X86ForkWords { arenas: &arenas };
    let pool = carrick_el1_abi::CowGrantPool::new();
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    // Simulate a table-census mismatch with an unmoved parent: PD[1] gains a
    // page table holding one present, writable leaf with high address bits,
    // at VA 1 GiB + 2 MiB, while neither generation nor sequence advances.
    parent_tables.words[1025].store(
        (ROOT + 4 * 4096) | PRESENT | WRITE | USER,
        Ordering::Release,
    );
    parent_tables.words[2048].store(
        (IPA + 0x7f_e000) | PRESENT | WRITE | USER | NX,
        Ordering::Release,
    );
    assert_eq!(
        portal
            .prepare_fork(request, scratch, &words, &pool, 0)
            .map(|_| ())
            .err(),
        Some(MmError::NoMemory),
        "an unmoved outgrown copy must refuse, never answer ParentChanged/Busy without a release edge"
    );
    // A fresh census counts the extra table and prepares.
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(request, scratch, &words, &pool, 0)
        .unwrap();
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    unpublished.abort(&portal, &words, 0).unwrap();
}

/// #3836 (x86): mirrors `arm_fork_rebases_when_preselected_grant_applies_after_census`
/// on `X86Mmu`, including a multi-window `TransferContinuation` (`MmPortal::begin`
/// + `select` reusing `continuation.sequence()`, as `pread` into a fresh map does).
#[test]
fn x86_fork_rebases_when_preselected_grant_applies_after_census() {
    use carrick_core_abi::{PortalForkRequest, PortalForkTableArena, PortalOperation};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorRefusal, DescriptorTxn,
        DescriptorTxnId, PageSpan, TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};

    let mut region = Region::new();
    region.add_bank();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    // Reserve a second disjoint page at `VA + 8192` for a concurrent sibling fault.
    {
        use carrick_el1::memory::reservations::{Decision, Placement};
        let mut root = portal.root(parent, 0).unwrap();
        if let Decision::Work(req) = root
            .mmap(
                Placement::Fixed(VA + 8192),
                4096,
                carrick_core_abi::ReservationProtection::READ_WRITE,
            )
            .unwrap()
        {
            // SAFETY: test-only mapping with no descriptor or backing state.
            let completion = unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    req,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: req.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            root.complete(completion).unwrap();
        }
    }
    let parent_tables = Tables::new(ROOT, IPA, 1);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        parent_tables.words[entry]
            .store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Relaxed);
    }
    // Both pages (`VA` at index 1536 and `VA + 8192` at index 1538) are
    // initially absent so the fork census counts `custody = 0`.
    parent_tables.words[1536].store(0, Ordering::Release);
    parent_tables.words[1538].store(0, Ordering::Release);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let arenas = [&parent_tables, &child, &supply];
    let words = X86ForkWords { arenas: &arenas };
    let residency = residency();

    // 1. Two siblings start transfers (`begin` advances sequence to S and S+1)
    //    and select disjoint pages (`select` reuses `continuation.sequence()`)
    //    BEFORE census.
    let transfer = portal
        .begin(
            portal.admitted_handle(parent, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let TransferStep::Supply(window) = portal
        .select(
            &transfer,
            &words,
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency,
                slot: 0,
            },
        )
        .unwrap()
    else {
        panic!("absent x86 page must select a backing window");
    };
    let concurrent_transfer = portal
        .begin(
            portal.admitted_handle(parent, 0).unwrap(),
            GuestVa::new(VA + 8192),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let TransferStep::Supply(concurrent_window) = portal
        .select(
            &concurrent_transfer,
            &words,
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency,
                slot: 0,
            },
        )
        .unwrap()
    else {
        panic!("concurrent absent x86 page must select a backing window");
    };

    // 2. Fork censuses the parent AFTER the sibling's selection (sequence S+1)
    //    and BEFORE the grant is applied: census counts `custody = 0`.
    let child_index = spaces.publish_closed(78, child.base, 0).unwrap();
    let mut root = region
        .table()
        .lock_el1_resolved(spaces.find(parent.raw()).unwrap().index(), parent, &view, 0)
        .unwrap();
    let request = PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm: ReservationMm::new(78).unwrap(),
        child_tables: PortalForkTableArena::new(child.base, child.words.len() as u64 * 8).unwrap(),
        parent_tables: PortalForkTableArena::new(supply.base, supply.words.len() as u64 * 8)
            .unwrap(),
        kernel_control_ipa: 0xa000_0000,
    };
    let layout = root.layout();
    drop(root);
    region
        .table()
        .publish(child_index.index(), request.child_mm, layout)
        .unwrap();
    let seq_at_census = portal.root(parent, 0).unwrap().operation_sequence();
    assert_eq!(seq_at_census, request.operation.sequence.get());
    let scratch = portal.census_fork(request, &words, 0).unwrap();

    let nz = |n| NonZeroU64::new(n).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(parent.raw()),
            generation: nz(1),
        },
        root: SubstrateGpa(ROOT),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: 4096,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: nz(31),
                mapping_id: nz(32),
                owner_generation: nz(33),
                inventory_revision: nz(34),
            },
        },
        tables: TableGrants::NONE,
    };
    let slot = carrick_el1_abi::PortalGrantSlot::new();

    // Negative 1: stale mapping incarnation refuses without moving sequence.
    let stale_window = carrick_el1_abi::PortalGrantWindow {
        mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(
            window.mapping_incarnation.raw() + 1,
        )
        .unwrap(),
        ..window
    };
    assert!(slot.submit(stale_window, &txn));
    let stale_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert_eq!(
        stale_receipt.outcome,
        DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot)
    );
    assert!(slot.take_receipt(stale_window, &txn).is_some());
    assert_eq!(
        portal.root(parent, 0).unwrap().operation_sequence(),
        seq_at_census,
        "an unauthenticated x86 grant must leave operation_sequence unchanged"
    );

    // 3. Sibling applies the preselected grant through production `serve_grant`.
    assert!(slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.outcome, DescriptorOutcome::Applied(_)));
    assert!(slot.take_receipt(window, &txn).is_some());

    // 4. Fork prepares with its pre-grant census-sized scratch: MUST answer
    //    `RebaseOutgrewLoan` (contention), never `MmError::NoMemory` (ENOMEM).
    let pool = carrick_el1_abi::CowGrantPool::new();
    let mut intent = carrick_sched_core::ForkIntentSlot::none();
    assert_eq!(
        portal
            .prepare_and_publish_loaned_fork_with_intent(
                request,
                scratch,
                &words,
                &pool,
                0,
                &mut intent,
            )
            .err(),
        Some(crate::mm_portal::LoanedForkError::Prepare(
            MmError::RebaseOutgrewLoan
        )),
        "an x86 grant applied after census must surface as RebaseOutgrewLoan, never NoMemory"
    );
    let seq_after_first = portal.root(parent, 0).unwrap().operation_sequence();
    assert!(
        seq_after_first > seq_at_census,
        "an authenticated x86 grant application must advance operation_sequence"
    );

    // 4b. The concurrent sibling's preselected fault for `VA + 8192` must NOT
    //     be invalidated, starved, or reordered by the first grant's sequence
    //     advance.
    let concurrent_txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(parent.raw()),
            generation: nz(1),
        },
        root: SubstrateGpa(ROOT),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA + 8192,
                ipa: IPA + 8192,
                len: 4096,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA + 8192, 4096),
            backing: BackingIdentity {
                frame_id: nz(35),
                mapping_id: nz(36),
                owner_generation: nz(37),
                inventory_revision: nz(38),
            },
        },
        tables: TableGrants::NONE,
    };
    assert!(slot.submit(concurrent_window, &concurrent_txn));
    let concurrent_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("concurrent x86 fault after sequence advance must succeed")
        .expect("receipt");
    assert!(
        matches!(concurrent_receipt.outcome, DescriptorOutcome::Applied(_)),
        "sequence advance must not invalidate or reorder a legitimate concurrent x86 fault: {:?}",
        concurrent_receipt.outcome
    );
    assert!(
        slot.take_receipt(concurrent_window, &concurrent_txn)
            .is_some()
    );
    assert!(
        portal.root(parent, 0).unwrap().operation_sequence() > seq_after_first,
        "second authenticated x86 grant must advance operation_sequence monotonically"
    );

    // 5. Re-census on a fresh sequence (as the rerun does) and publish
    //    (`fork_pending == true`), then check both `fork_pending` boundaries:
    //    - Negative 2: an unauthorized grant (`fork_sequence: None`) still
    //      refuses with `StaleRoot` without advancing `operation_sequence`.
    //    - Negative 3: a fork-authorized grant during `fork_pending` must NOT
    //      fail with Busy.
    let mut fresh_request = request;
    fresh_request.operation.sequence = portal
        .root(parent, 0)
        .unwrap()
        .next_transfer_sequence()
        .unwrap();
    let fresh_scratch = portal.census_fork(fresh_request, &words, 0).unwrap();
    let mut unpublished = portal
        .prepare_and_publish_loaned_fork_with_intent(
            fresh_request,
            fresh_scratch,
            &words,
            &pool,
            0,
            &mut intent,
        )
        .expect("fresh x86 census after grant must publish");
    let fork_seq = unpublished.completion().request.operation.sequence;
    let seq_during_fork = portal.root(parent, 0).unwrap().operation_sequence();
    assert!(slot.submit(window, &txn));
    let unauth_fork_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("unauthorized x86 grant during fork_pending must refuse as StaleRoot, not Busy")
        .expect("receipt");
    assert_eq!(
        unauth_fork_receipt.outcome,
        DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
        "an unauthorized x86 grant during fork_pending must refuse as before"
    );
    assert!(slot.take_receipt(window, &txn).is_some());
    assert_eq!(
        portal.root(parent, 0).unwrap().operation_sequence(),
        seq_during_fork,
        "an unauthorized x86 grant during fork_pending must leave operation_sequence unchanged"
    );
    let fork_auth_window = carrick_el1_abi::PortalGrantWindow {
        fork_sequence: Some(fork_seq),
        ..window
    };
    assert!(slot.submit(fork_auth_window, &txn));
    let fork_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("fork-authorized x86 grant during fork_pending must not fail with Busy")
        .expect("receipt");
    assert_ne!(
        fork_receipt.outcome,
        DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
        "fork-authorized x86 grant must remain authenticated during fork_pending"
    );
    assert!(slot.take_receipt(fork_auth_window, &txn).is_some());
    unpublished.abort(&portal, &words, 0).unwrap();
}

#[test]
fn x86_portal_grant_publishes_only_its_resident_page() {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, PageSpan,
        TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    let mut region = Region::new();
    region.add_bank();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 1, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let tables = Tables::new(ROOT, IPA, 2);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Relaxed);
    }
    tables.words[1536].store(0, Ordering::Relaxed);
    tables.words[1537].store(0, Ordering::Relaxed);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let residency = residency();
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let TransferStep::Supply(window) = portal
        .select(
            &transfer,
            &words,
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency,
                slot: 0,
            },
        )
        .unwrap()
    else {
        panic!("unmapped x86 owner page must request backing");
    };
    let one = NonZeroU64::MIN;
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: one,
            generation: one,
        },
        root: SubstrateGpa(ROOT),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: 8192,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: one,
                mapping_id: one,
                owner_generation: one,
                inventory_revision: one,
            },
        },
        tables: TableGrants::NONE,
    };
    let slot = carrick_el1_abi::PortalGrantSlot::new();
    assert!(slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.outcome, DescriptorOutcome::Applied(_)));
    assert!(slot.take_receipt(window, &txn).is_some());
    let resident = carrick_mmu_core::x86::descriptor_txn::translate_leaf(
        &words,
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(ROOT)).unwrap(),
        carrick_guest_arch::UserVa::new(VA),
        carrick_mmu_core::x86::descriptor_txn::Access::Read,
        true,
    )
    .unwrap();
    assert_eq!(resident.output.raw(), IPA);
    assert!(matches!(
        carrick_mmu_core::x86::descriptor_txn::translate_leaf(
            &words,
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(ROOT))
                .unwrap(),
            carrick_guest_arch::UserVa::new(VA + 4096),
            carrick_mmu_core::x86::descriptor_txn::Access::Read,
            true,
        ),
        Err(carrick_mmu_core::x86::descriptor_txn::FaultClass::NotPresent)
    ));
}

fn transfer_fixture(pages: usize, unrelated: usize) {
    let mut region = Region::new();
    region.add_bank();
    let spaces = AddressSpaces::new();
    let mms = [
        admit(&region, &spaces, 1, ROOT, pages, unrelated),
        admit(&region, &spaces, 2, ROOT + 0x10000, pages, 512),
    ];
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    for (index, mm) in mms.into_iter().enumerate() {
        let tables = Tables::new(
            ROOT + index as u64 * 0x10000,
            IPA + index as u64 * 0x1000000,
            pages,
        );
        for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
            tables.words[entry].store(
                (tables.base + offset) | PRESENT | WRITE | USER,
                Ordering::Relaxed,
            );
        }
        for page in 0..pages {
            tables.words[1536 + page].store(
                (IPA + index as u64 * 0x1000000 + page as u64 * 4096) | PRESENT | WRITE | USER | NX,
                Ordering::Relaxed,
            );
        }
        let maintenance = CallerInvalidatesAsid;
        let live = tables.live(&maintenance);
        let words = CountWords {
            words: &live,
            loads: core::cell::Cell::new(0),
        };
        let mut transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(VA),
                pages as u64 * 4096,
                TransferIntent::UserWrite,
                0,
            )
            .unwrap();
        for page in 0..pages {
            let step = portal
                .select(
                    &transfer,
                    &words,
                    carrick_core::mm::transaction::SelectionVenues {
                        prepared: &mut NoopPreparedResolver,
                        cow: &mut NoopCowResolver,
                        residency: &residency(),
                        slot: 0,
                    },
                )
                .unwrap();
            let TransferStep::Selected(selected) = step else {
                panic!("resident x86 owner page must be selected: {step:?}")
            };
            assert_eq!(
                selected.ipa,
                IPA + index as u64 * 0x1000000 + page as u64 * 4096
            );
            assert!(!selected.executable);
            portal
                .revalidate(&transfer, selected, &words, 0)
                .unwrap()
                .unwrap()
                .complete(&mut transfer)
                .unwrap();
        }
        assert!(transfer.is_complete());
        assert_eq!(
            words.loads.get(),
            8 * pages,
            "two four-level walks per touched page; unrelated reservations add no descriptor work"
        );
    }
}

#[test]
fn x86_transfer_16_pages() {
    transfer_fixture(16, 16);
}
#[test]
fn x86_transfer_64_pages() {
    transfer_fixture(64, 16);
}
#[test]
fn x86_transfer_256_pages() {
    transfer_fixture(256, 16);
}

#[test]
fn x86_wrong_output_pin_refuses_before_preparing_copy() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mms = [
        admit(&region, &spaces, 1, ROOT, 1, 16),
        admit(&region, &spaces, 2, ROOT + 0x10000, 1, 16),
    ];
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view)
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let tables = Tables::new(ROOT, IPA, 1);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        tables.words[entry].store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Relaxed);
    }
    tables.words[1536].store(IPA | PRESENT | WRITE | USER | NX, Ordering::Relaxed);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let transfer = portal
        .begin(
            portal.admitted_handle(mms[0], 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let TransferStep::Selected(selected) = portal
        .select(
            &transfer,
            &words,
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency(),
                slot: 0,
            },
        )
        .unwrap()
    else {
        panic!("resident page must select")
    };
    let mut request = selected
        .request(
            TransferIntent::UserWrite,
            carrick_el1_abi::PortalRetainedData {
                record: NonZeroU64::new(7).unwrap(),
                vm_generation: NonZeroU64::new(1).unwrap(),
                owner: Some((NonZeroU64::new(3).unwrap(), NonZeroU64::new(1).unwrap())),
            },
        )
        .unwrap();
    request.selected.ipa += 0x1000000; // same VA, peer physical output
    assert!(
        prepare_transfer(&portal, request, &words, 0)
            .unwrap()
            .is_none()
    );
    assert!(
        !region
            .table()
            .lock(spaces.find(mms[0].raw()).unwrap().index(), mms[0])
            .unwrap()
            .has_prepared_copy()
    );
}

/// Witness 5 (#3633, x86 maintenance): `begin_backing_maintenance` enters as a
/// `Passing` editor under a raised host pause AND a set fork-intent marker,
/// preserves the marker across the maintenance borrow, and releases cleanly.
#[test]
fn x86_backing_maintenance_passes_under_host_pause_and_fork_intent() {
    use carrick_el1::memory::reservations::{Decision, RootReleaseVenue};
    use carrick_el1_abi::{
        PortalBackingMaintenance, ReservationBackingReceipt, ReservationCompletion,
    };
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap()
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    {
        let mut root = portal.root(mm, 1).unwrap();
        let Decision::Work(grow) = root.brk(0x3000).unwrap() else {
            panic!("heap growth proposal");
        };
        // SAFETY: fixture installs owned backing under this root.
        root.complete(unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                grow,
                ReservationBackingReceipt {
                    receipt: 1,
                    granted_bytes: 8192,
                    returned_bytes: 0,
                },
            )
            .unwrap()
        })
        .unwrap();
    }
    let index = zone.spaces.find(mm.raw()).unwrap();
    let access = portal.space_access(1).unwrap();
    access.raise(index);
    let pending = {
        let venue = RootReleaseVenue::new(region.table(), access.venue().unwrap()).unwrap();
        let mut root = venue
            .lock_resolved(
                index.index(),
                mm,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        root.begin_host_proposal().unwrap();
        let Decision::Work(shrink) = root.brk(0x2000).unwrap() else {
            panic!("pending shrink proposal");
        };
        shrink
    };
    let request = PortalBackingMaintenance::new(handle, pending, 0x2000).unwrap();

    // Plant a live fork intent on the paused MM.
    let forker = carrick_sched_core::RecordId::from_raw(3).unwrap();
    assert!(
        zone.spaces
            .plant_fork_intent_for_test(index, mm.raw(), forker, 5)
    );
    assert!(zone.spaces.has_fork_intent(index));

    // Passing maintenance borrow must be admitted despite the fork intent and
    // preserve the intent both while held and after drop.
    let maint = portal
        .begin_backing_maintenance(request, 0)
        .expect("passing maintenance editor must not defer to fork intent");
    assert!(zone.spaces.has_fork_intent(index));
    assert!(
        zone.spaces
            .active_editor(index)
            .is_some_and(carrick_sched_core::EditorHolder::is_passing)
    );
    drop(maint);
    assert!(zone.spaces.has_fork_intent(index));
    assert_eq!(zone.spaces.active_editor(index), None);

    zone.spaces.clear_fork_intent_for_test(index);
    access.lower(index);
}

/// Witness 5 (#3633, x86 fork abort + loaned fork intent lifecycle):
/// - `UnpublishedEl1Child::abort` enters as a `Passing` editor under a foreign
///   fork-intent marker without quarantining, restoring the parent leaf and
///   preserving the foreign intent marker.
/// - `prepare_and_publish_loaned_fork_with_intent` marks intent under its held
///   editor on `RebaseOutgrewLoan` and clears intent atomically under its
///   publish hold when the rerun succeeds.
#[test]
fn x86_unpublished_child_abort_passes_under_foreign_fork_intent_and_loaned_fork_intent_lifecycle() {
    use carrick_el1_abi::{
        PortalForkRequest, PortalForkTableArena, PortalOperation, ReservationMm,
    };
    use carrick_mmu_core::x86::descriptor_txn::MAY_WRITE;
    use carrick_sched_core::{AffinitySource, ForkIntentSlot, ThreadIdentity};

    let mut region = Region::new();
    region.add_bank();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap()
        .with_mmu(carrick_mmu_core::x86::owner_mmu::X86Mmu);
    let parent_index = zone.spaces.find(parent.raw()).unwrap();

    let parent_tables = Tables::new(ROOT, IPA, 1);
    for (entry, offset) in [(0, 4096), (513, 8192), (1024, 12288)] {
        parent_tables.words[entry]
            .store((ROOT + offset) | PRESENT | WRITE | USER, Ordering::Release);
    }
    let original = IPA | PRESENT | WRITE | USER | MAY_WRITE | NX;
    parent_tables.words[1536].store(original, Ordering::Release);

    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    for arena in [&child, &supply] {
        for word in arena.words.iter() {
            word.store(0, Ordering::Release);
        }
    }
    let child_index = zone
        .spaces
        .publish_closed(78, child.base, child.base)
        .unwrap();
    let mut root = portal.root(parent, 0).unwrap();
    let request = PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm: ReservationMm::new(78).unwrap(),
        child_tables: PortalForkTableArena::new(child.base, child.words.len() as u64 * 8).unwrap(),
        parent_tables: PortalForkTableArena::new(supply.base, supply.words.len() as u64 * 8)
            .unwrap(),
        kernel_control_ipa: 0xa000_0000,
    };
    let layout = root.layout();
    drop(root);
    region
        .table()
        .publish(child_index.index(), request.child_mm, layout)
        .unwrap();

    let arenas = [&parent_tables, &child, &supply];
    let words = X86ForkWords { arenas: &arenas };

    // Allocate a live forker record so it can mint a real ForkIntent.
    let forker = zone
        .alloc_record(ThreadIdentity {
            tid: 501,
            serial: 501,
            mm: parent.raw(),
            file_table: 1,
            generation: 1,
            affinity: 0,
            affinity_source: AffinitySource::UNBOUND,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    zone.publish_park(forker, 1);
    let forker_ref = zone.record_ref(forker);
    let mut intent_slot = ForkIntentSlot::from_intent(zone.live_fork_intent(forker_ref));
    assert!(!intent_slot.is_marked());

    // Advance parent sequence to simulate a sibling edit during stock crossing.
    let _ = portal
        .root(parent, 0)
        .unwrap()
        .next_transfer_sequence()
        .unwrap();

    // Outgrown loan: must mark fork intent under the held editor before returning
    // `RebaseOutgrewLoan`, so ordinary editors defer while the fork reruns.
    let err = portal
        .prepare_and_publish_loaned_fork_with_intent(
            request,
            ForkScratch::new(request, 0).unwrap(),
            &words,
            &carrick_el1_abi::CowGrantPool::new(),
            0,
            &mut intent_slot,
        )
        .err();
    assert_eq!(
        err,
        Some(crate::mm_portal::LoanedForkError::Prepare(
            MmError::RebaseOutgrewLoan
        ))
    );
    assert!(
        intent_slot.is_marked(),
        "RebaseOutgrewLoan must mark fork intent under the held editor"
    );
    assert!(zone.spaces.has_fork_intent(parent_index));

    // Ordinary editor must defer while fork holds intent.
    assert_eq!(
        zone.spaces
            .try_begin_edit_cause(
                parent_index,
                parent.raw(),
                carrick_sched_core::EditorHolder::from_worker(2).unwrap(),
                portal.space_access(2).unwrap().venue(),
            )
            .err(),
        Some(carrick_sched_core::spaces::EditAdmissionRefusal::Editor)
    );

    // Rerun with sufficient scratch: wins under its own intent, publishes child,
    // and atomically clears the entire editor word to zero under the publish hold.
    let scratch = ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap();
    let mut unpublished = portal
        .prepare_and_publish_loaned_fork_with_intent(
            request,
            scratch,
            &words,
            &carrick_el1_abi::CowGrantPool::new(),
            0,
            &mut intent_slot,
        )
        .expect("marked fork must win under its own intent and publish");
    assert!(
        !intent_slot.is_marked(),
        "publish must consume and clear the fork-intent claim"
    );
    assert!(
        zone.spaces.is_editor_word_clear(parent_index),
        "publish must leave active_editor wholly zero"
    );

    // Now plant a foreign fork intent on parent before aborting the unpublished
    // child: abort uses Passing admission, must succeed (no quarantine), restore
    // parent_tables leaf, and preserve the foreign intent marker.
    let foreign = carrick_sched_core::RecordId::from_raw(9).unwrap();
    assert!(
        zone.spaces
            .plant_fork_intent_for_test(parent_index, parent.raw(), foreign, 17)
    );
    unpublished
        .abort(&portal, &words, 0)
        .expect("passing unpublished child abort must succeed under foreign fork intent");
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
    assert!(
        zone.spaces.has_fork_intent(parent_index),
        "passing abort must preserve foreign fork intent"
    );
    assert_eq!(zone.spaces.active_editor(parent_index), None);
    zone.spaces.clear_fork_intent_for_test(parent_index);
    zone.free_record(forker);
}
