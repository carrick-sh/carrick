use super::test_support::*;
use super::*;
use carrick_el1::fault::{NoopCowResolver, NoopPreparedResolver};
use carrick_el1_abi::{
    FrameGrantMailbox, FrameGrantResidencyTable, ReservationNodeFlags, ReservationProtection,
    ReservationRange,
};
use carrick_mmu_core::aarch64::descriptor_txn::CallerInvalidatesAsid;
use carrick_sched_core::AddressSpaces;
use core::sync::atomic::Ordering;

/// A COW grant pool with no grant published: a fork's parent has no
/// unsettled guest COW completion.
fn no_cow() -> &'static carrick_el1_abi::CowGrantPool {
    static NO_COW: carrick_el1_abi::CowGrantPool = carrick_el1_abi::CowGrantPool::new();
    &NO_COW
}

#[test]
fn permission_transition_rounds_preserve_separate_signal_stack_owner_writes() {
    use carrick_core::mm::transaction::{SelectionVenues, UserWriteRequest, UserWriteVenue};
    use carrick_core::mm::transfer::ValidatedChunk;
    use carrick_el1_abi::{Aarch64ParkedContext, PortalGrantWindow};
    use carrick_mmu_core::aarch64::{GuestLeafPublication, GuestPermissionEdit, LeafAccess};
    use carrick_mmu_core::owner_mmu::{Aarch64Mmu, OwnerMmu};

    struct StackCopy {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: Box<FrameGrantResidencyTable>,
        bytes: Vec<u8>,
        copies: usize,
    }
    impl UserWriteVenue<Aarch64ParkedContext> for StackCopy {
        type Prepared = NoopPreparedResolver;
        type Cow = NoopCowResolver;
        type Error = ();
        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency: &self.residency,
                slot: 0,
            }
        }
        fn settle_completions(
            &mut self,
            _: &UserWriteRequest<'_>,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            Ok(())
        }
        fn supply_cow(
            &mut self,
            _: PortalGrantWindow,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            panic!("permission edits must not allocate frames")
        }
        fn copy(&mut self, fence: &ValidatedChunk<'_, Aarch64ParkedContext>, bytes: &[u8]) -> bool {
            let chunk = fence.selected();
            assert_eq!(chunk.ipa, IPA + chunk.va.raw() - VA);
            let offset = (chunk.ipa - IPA) as usize;
            self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
            self.copies += 1;
            true
        }
    }

    const PAGES: usize = 256;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, PAGES + 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, PAGES + 2);
    // Publish the real private-leaf tags rather than manufacturing COW bits.
    for word in &tables.words[1536..1536 + PAGES] {
        word.store(0, Ordering::Relaxed);
    }
    {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
            execute_descriptor_op,
        };
        let one = NonZeroU64::MIN;
        assert!(matches!(
            execute_descriptor_op(
                &tables.live(&CallerInvalidatesAsid),
                carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
                DescriptorOp::Prepare {
                    publication: GuestLeafPublication {
                        va: VA,
                        ipa: IPA,
                        len: PAGES as u64 * 4096,
                        writable: true,
                        executable: false
                    },
                    resident: PageSpan::new(VA, PAGES as u64 * 4096),
                    backing: BackingIdentity {
                        frame_id: one,
                        mapping_id: one,
                        owner_generation: one,
                        inventory_revision: one
                    },
                },
                &TableGrants::NONE,
                &mut InlineJournal::new()
            ),
            DescriptorOutcome::Applied(_)
        ));
    }
    let stack = VA + PAGES as u64 * 4096;
    {
        let mut root = portal.root(mm, 0).unwrap();
        let range = ReservationRange::new(stack, stack + 8192).unwrap();
        root.retire_opaque(range).unwrap();
        root.insert_opaque(
            range,
            ReservationProtection::READ_WRITE,
            ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::GROWSDOWN),
        )
        .unwrap();
    }
    let mut copy = StackCopy {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: residency(),
        bytes: vec![0; (PAGES + 2) * 4096],
        copies: 0,
    };
    let mut expected: Vec<u64> = (0..PAGES)
        .map(|page| 0xC411_5045_524D_0000u64 ^ page as u64)
        .collect();
    for page in 0..PAGES {
        copy.bytes[page * 4096..page * 4096 + 8]
            .copy_from_slice(&(0xC411_5045_524D_0000u64 ^ page as u64).to_ne_bytes());
    }
    let words = tables.live(&CallerInvalidatesAsid);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let verify = |copy: &StackCopy, expected: &[u64]| {
        for (page, value) in expected.iter().enumerate() {
            let translation = Aarch64Mmu::translate(
                &words,
                Aarch64Mmu::root(ROOT).unwrap(),
                carrick_guest_arch::UserVa::new(VA + page as u64 * 4096),
                LeafAccess::Read,
                true,
            )
            .unwrap()
            .unwrap();
            let offset = (translation.output.raw() - IPA) as usize;
            assert_eq!(&copy.bytes[offset..offset + 8], &value.to_ne_bytes());
        }
    };
    let frame =
        vec![0x5a; core::mem::size_of::<carrick_personality_linux::signal::arm::SignalFrame>()];
    for round in 0..4 {
        for (bits, page, access) in [
            (1, round, LeafAccess::Write),
            (0, (round * 17 + 1) % PAGES, LeafAccess::Read),
        ] {
            let range = ReservationRange::new(VA, stack).unwrap();
            let decision = portal
                .root(mm, 0)
                .unwrap()
                .mprotect(range, ReservationProtection::from_bits(bits).unwrap())
                .unwrap();
            let carrick_el1::memory::reservations::Decision::Work(request) = decision else {
                panic!("protection edit must publish owner work")
            };
            unsafe {
                carrick_mmu_core::aarch64::protect_existing_el1_private_pages(
                    tables.words.as_ptr().cast_mut(),
                    ROOT,
                    tables.words.len() * 8,
                    None,
                    GuestPermissionEdit {
                        va: VA,
                        len: stack - VA,
                        readable: bits != 0,
                        writable: false,
                        executable: false,
                        cow_ceiling: None,
                        absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                    },
                )
            }
            .unwrap();
            let receipt = unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            portal.root(mm, 0).unwrap().complete(receipt).unwrap();
            if bits == 1 {
                verify(&copy, &expected);
            }
            assert!(
                Aarch64Mmu::translate(
                    &words,
                    Aarch64Mmu::root(ROOT).unwrap(),
                    carrick_guest_arch::UserVa::new(VA + page as u64 * 4096),
                    access,
                    true
                )
                .is_err()
            );
            // The deliberate denied access needs a multi-page signal-frame write
            // into a different, host-imported stack in this exact MM.
            portal
                .write_user_bytes(
                    UserWriteRequest {
                        handle,
                        address: carrick_guest_arch::UserVa::new(stack + 8192 - frame.len() as u64),
                        bytes: &frame,
                        slot: carrick_guest_arch::SlotId::new(0),
                    },
                    &words,
                    &mut copy,
                )
                .unwrap();
            let decision = portal
                .root(mm, 0)
                .unwrap()
                .mprotect(range, ReservationProtection::READ_WRITE)
                .unwrap();
            let carrick_el1::memory::reservations::Decision::Work(request) = decision else {
                panic!("restore work")
            };
            unsafe {
                carrick_mmu_core::aarch64::protect_existing_el1_private_pages(
                    tables.words.as_ptr().cast_mut(),
                    ROOT,
                    tables.words.len() * 8,
                    None,
                    GuestPermissionEdit {
                        va: VA,
                        len: stack - VA,
                        readable: true,
                        writable: true,
                        executable: false,
                        cow_ceiling: None,
                        absent: carrick_mmu_core::aarch64::AbsentLeaves::Refuse,
                    },
                )
            }
            .unwrap();
            let receipt = unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            portal.root(mm, 0).unwrap().complete(receipt).unwrap();
            if bits == 1 {
                // Retry the denied store after the handler's RW restoration.
                let translation = Aarch64Mmu::translate(
                    &words,
                    Aarch64Mmu::root(ROOT).unwrap(),
                    carrick_guest_arch::UserVa::new(VA + page as u64 * 4096),
                    LeafAccess::Write,
                    true,
                )
                .unwrap()
                .unwrap();
                expected[page] = 0xC411_5752_4954_0000u64 ^ round as u64;
                let offset = (translation.output.raw() - IPA) as usize;
                copy.bytes[offset..offset + 8].copy_from_slice(&expected[page].to_ne_bytes());
            }
            verify(&copy, &expected);
        }
    }
    assert_eq!(
        copy.copies, 16,
        "two page-bounded copies per frame, eight frames"
    );
}
#[test]
fn transfer_fence_bounds_remap_to_one_chunk() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 2);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let mut transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            8192,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let chunk = selected(select(&portal, &transfer, &tables));
    let fence = portal
        .revalidate(&transfer, chunk, &words, 0)
        .unwrap()
        .unwrap();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                assert!(
                    spaces
                        .try_begin_edit(
                            spaces.find(mm.raw()).unwrap(),
                            mm.raw(),
                            carrick_sched_core::EditorHolder::from_worker(1).unwrap()
                        )
                        .is_none()
                )
            })
            .join()
            .unwrap();
    });
    assert_eq!(fence.selected().len, 4096); // Copy occurs before remap can acquire.
    fence.complete(&mut transfer).unwrap();
    let _editor = spaces
        .try_begin_edit(
            spaces.find(mm.raw()).unwrap(),
            mm.raw(),
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    assert_eq!(transfer.offset(), 4096);
}

#[test]
fn stopped_target_uses_open_mm_without_el0_entry() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    assert_eq!(selected(select(&portal, &transfer, &tables)).ipa, IPA);
}

#[test]
fn closed_target_gate_suspends_owned_position() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let index = spaces.find(mm.raw()).unwrap();
    spaces.close(index);
    assert_eq!(select(&portal, &transfer, &tables), TransferStep::Suspended);
    assert_eq!(transfer.offset(), 0);
    spaces.open(index);
    assert!(matches!(
        select(&portal, &transfer, &tables),
        TransferStep::Selected(_)
    ));
}

#[test]
fn owner_lazy_selection_keeps_supply_owned_when_fault_mailbox_is_occupied() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(0, Ordering::Release);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let mailbox = FrameGrantMailbox::new();
    assert!(carrick_el1::fault::request_lazy_frames(
        &mailbox,
        99,
        VA,
        1,
        carrick_el1_abi::ReservationIncarnation::new(1).unwrap()
    ));
    let result = portal
        .select(
            &transfer,
            &tables.live(&CallerInvalidatesAsid),
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency(),
                slot: 0,
            },
        )
        .unwrap();
    assert!(
        matches!(result, TransferStep::Supply(window) if window.operation.mm == mm),
        "owner selection must retain its supply receipt independently of fault transport occupancy"
    );
    assert_eq!(mailbox.claim_request().unwrap().mm_key, 99);
}

/// A bulk first-touch grant can leave a prepared leaf several pages past its
/// first resident page. A later host copyout must consume that exact backing
/// through the owner instead of requesting overlapping physical inventory.
#[test]
fn prepared_bulk_leaf_and_live_residency_select_existing_owner_page() {
    use carrick_el1::fault::PreparedPageResolver;
    use carrick_el1_abi::FrameGrantResidencyIdentity;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{
        GuestLeafPublication, GuestPreparedCommit, GuestPreparedCommitError, LeafAccess,
        SubstrateGpa, commit_existing_el1_prepared_page,
    };

    struct Prepared<'a> {
        tables: &'a Tables,
        result: core::cell::Cell<Option<Result<GuestPreparedCommit, GuestPreparedCommitError>>>,
    }
    impl PreparedPageResolver for Prepared<'_> {
        fn commit_prepared(
            &mut self,
            ttbr0: u64,
            va: u64,
            expected_ipa: u64,
            access: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            // SAFETY: Tables owns an aligned, live primary image for this MM.
            let result = unsafe {
                commit_existing_el1_prepared_page(
                    self.tables.words.as_ptr().cast_mut(),
                    ttbr0,
                    self.tables.words.len() * 8,
                    None,
                    va,
                    expected_ipa,
                    access,
                )
            };
            self.result.set(Some(result));
            result
        }
    }

    for (length, page_offset) in [(4 * 4096, 2 * 4096), (8 * 4096, 4 * 4096)] {
        let region = Region::new();
        let spaces = AddressSpaces::new();
        let mm = admit(&region, &spaces, 77, ROOT, 8, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
        let tables = Tables::new(ROOT, IPA, 0);
        let maintenance = CallerInvalidatesAsid;
        let words = tables.live(&maintenance);
        let first = VA;
        let later = VA + page_offset;
        let mut journal = InlineJournal::new();
        let nz = |value| NonZeroU64::new(value).unwrap();
        let outcome = execute_descriptor_op(
            &words,
            SubstrateGpa(ROOT),
            DescriptorOp::Prepare {
                publication: GuestLeafPublication {
                    va: first,
                    ipa: IPA,
                    len: length,
                    writable: true,
                    executable: false,
                },
                resident: PageSpan::new(first, 4096),
                backing: BackingIdentity {
                    frame_id: nz(6),
                    mapping_id: nz(7),
                    owner_generation: nz(8),
                    inventory_revision: nz(9),
                },
            },
            &TableGrants::NONE,
            &mut journal,
        );
        assert!(
            matches!(outcome, DescriptorOutcome::Applied(_)),
            "{outcome:?}"
        );
        let residency = residency();
        residency
            .publish(FrameGrantResidencyIdentity {
                mm_key: mm.raw(),
                semantic_base: first,
                physical_ipa: IPA,
                len: length,
                mapping_id: 7,
                frame_id: 6,
                owner_generation: 8,
                inventory_revision: 9,
            })
            .unwrap();
        let page = residency.lookup(mm.raw(), later).unwrap();
        assert_eq!(page.expected_ipa, IPA + page_offset);
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(later + 5),
                4091,
                TransferIntent::UserWrite,
                0,
            )
            .unwrap();
        let mut prepared = Prepared {
            tables: &tables,
            result: core::cell::Cell::new(None),
        };
        let selected = portal
            .select(
                &transfer,
                &words,
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut prepared,
                    cow: &mut NoopCowResolver,
                    residency: &residency,
                    slot: 0,
                },
            )
            .unwrap();
        assert_eq!(
            prepared.result.get(),
            Some(Ok(GuestPreparedCommit::Committed)),
            "prepared leaf refused the exact live residency"
        );
        let TransferStep::Selected(selected) = selected else {
            panic!("live prepared grant requested a second physical owner: {selected:?}")
        };
        assert_eq!(selected.ipa, IPA + page_offset + 5);
        assert!(residency.is_guest_committed(mm.raw(), later));
    }
}

/// #2701: a fork leaves a prepared, never-touched leaf to be armed
/// copy-on-write when it becomes resident. A kernel write (a syscall's
/// copy-out, a signal frame) commits that leaf inside the owner selection,
/// which makes it a valid read-only leaf. The selection must then take its
/// COW arm for the refused write, exactly as it does when the first
/// translation refuses; before the fix it answered `MmError::Fault`.
#[test]
fn committed_inherited_prepared_leaf_takes_the_cow_arm_for_a_kernel_write() {
    use carrick_el1::fault::{CowResolution, CowResolver, PreparedPageResolver};
    use carrick_el1_abi::FrameGrantResidencyIdentity;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{
        GuestLeafPublication, GuestPreparedCommit, GuestPreparedCommitError, LeafAccess,
        SubstrateGpa, commit_existing_el1_prepared_page,
    };

    struct Prepared<'a> {
        tables: &'a Tables,
        commits: u32,
    }
    impl PreparedPageResolver for Prepared<'_> {
        fn commit_prepared(
            &mut self,
            ttbr0: u64,
            va: u64,
            expected_ipa: u64,
            access: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            self.commits += 1;
            // SAFETY: Tables owns an aligned, live primary image for this MM.
            unsafe {
                commit_existing_el1_prepared_page(
                    self.tables.words.as_ptr().cast_mut(),
                    ttbr0,
                    self.tables.words.len() * 8,
                    None,
                    va,
                    expected_ipa,
                    access,
                )
            }
        }
    }
    /// The pool is empty: the arm must ask for a COW supply window.
    struct EmptyPool {
        asked: Vec<u64>,
    }
    impl CowResolver for EmptyPool {
        fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
            false
        }
        fn resolve_cow_outcome(&mut self, _: u64, _: u64, far: u64) -> CowResolution {
            self.asked.push(far);
            CowResolution::NeedsSupply
        }
    }

    /// `SW_FORK_COW_DEFERRED`: the fork's marker on an invalid prepared leaf.
    const FORK_COW_DEFERRED: u64 = 1 << 59;
    let (length, page_offset) = (4 * 4096u64, 2 * 4096u64);
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 8, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let later = VA + page_offset;
    let nz = |value| NonZeroU64::new(value).unwrap();
    let outcome = execute_descriptor_op(
        &words,
        SubstrateGpa(ROOT),
        DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: length,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: nz(6),
                mapping_id: nz(7),
                owner_generation: nz(8),
                inventory_revision: nz(9),
            },
        },
        &TableGrants::NONE,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(outcome, DescriptorOutcome::Applied(_)),
        "{outcome:?}"
    );
    // What the owner fork leaves in the parent and the child for this page.
    let leaf = &tables.words[1536 + (page_offset / 4096) as usize];
    let prepared_leaf = leaf.load(Ordering::Acquire);
    assert_eq!(
        prepared_leaf & 1,
        0,
        "the later page is prepared, not valid"
    );
    leaf.store(prepared_leaf | FORK_COW_DEFERRED, Ordering::Release);
    let residency = residency();
    residency
        .publish(FrameGrantResidencyIdentity {
            mm_key: mm.raw(),
            semantic_base: VA,
            physical_ipa: IPA,
            len: length,
            mapping_id: 7,
            frame_id: 6,
            owner_generation: 8,
            inventory_revision: 9,
        })
        .unwrap();
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(later + 5),
            8,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let mut prepared = Prepared {
        tables: &tables,
        commits: 0,
    };
    let mut cow = EmptyPool { asked: Vec::new() };
    let step = portal.select(
        &transfer,
        &words,
        carrick_core::mm::transaction::SelectionVenues {
            prepared: &mut prepared,
            cow: &mut cow,
            residency: &residency,
            slot: 0,
        },
    );
    let committed = leaf.load(Ordering::Acquire);
    assert_eq!(
        prepared.commits, 1,
        "the prepared leaf commits exactly once"
    );
    assert_eq!(
        (committed & 1, committed & FORK_COW_DEFERRED),
        (1, 0),
        "the commit made the leaf valid and consumed the fork marker: {committed:#x}"
    );
    assert_eq!(
        cow.asked,
        [later + 5],
        "the write the committed leaf refuses takes the COW arm once: {step:?}"
    );
    assert!(
        matches!(&step, Ok(TransferStep::CowSupply(window)) if window.fault_page == later),
        "an empty pool asks for this page's COW supply, never Fault: {step:?}"
    );
}

#[test]
fn owner_grant_rejects_recycled_range_after_host_reconciliation() {
    use carrick_el1::memory::reservations::{Decision, Placement, ReservationFaultPlan};

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    tables.words[1536].store(0, Ordering::Release);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let TransferStep::Supply(window) = select(&portal, &transfer, &tables) else {
        panic!("untouched mapping must request owner supply")
    };
    let stale = ReservationFaultPlan {
        mm,
        mapping_incarnation: window.mapping_incarnation,
        range: window.range,
        protection: window.protection,
        fault_page: window.fault_page,
    };
    // Model a host munmap and fixed remap after deferred-return
    // reconciliation, but before the grant's guest editor can enter.
    let mut root = region
        .table()
        .lock_el1_resolved(spaces.find(mm.raw()).unwrap().index(), mm, &view, 0)
        .unwrap();
    for remap in [false, true] {
        let decision = if remap {
            root.mmap(
                Placement::Fixed(VA),
                4096,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        } else {
            root.munmap(ReservationRange::new(VA, VA + 4096).unwrap())
                .unwrap()
        };
        let Decision::Work(request) = decision else {
            panic!("recycled mapping needs exact root transaction")
        };
        let completion = unsafe {
            carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                carrick_el1_abi::ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(completion).unwrap();
    }
    assert!(!root.authenticate_fork_transfer_fault(stale, None, None));
}

#[test]
fn stopped_lazy_transfer_reuses_fault_grant_mailbox() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(0, Ordering::Release);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let maintenance = CallerInvalidatesAsid;
    assert!(matches!(
        portal
            .select(
                &transfer,
                &tables.live(&maintenance),
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut NoopPreparedResolver,
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0
                }
            )
            .unwrap(),
        TransferStep::Supply(_)
    ));
    assert_eq!(transfer.offset(), 0);
    // Simulate the existing host supply publishing the leaf, not a second allocator.
    tables.words[1536].store(IPA | RW, Ordering::Release);
    assert_eq!(selected(select(&portal, &transfer, &tables)).ipa, IPA);
}

/// #2686, on the aarch64 owner's descriptors: a syscall copy into an
/// untouched page asks only for the unused span around it. The mapping's
/// whole window holds pages an earlier supply published, and a supplier
/// refuses a window that holds a published page.
#[test]
fn untouched_transfer_supply_excludes_published_neighbours() {
    use carrick_el1::fault::PreparedPageResolver;
    use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;
    use carrick_mmu_core::aarch64::{GuestPreparedCommit, GuestPreparedCommitError, LeafAccess};

    /// The production aarch64 resolver's selection: the shared grant owner's
    /// walk over this MM's live descriptors.
    struct LiveSelection<'a>(&'a dyn LiveDescriptorWords);
    impl PreparedPageResolver for LiveSelection<'_> {
        fn select_backing_window(
            &mut self,
            root: u64,
            window: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<
            carrick_el1_abi::PortalGrantWindow,
            carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
        > {
            carrick_core::mm::frames::select_backing_window::<
                carrick_mmu_core::owner_mmu::Aarch64Mmu,
                _,
            >(self.0, root, window)
        }
        fn commit_prepared(
            &mut self,
            _: u64,
            _: u64,
            _: u64,
            _: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            panic!("this fixture holds no prepared leaf")
        }
    }

    const PAGE: u64 = 4096;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 16, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    // Earlier supplies backed pages 2 and 5 of the 16-page mapping.
    for page in [2u64, 5] {
        tables.words[1536 + page as usize].store((IPA + page * PAGE) | RW, Ordering::Release);
    }
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    for (intent, page) in [
        (TransferIntent::UserWrite, 3u64),
        (TransferIntent::UserRead, 4),
        (TransferIntent::UserWrite, 0),
        (TransferIntent::UserWrite, 9),
    ] {
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(VA + page * PAGE + 7),
                4,
                intent,
                0,
            )
            .unwrap();
        let step = portal
            .select(
                &transfer,
                &words,
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut LiveSelection(&words),
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0,
                },
            )
            .unwrap();
        let TransferStep::Supply(window) = step else {
            panic!("an untouched page asks its owner for backing: {step:?}")
        };
        let (start, end) = match page {
            0 => (0, 2),
            3 | 4 => (3, 5),
            _ => (6, 16),
        };
        assert_eq!(window.fault_page, VA + page * PAGE);
        assert_eq!(
            (window.range.start(), window.range.end()),
            (VA + start * PAGE, VA + end * PAGE),
            "page {page}: the supply window stops at the published neighbours"
        );
    }
}

/// #2843: a syscall copy whose own page holds an in-use (occupied, not
/// valid) descriptor asks its owner for the mapping's whole window, as it
/// did before the narrowing: the supplier resolves that page from its
/// custody. A one-page window there killed the aarch64 soft-CPU dynamic
/// glibc and CPython witnesses (`HVC #2` current-EL fault in the `mprotect`,
/// `read` and `fstat` copies of dynamic startup).
#[test]
fn in_use_transfer_page_keeps_the_owner_window() {
    use carrick_el1::fault::PreparedPageResolver;
    use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;
    use carrick_mmu_core::aarch64::{GuestPreparedCommit, GuestPreparedCommitError, LeafAccess};

    /// The production aarch64 resolver's selection and lane capability.
    struct LiveSelection<'a>(&'a dyn LiveDescriptorWords);
    impl PreparedPageResolver for LiveSelection<'_> {
        fn select_backing_window(
            &mut self,
            root: u64,
            window: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<
            carrick_el1_abi::PortalGrantWindow,
            carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
        > {
            carrick_core::mm::frames::select_backing_window::<
                carrick_mmu_core::owner_mmu::Aarch64Mmu,
                _,
            >(self.0, root, window)
        }
        fn commit_prepared(
            &mut self,
            _: u64,
            _: u64,
            _: u64,
            _: LeafAccess,
        ) -> Result<GuestPreparedCommit, GuestPreparedCommitError> {
            panic!("this fixture holds no prepared residency")
        }
        fn inherited_prepared_supply(&self) -> bool {
            true
        }
    }

    const PAGE: u64 = 4096;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 16, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    // Page 3 holds an occupied descriptor that is not valid.
    tables.words[1536 + 3].store((IPA + 3 * PAGE) | (RW & !1), Ordering::Release);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    for intent in [TransferIntent::UserWrite, TransferIntent::UserRead] {
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(VA + 3 * PAGE + 7),
                4,
                intent,
                0,
            )
            .unwrap();
        let step = portal
            .select(
                &transfer,
                &words,
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut LiveSelection(&words),
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0,
                },
            )
            .unwrap();
        let TransferStep::Supply(window) = step else {
            panic!("{intent:?}: an in-use page asks its owner for backing: {step:?}")
        };
        assert_eq!(window.fault_page, VA + 3 * PAGE);
        assert_eq!(
            (window.range.start(), window.range.end()),
            (VA, VA + 16 * PAGE),
            "{intent:?}: an in-use page keeps the owner's whole window"
        );
    }
}

#[test]
fn internal_read_selects_identity_control_from_exact_live_mm() {
    // Frozen host-buffer failure: identity shim-enabled word, not image header.
    let address = 0x2d_001e_4004;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    tables.words[512 + 1].store(0, Ordering::Relaxed);
    tables.words[512 + ((address >> 30) & 511) as usize]
        .store((ROOT + 8192) | 3, Ordering::Relaxed);
    tables.words[1024 + ((address >> 21) & 511) as usize]
        .store((ROOT + 12288) | 3, Ordering::Relaxed);
    tables.words[1536 + ((address >> 12) & 511) as usize]
        .store(IPA | (RW & !(1 << 6)), Ordering::Relaxed);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(address),
            4,
            TransferIntent::CarrickInternalRead,
            0,
        )
        .unwrap();
    let chunk = selected(select(&portal, &transfer, &tables));
    assert_eq!(chunk.ipa, IPA + 4);
    assert_eq!(chunk.len, 4);
}

#[test]
fn identity_publication_uses_exact_mm_kernel_translation_and_retained_copy() {
    let base = carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 1, 0);
    let child_root = ROOT + 0x10_0000;
    let child = admit(&region, &spaces, 78, child_root, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let maintenance = CallerInvalidatesAsid;
    let mut published = [[0u8; 4]; 2];
    for (index, mm, root, ipa) in [
        (0, parent, ROOT, IPA),
        (1, child, child_root, IPA + 0x20_0000),
    ] {
        let tables = Tables::new(root, ipa, 0);
        tables.words[512 + ((base >> 30) & 511) as usize]
            .store((root + 8192) | 3, Ordering::Relaxed);
        tables.words[1024 + ((base >> 21) & 511) as usize]
            .store((root + 12288) | 3, Ordering::Relaxed);
        let leaf = &tables.words[1536 + ((base >> 12) & 511) as usize];
        // EL1 RW, EL0 inaccessible, and no Linux VMA covers this address.
        leaf.store(ipa | (RW & !(1 << 6)), Ordering::Release);
        let handle = portal.admitted_handle(mm, 0).unwrap();
        let user = portal
            .begin(
                handle,
                GuestVa::new(base + 4),
                4,
                TransferIntent::UserWrite,
                0,
            )
            .unwrap();
        assert!(matches!(
            portal.select(
                &user,
                &tables.live(&maintenance),
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut NoopPreparedResolver,
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0
                }
            ),
            Err(MmError::Fault)
        ));
        let transfer = portal
            .begin(
                handle,
                GuestVa::new(base + 4),
                4,
                TransferIntent::CarrickIdentityWrite,
                0,
            )
            .unwrap();
        let chunk = selected(select(&portal, &transfer, &tables));
        assert_eq!(chunk.ipa, ipa + 4);
        let slot = carrick_el1_abi::PortalTransferSlot::new();
        let request = chunk
            .request(TransferIntent::CarrickIdentityWrite, retained())
            .unwrap();
        let mut ticket = slot.submit_prepare(request).unwrap();
        serve_transfer(
            &portal,
            slot.claim().unwrap(),
            &tables.live(&maintenance),
            0,
            || panic!("PREPARE cannot publish"),
        )
        .unwrap();
        let permit = ticket.take_prepared().unwrap();
        let mut ticket = slot.submit_commit(request, permit, 4).unwrap();
        serve_transfer(
            &portal,
            slot.claim().unwrap(),
            &tables.live(&maintenance),
            0,
            || {
                assert!(ticket.copy_requested(|copy| {
                    assert_eq!(copy.request().selected.ipa, ipa + 4);
                    published[index] = (index as u32 + 1).to_le_bytes();
                    true
                }));
            },
        )
        .unwrap();
        let receipt = ticket.take_completion().unwrap();
        assert_eq!((receipt.errno, receipt.completed), (0, 4));
        leaf.store((ipa + 4096) | (RW & !(1 << 6)), Ordering::Release);
        assert!(
            portal
                .revalidate(&transfer, chunk, &tables.live(&maintenance), 0)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(published, [1u32.to_le_bytes(), 2u32.to_le_bytes()]);
}

#[test]
fn identity_publication_cannot_escape_control_window() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let maintenance = CallerInvalidatesAsid;
    for (address, len) in [
        (VA, 4),
        (carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE - 1, 2),
        (
            carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE
                + carrick_el1_abi::CARRICK_IDENTITY_PAGE_SIZE
                - 1,
            2,
        ),
        (
            carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_IMAGE_OFFSET,
            4,
        ),
    ] {
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(address),
                len,
                TransferIntent::CarrickIdentityWrite,
                0,
            )
            .unwrap();
        assert!(matches!(
            portal.select(
                &transfer,
                &tables.live(&maintenance),
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut NoopPreparedResolver,
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0
                }
            ),
            Err(MmError::Fault)
        ));
    }
}

#[test]
fn internal_reads_cannot_name_arbitrary_user_windows() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let maintenance = CallerInvalidatesAsid;
    for (address, len) in [
        (VA, 1),
        (carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE - 1, 2),
        (
            carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE
                + carrick_el1_abi::CARRICK_IDENTITY_PAGE_SIZE
                - 1,
            2,
        ),
        (carrick_el1_abi::EL1_REGION_BASE + 4095, 2),
    ] {
        let transfer = portal
            .begin(
                handle,
                GuestVa::new(address),
                len,
                TransferIntent::CarrickInternalRead,
                0,
            )
            .unwrap();
        assert!(matches!(
            portal.select(
                &transfer,
                &tables.live(&maintenance),
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut NoopPreparedResolver,
                    cow: &mut NoopCowResolver,
                    residency: &residency(),
                    slot: 0
                }
            ),
            Err(MmError::Fault)
        ));
    }
}

#[test]
fn owner_allocates_distinct_transfer_sequences() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let a = portal
        .begin(handle, GuestVa::new(VA), 1, TransferIntent::UserRead, 0)
        .unwrap();
    let b = portal
        .begin(handle, GuestVa::new(VA), 1, TransferIntent::UserRead, 0)
        .unwrap();
    assert_ne!(
        selected(select(&portal, &a, &tables)),
        selected(select(&portal, &b, &tables))
    );
}

#[test]
fn kernel_only_leaf_does_not_trigger_anonymous_supply() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(IPA | 3 | (1 << 10), Ordering::Release);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            1,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let maintenance = CallerInvalidatesAsid;
    assert!(matches!(
        portal.select(
            &transfer,
            &tables.live(&maintenance),
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency(),
                slot: 0
            }
        ),
        Err(MmError::Fault)
    ));
}

fn retained() -> carrick_el1_abi::PortalRetainedData {
    carrick_el1_abi::PortalRetainedData {
        record: NonZeroU64::new(7).unwrap(),
        vm_generation: NonZeroU64::new(9).unwrap(),
        owner: Some((NonZeroU64::new(12).unwrap(), NonZeroU64::new(13).unwrap())),
    }
}

#[test]
fn service_copies_real_bytes_under_permit_and_refuses_remapped_selection() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 2);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let mut transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            8192,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let first = selected(select(&portal, &transfer, &tables));
    let slot = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = slot
        .submit(
            first
                .request(TransferIntent::UserWrite, retained())
                .unwrap(),
        )
        .unwrap();
    let mut old = vec![0u8; 8192];
    let index = spaces.find(mm.raw()).unwrap();
    serve_transfer(&portal, slot.claim().unwrap(), &words, 0, || {
        assert!(region.table().el1_slot_holding(0).is_none());
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    assert!(
                        spaces
                            .try_begin_edit(
                                index,
                                mm.raw(),
                                carrick_sched_core::EditorHolder::from_worker(1).unwrap()
                            )
                            .is_some()
                    );
                })
                .join()
                .unwrap()
        });
        assert!(ticket.copy_requested(|authorization| {
            assert_eq!(authorization.request().retained, retained());
            old[..4096].copy_from_slice(&vec![0x37; 4096]);
            true
        }));
    })
    .unwrap();
    let receipt = ticket.take_completion().unwrap();
    assert_eq!(receipt.completed, 4096);
    assert!(old[..4096].iter().all(|byte| *byte == 0x37));
    assert!(old[4096..].iter().all(|byte| *byte == 0));
    // The host continuation advances only after the exact completion receipt.
    transfer
        .settle(
            first
                .request(TransferIntent::UserWrite, retained())
                .unwrap(),
            receipt,
        )
        .unwrap();
    let second = selected(select(&portal, &transfer, &tables));
    let mut stale = slot
        .submit(
            second
                .request(TransferIntent::UserWrite, retained())
                .unwrap(),
        )
        .unwrap();
    {
        let _editor = spaces
            .try_begin_edit(
                index,
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap();
        tables.words[1537].store((IPA + 0x20000) | RW, Ordering::Release);
    }
    serve_transfer(&portal, slot.claim().unwrap(), &words, 0, || {
        panic!("stale selection copied")
    })
    .unwrap();
    assert_eq!(
        stale.take_prepare_suspension(),
        Some(carrick_el1_abi::PortalPrepareSuspension::SelectionChanged)
    );
    assert!(old[4096..].iter().all(|byte| *byte == 0));
    assert_eq!(transfer.offset(), 4096);
    let next = selected(select(&portal, &transfer, &tables));
    let mut next_ticket = slot
        .submit(next.request(TransferIntent::UserWrite, retained()).unwrap())
        .unwrap();
    let mut replacement = [0; 4096];
    serve_transfer(&portal, slot.claim().unwrap(), &words, 0, || {
        assert!(next_ticket.copy_requested(|_| {
            replacement.fill(0x72);
            true
        }));
    })
    .unwrap();
    assert_eq!(next_ticket.take_completion().unwrap().completed, 4096);
    assert_eq!(replacement, [0x72; 4096]);
    assert!(old[4096..].iter().all(|byte| *byte == 0));
}

#[test]
fn service_cancellation_resumes_and_releases_exact_editor() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let maintenance = CallerInvalidatesAsid;
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            1,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let slot = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = slot.submit(request).unwrap();
    serve_transfer(
        &portal,
        slot.claim().unwrap(),
        &tables.live(&maintenance),
        0,
        || {
            assert!(ticket.copy_requested(|_| false));
        },
    )
    .unwrap();
    let receipt = ticket.take_completion().unwrap();
    assert_eq!((receipt.completed, receipt.errno), (0, 125));
    assert!(
        spaces
            .try_begin_edit(
                spaces.find(mm.raw()).unwrap(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap()
            )
            .is_some()
    );
}

#[test]
fn internal_read_accepts_only_actual_immutable_image_header() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let base = carrick_el1_abi::EL1_REGION_BASE + carrick_el1_abi::EL1_IMAGE_OFFSET;
    let tables = Tables::new(ROOT, IPA, 0);
    tables.words[((base >> 39) & 511) as usize].store((ROOT + 4096) | 3, Ordering::Relaxed);
    tables.words[512 + ((base >> 30) & 511) as usize].store((ROOT + 8192) | 3, Ordering::Relaxed);
    tables.words[1024 + ((base >> 21) & 511) as usize].store((ROOT + 12288) | 3, Ordering::Relaxed);
    tables.words[1536 + ((base >> 12) & 511) as usize]
        .store(IPA | 3 | (1 << 10) | (1 << 7), Ordering::Relaxed);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(base + 4),
            4,
            TransferIntent::CarrickInternalRead,
            0,
        )
        .unwrap();
    let chunk = selected(select(&portal, &transfer, &tables));
    assert_eq!(chunk.ipa, IPA + 4);
    let slot = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = slot
        .submit(
            chunk
                .request(TransferIntent::CarrickInternalRead, retained())
                .unwrap(),
        )
        .unwrap();
    let maintenance = CallerInvalidatesAsid;
    let mut image_header = [0u8; 32];
    image_header[..4].copy_from_slice(&carrick_el1_abi::IMAGE_MAGIC);
    image_header[4..8].copy_from_slice(&carrick_el1_abi::IMAGE_VERSION.to_le_bytes());
    assert_eq!(
        carrick_el1_abi::ImageHeader::read_from_prefix(&image_header)
            .unwrap()
            .version,
        carrick_el1_abi::IMAGE_VERSION
    );
    let mut result = [0; 4];
    serve_transfer(
        &portal,
        slot.claim().unwrap(),
        &tables.live(&maintenance),
        0,
        || {
            assert!(ticket.copy_requested(|_| {
                result.copy_from_slice(&image_header[4..8]);
                true
            }));
        },
    )
    .unwrap();
    assert_eq!(ticket.take_completion().unwrap().errno, 0);
    assert_eq!(result, carrick_el1_abi::IMAGE_VERSION.to_le_bytes());
}

#[test]
fn stopped_target_untouched_transfer_prepares_only_exact_owner_window() {
    untouched_transfer_window(false);
}
#[test]
fn bounded_backing_prefix_does_not_publish_beyond_readable_tail() {
    untouched_transfer_window(true);
}
fn untouched_transfer_window(prefix: bool) {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, PageSpan,
        TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 16, 0);
    let other = admit(&region, &spaces, 78, ROOT + 0x100000, 16, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let residency = residency();
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA + 7),
            4,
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
        panic!("missing lazy owner receipt");
    };
    assert_eq!(window.operation.mm, mm);
    assert_ne!(window.operation.mm, other);
    assert_eq!(transfer.offset(), 0);
    let nz = |n| NonZeroU64::new(n).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(mm.raw()),
            generation: nz(1),
        },
        root: SubstrateGpa(ROOT),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: window.range.start(),
                ipa: IPA,
                len: if prefix { 4096 } else { window.range.len() },
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: nz(2),
                mapping_id: nz(3),
                owner_generation: nz(4),
                inventory_revision: nz(5),
            },
        },
        tables: TableGrants::new(&[]).unwrap(),
    };
    let slot = carrick_el1_abi::PortalGrantSlot::new();
    // Selection released its exclusion before host supply. Every changed
    // determinant must refuse without publishing even one descriptor.
    let bad_incarnation =
        carrick_el1_abi::ReservationIncarnation::new(window.mapping_incarnation.raw() + 1).unwrap();
    let bad_source = carrick_el1_abi::HostBackingIdentity::new(nz(17), nz(3), 0);
    for stale in [
        carrick_el1_abi::PortalGrantWindow {
            mapping_incarnation: bad_incarnation,
            ..window
        },
        carrick_el1_abi::PortalGrantWindow {
            range: ReservationRange::new(window.range.start(), window.range.end() + 4096).unwrap(),
            ..window
        },
        carrick_el1_abi::PortalGrantWindow {
            protection: ReservationProtection::from_bits(1).unwrap(),
            ..window
        },
        carrick_el1_abi::PortalGrantWindow {
            host_backing: Some(bad_source),
            ..window
        },
        carrick_el1_abi::PortalGrantWindow {
            operation: carrick_el1_abi::PortalOperation {
                incarnation: nz(window.operation.incarnation.get() + 1),
                ..window.operation
            },
            ..window
        },
    ] {
        assert!(slot.submit(stale, &txn));
        if stale.operation.incarnation != window.operation.incarnation {
            assert_eq!(
                serve_grant(&portal, &slot, &words, &residency, 0, || {}),
                Err(MmError::Stale)
            );
            assert!(slot.withdraw(stale, &txn));
        } else {
            let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
                .unwrap()
                .unwrap();
            assert_eq!(
                receipt.outcome,
                DescriptorOutcome::Refused(
                    carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal::StaleRoot
                )
            );
            assert!(slot.take_receipt(stale, &txn).is_some());
        }
        assert!(residency.lookup(mm.raw(), VA).is_none());
        assert_eq!(tables.words[1536].load(Ordering::Acquire), 0);
    }
    // Publish a conflicting residency row while leaving the descriptors empty.
    // The exact grant must identify publication as the refusal source.
    let span = txn.op.span();
    let prior = carrick_el1_abi::FrameGrantResidencyIdentity {
        mm_key: mm.raw(),
        semantic_base: span.va,
        physical_ipa: IPA,
        len: span.len,
        mapping_id: 9,
        frame_id: 9,
        owner_generation: 9,
        inventory_revision: 9,
    };
    let prior_slot = residency.publish(prior).unwrap();
    assert!(slot.submit_with_trace(window, &txn, true));
    let refused = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert_eq!(
        refused.outcome,
        DescriptorOutcome::Refused(
            carrick_mmu_core::descriptor_refusal::DescriptorRefusal::WrongBacking,
        )
    );
    let (receipt, trace) = slot.take_receipt_with_trace(window, &txn).unwrap();
    assert_eq!(receipt, refused);
    assert_eq!(
        trace,
        Some(carrick_mmu_core::live_descriptor_words::GrantRefusalTrace {
            residency_published: false,
            event: None,
        })
    );
    assert!(residency.retire(prior_slot, prior));
    assert!(slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(
        matches!(receipt.outcome, DescriptorOutcome::Applied(_)),
        "{receipt:?}"
    );
    assert!(slot.take_receipt(window, &txn).is_some());
    if prefix {
        assert!(window.range.len() > 4096);
        assert!(residency.lookup(mm.raw(), VA + 4096).is_none());
        assert_eq!(tables.words[1537].load(Ordering::Acquire), 0);
    }
    assert_eq!(transfer.offset(), 0);
    let chunk = selected(
        portal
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
            .unwrap(),
    );
    assert_eq!(chunk.ipa, IPA + 7);
    assert_eq!(chunk.len, 4);
    let request = chunk
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let copy = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = copy.submit(request).unwrap();
    let mut bytes = [0; 4096];
    serve_transfer(&portal, copy.claim().unwrap(), &words, 0, || {
        assert!(ticket.copy_requested(|_| {
            bytes[7..11].copy_from_slice(b"lazy");
            true
        }));
    })
    .unwrap();
    assert_eq!(ticket.take_completion().unwrap().completed, 4);
    assert_eq!(&bytes[7..11], b"lazy");
    // A fresh receipt cannot replace an already committed predecessor.
    assert!(slot.submit(window, &txn));
    let refused = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(refused.outcome, DescriptorOutcome::Refused(_)));
}

#[test]
fn partial_retired_compound_replacement_preserves_live_neighbor() {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, PageSpan,
        TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let other = admit(&region, &spaces, 78, ROOT + 0x100000, 16, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 2);
    // Both pages start in the same dirty physical compound. Retire just the
    // first leaf through the production executor, then complete the matching
    // reservation unmap and fresh anonymous remap receipts.
    for page in 0..2 {
        tables.words[1536 + page].fetch_or(1 << 56 | 1 << 57, Ordering::Relaxed);
    }
    let old_neighbor = tables.words[1537].load(Ordering::Relaxed);
    let old_bytes = [0x5a; 16384];
    let mut fresh_bytes = [0; 16384];
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let retired = carrick_mmu_core::aarch64::descriptor_txn::execute_descriptor_txn(
        &words,
        SubstrateGpa(ROOT),
        &DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: NonZeroU64::new(mm.raw()).unwrap(),
                generation: NonZeroU64::new(1).unwrap(),
            },
            root: SubstrateGpa(ROOT),
            op: DescriptorOp::Retire(PageSpan::new(VA, 4096)),
            tables: TableGrants::new(&[]).unwrap(),
        },
        &mut carrick_mmu_core::aarch64::descriptor_txn::InlineJournal::new(),
    );
    assert!(matches!(retired.outcome, DescriptorOutcome::Applied(_)));
    {
        use carrick_el1::memory::reservations::{Decision, Placement};
        let mut owner = region
            .table()
            .lock_el1_resolved(spaces.find(mm.raw()).unwrap().index(), mm, &view, 0)
            .unwrap();
        for remap in [false, true] {
            let decision = if remap {
                owner
                    .mmap(
                        Placement::Fixed(VA),
                        4096,
                        ReservationProtection::READ_WRITE,
                    )
                    .unwrap()
            } else {
                owner
                    .munmap(ReservationRange::new(VA, VA + 4096).unwrap())
                    .unwrap()
            };
            let Decision::Work(request) = decision else {
                panic!()
            };
            let receipt = unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            owner.complete(receipt).unwrap();
        }
    }
    let residency = residency();
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA + 7),
            4,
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
        panic!("missing lazy owner receipt");
    };
    assert_eq!(window.operation.mm, mm);
    assert_ne!(window.operation.mm, other);
    assert_eq!(transfer.offset(), 0);
    let nz = |n| NonZeroU64::new(n).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(mm.raw()),
            generation: nz(1),
        },
        root: SubstrateGpa(ROOT),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: window.range.start(),
                ipa: IPA + 0x10000,
                len: window.range.len(),
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: nz(2),
                mapping_id: nz(3),
                owner_generation: nz(4),
                inventory_revision: nz(5),
            },
        },
        tables: TableGrants::new(&[]).unwrap(),
    };
    let slot = carrick_el1_abi::PortalGrantSlot::new();
    assert!(slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(
        matches!(receipt.outcome, DescriptorOutcome::Applied(_)),
        "{receipt:?}"
    );
    assert!(slot.take_receipt(window, &txn).is_some());
    assert_eq!(transfer.offset(), 0);
    let chunk = selected(
        portal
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
            .unwrap(),
    );
    assert_eq!(chunk.ipa, IPA + 0x10000 + 7);
    assert_eq!(chunk.len, 4);
    let request = chunk
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let copy = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = copy.submit(request).unwrap();
    assert_eq!(fresh_bytes, [0; 16384]);
    serve_transfer(&portal, copy.claim().unwrap(), &words, 0, || {
        assert!(ticket.copy_requested(|_| {
            fresh_bytes[7..11].copy_from_slice(b"lazy");
            true
        }));
    })
    .unwrap();
    assert_eq!(ticket.take_completion().unwrap().completed, 4);
    assert_eq!(&fresh_bytes[7..11], b"lazy");
    assert_eq!(tables.words[1537].load(Ordering::Acquire), old_neighbor);
    assert_eq!(&old_bytes[4096..8192], &[0x5a; 4096]);
    assert!(
        fresh_bytes[..7]
            .iter()
            .chain(&fresh_bytes[11..4096])
            .all(|byte| *byte == 0)
    );
    // A fresh receipt cannot replace an already committed predecessor.
    assert!(slot.submit(window, &txn));
    let refused = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(refused.outcome, DescriptorOutcome::Refused(_)));
}

#[test]
fn kernel_only_write_denial_is_a_fault_without_supply() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(IPA | 3 | (1 << 10) | (1 << 7), Ordering::Release);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let result = portal.select(
        &transfer,
        &tables.live(&CallerInvalidatesAsid),
        carrick_core::mm::transaction::SelectionVenues {
            prepared: &mut NoopPreparedResolver,
            cow: &mut NoopCowResolver,
            residency: &residency(),
            slot: 0,
        },
    );
    assert!(matches!(result, Err(MmError::Fault)), "{result:?}");
}

#[test]
fn untouched_private_file_selects_only_owner_retained_source() {
    use carrick_el1::memory::reservations::Layout;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = ReservationMm::new(77).unwrap();
    let index = spaces.publish_closed(mm.raw(), ROOT, ROOT).unwrap();
    region
        .table()
        .publish(
            index.index(),
            mm,
            Layout {
                heap: ReservationRange::new(4096, VA).unwrap(),
                arena: ReservationRange::new(VA, VA + 0x1000_0000).unwrap(),
                brk: 4096,
                address_limit: u64::MAX,
                data_limit: u64::MAX,
                external_address_bytes: 0,
                external_data_bytes: 0,
            },
        )
        .unwrap();
    let view = nodes(&region);
    let source = carrick_el1_abi::HostBackingIdentity::new(
        NonZeroU64::new(71).unwrap(),
        NonZeroU64::new(4).unwrap(),
        8192,
    );
    let mut root = region
        .table()
        .lock_el1_resolved(index.index(), mm, &view, 0)
        .unwrap();
    root.import_with_backing(
        ReservationRange::new(VA, VA + 8192).unwrap(),
        ReservationProtection::READ_WRITE,
        carrick_el1_abi::ReservationNodeFlags::PRIVATE,
        source,
    )
    .unwrap();
    root.finish_import().unwrap();
    drop(root);
    spaces.open(index);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA + 4096),
            4,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    let TransferStep::Supply(window) = select(&portal, &transfer, &tables) else {
        panic!("no retained file supply")
    };
    assert_eq!(window.host_backing, source.advance(4096));
    assert_eq!(
        window.range,
        ReservationRange::new(VA + 4096, VA + 8192).unwrap()
    );
    let mut root = region
        .table()
        .lock_el1_resolved(index.index(), mm, &view, 0)
        .unwrap();
    let plan = carrick_el1::memory::reservations::ReservationFaultPlan {
        mm,
        mapping_incarnation: window.mapping_incarnation,
        range: window.range,
        protection: window.protection,
        fault_page: window.fault_page,
    };
    assert!(root.authenticate_transfer_fault(plan, window.host_backing));
    let wrong = carrick_el1_abi::HostBackingIdentity::new(
        source.handle(),
        NonZeroU64::new(5).unwrap(),
        source.offset(),
    );
    assert!(!root.authenticate_transfer_fault(plan, Some(wrong)));
    assert!(!root.authenticate_transfer_fault(plan, None));
}

#[test]
fn cow_without_publication_capability_refuses_exec_and_instruction_reads_work() {
    use carrick_el1::memory::reservations::Decision;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    {
        let mut owner = region
            .table()
            .lock_el1_resolved(spaces.find(mm.raw()).unwrap().index(), mm, &view, 0)
            .unwrap();
        let Decision::Work(request) = owner
            .mprotect(
                ReservationRange::new(VA, VA + 4096).unwrap(),
                ReservationProtection::from_bits(7).unwrap(),
            )
            .unwrap()
        else {
            panic!()
        };
        let receipt = unsafe {
            carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                carrick_el1_abi::ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        owner.complete(receipt).unwrap();
    }
    let tables = Tables::new(ROOT, IPA, 1);
    // COW armed, private, writable ceiling, user-readable and executable.
    let rule = carrick_mmu_core::aarch64::TerminalRule::Pt {
        op: Some(carrick_mmu_core::aarch64::PtOp::ReadWrite { exec: true }),
        reset_retired: false,
        deny_host_buffers: false,
        fork_arm: true,
        adopt_private: true,
    };
    let words = tables.live(&CallerInvalidatesAsid);
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants, TerminalEdit,
        execute_descriptor_op,
    };
    let outcome = execute_descriptor_op(
        &words,
        carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
        DescriptorOp::Terminal {
            span: PageSpan::new(VA, 4096),
            edit: TerminalEdit {
                rule,
                asid_scoped: true,
                excluded_ipa: 0,
                excluded_len: 0,
                reclaim_budget: 0,
            },
        },
        &TableGrants::new(&[]).unwrap(),
        &mut InlineJournal::new(),
    );
    assert!(matches!(outcome, DescriptorOutcome::Applied(_)));
    let write = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    assert_eq!(
        portal.select(
            &write,
            &tables.live(&CallerInvalidatesAsid),
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency(),
                slot: 0
            }
        ),
        Err(MmError::UnsupportedExecutableCow)
    );
    assert_eq!(MmError::UnsupportedExecutableCow.errno(), 95);
    let instruction = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::ReadInstruction,
            0,
        )
        .unwrap();
    assert_eq!(selected(select(&portal, &instruction, &tables)).ipa, IPA);
    tables.words[1536].store(0, Ordering::Release);
    assert!(matches!(
        portal
            .select(&instruction, &tables.live(&CallerInvalidatesAsid), carrick_core::mm::transaction::SelectionVenues { prepared: &mut NoopPreparedResolver, cow: &mut NoopCowResolver, residency: &residency(), slot: 0 })
            .unwrap(),
        TransferStep::Supply(window) if window.protection.permits(ReservationProtection::from_bits(4).unwrap())
    ));
}

#[test]
fn imported_private_empty_cow_pool_returns_owned_exact_target_supply() {
    struct EmptyCow<'a>(
        &'a Tables,
        &'a carrick_el1_abi::CowGrantPool,
        &'a FrameGrantResidencyTable,
    );
    impl carrick_el1::fault::CowResolver for EmptyCow<'_> {
        fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
            panic!("typed outcome required")
        }
        fn resolve_cow_outcome(
            &mut self,
            ttbr: u64,
            mm: u64,
            va: u64,
        ) -> carrick_el1::fault::CowResolution {
            let result = carrick_el1::cow::resolve_guest_cow(
                &carrick_el1::cow::GuestCowVenue {
                    words: &self.0.live(&CallerInvalidatesAsid),
                    root: carrick_mmu_core::aarch64::SubstrateGpa(ttbr),
                    pool: self.1,
                    residency: self.2,
                    copy_window: carrick_el1::cow::CowCopyWindow::target(
                        &self.0.live(&CallerInvalidatesAsid),
                        carrick_mmu_core::aarch64::SubstrateGpa(ttbr),
                    ),
                    publish_executable: None,
                },
                mm,
                va,
                |_, _| panic!("empty pool must not copy"),
                || {},
            );
            assert_eq!(
                result,
                Ok(carrick_el1::cow::GuestCowOutcome::Declined(
                    carrick_el1_abi::CowDecline::PoolEmpty
                ))
            );
            carrick_el1::fault::CowResolution::NeedsSupply
        }
    }
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit_kind(&region, &spaces, 77, ROOT, 1, 0, false);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(
        IPA | RW | (3 << 6) | (1 << 55) | (1 << 56) | (1 << 57),
        Ordering::Release,
    );
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let pool = carrick_el1_abi::CowGrantPool::new();
    let resident = residency();
    let TransferStep::CowSupply(window) = portal
        .select(
            &transfer,
            &tables.live(&CallerInvalidatesAsid),
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut EmptyCow(&tables, &pool, &resident),
                residency: &resident,
                slot: 0,
            },
        )
        .unwrap()
    else {
        panic!("owned COW supply required")
    };
    assert_eq!(window.operation.mm, mm);
    assert_eq!(window.range.len(), 4096);
    assert_eq!(transfer.offset(), 0);
    assert!(
        spaces
            .try_begin_edit(
                spaces.find(mm.raw()).unwrap(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap()
            )
            .is_some()
    );
}

#[test]
fn reservation_policy_readonly_none_and_retire_refuse_exact_mm() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let a = admit(&region, &spaces, 77, ROOT, 1, 0);
    let b = admit(&region, &spaces, 78, ROOT + 0x100_000, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let a_tables = Tables::new(ROOT, IPA, 1);
    let b_tables = Tables::new(ROOT + 0x100_000, IPA + 0x100_000, 1);
    for protection in [
        Some(ReservationProtection::from_bits(1).unwrap()),
        Some(ReservationProtection::from_bits(0).unwrap()),
        None,
    ] {
        change_policy(
            &region,
            carrick_sched_core::spaces::notification::SpaceAccess::source_free_with_context(
                &spaces,
            ),
            a,
            &a_tables,
            protection,
        );
        for intent in [TransferIntent::UserRead, TransferIntent::UserWrite] {
            for (mm, tables) in [(a, &a_tables), (b, &b_tables)] {
                let transfer = portal
                    .begin(
                        portal.admitted_handle(mm, 0).unwrap(),
                        GuestVa::new(VA),
                        4,
                        intent,
                        0,
                    )
                    .unwrap();
                let result = portal.select(
                    &transfer,
                    &tables.live(&CallerInvalidatesAsid),
                    carrick_core::mm::transaction::SelectionVenues {
                        prepared: &mut NoopPreparedResolver,
                        cow: &mut NoopCowResolver,
                        residency: &residency(),
                        slot: 0,
                    },
                );
                let allowed = mm == b
                    || (intent == TransferIntent::UserRead
                        && protection.is_some_and(|p| p.bits() == 1));
                if allowed {
                    assert!(matches!(result, Ok(TransferStep::Selected(_))));
                } else {
                    assert_eq!(result.unwrap_err().errno(), 14);
                }
            }
        }
    }
}

struct ForkWords<'a> {
    arenas: &'a [&'a Tables],
    loads: core::cell::Cell<usize>,
}
impl carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords for ForkWords<'_> {
    fn load(
        &self,
        pa: u64,
    ) -> Result<u64, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.loads.set(self.loads.get() + 1);
        let word = self
            .arenas
            .iter()
            .find_map(|table| {
                pa.checked_sub(table.base)
                    .filter(|offset| offset.is_multiple_of(8))
                    .and_then(|offset| table.words.get(offset as usize / 8))
            })
            .ok_or(
                carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal::TableOutsidePrimary,
            )?;
        Ok(word.load(Ordering::Acquire))
    }
    fn compare_exchange(
        &self,
        pa: u64,
        before: u64,
        after: u64,
    ) -> Result<bool, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        let word = self
            .arenas
            .iter()
            .find_map(|table| {
                pa.checked_sub(table.base)
                    .filter(|offset| offset.is_multiple_of(8))
                    .and_then(|offset| table.words.get(offset as usize / 8))
            })
            .ok_or(
                carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal::TableOutsidePrimary,
            )?;
        Ok(word
            .compare_exchange(before, after, Ordering::AcqRel, Ordering::Acquire)
            .is_ok())
    }
    fn store_unlinked(
        &self,
        pa: u64,
        value: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        let word = self
            .arenas
            .iter()
            .find_map(|table| {
                pa.checked_sub(table.base)
                    .filter(|offset| offset.is_multiple_of(8))
                    .and_then(|offset| table.words.get(offset as usize / 8))
            })
            .ok_or(
                carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal::TableOutsidePrimary,
            )?;
        word.store(value, Ordering::Release);
        Ok(())
    }
    fn publish_barrier(&self) {}
    fn invalidate_range(&self, _: u64, _: u64) {}
}
fn fork_request(
    region: &Region,
    spaces: &AddressSpaces,
    parent: ReservationMm,
    child_mm: u64,
    child: &Tables,
    supply: &Tables,
) -> carrick_el1_abi::PortalForkRequest {
    let view = nodes(region);
    let parent_root = region
        .table()
        .lock_el1_resolved_with_context(
            spaces.find(parent.raw()).unwrap().index(),
            parent,
            &view,
            0,
        )
        .unwrap();
    fork_request_with_root(region, spaces, parent, parent_root, child_mm, child, supply)
}

fn fork_request_with_root(
    region: &Region,
    spaces: &AddressSpaces,
    parent: ReservationMm,
    mut parent_root: carrick_el1::memory::reservations::Reservations<'_>,
    child_mm: u64,
    child: &Tables,
    supply: &Tables,
) -> carrick_el1_abi::PortalForkRequest {
    let index = spaces
        .publish_closed(child_mm, child.base, child.base)
        .unwrap();
    let operation = carrick_el1_abi::PortalOperation {
        carrier: NonZeroU64::new(1).unwrap(),
        mm: parent,
        incarnation: NonZeroU64::new(parent_root.incarnation().raw()).unwrap(),
        sequence: parent_root.next_transfer_sequence().unwrap(),
    };
    let generation = parent_root.generation();
    let layout = parent_root.layout();
    drop(parent_root);
    let child_mm = ReservationMm::new(child_mm).unwrap();
    region
        .table()
        .publish(index.index(), child_mm, layout)
        .unwrap();
    carrick_el1_abi::PortalForkRequest {
        operation,
        parent_generation: generation,
        child_mm,
        child_tables: carrick_el1_abi::PortalForkTableArena::new(
            child.base,
            child.words.len() as u64 * 8,
        )
        .unwrap(),
        parent_tables: carrick_el1_abi::PortalForkTableArena::new(
            supply.base,
            supply.words.len() as u64 * 8,
        )
        .unwrap(),
        kernel_control_ipa: 0xa000_0000,
    }
}

// Exhaust the real shared pool with unrelated, unpublished imports. Keep the
// parent's certificate and optional child's reserve live so each case reaches
// the intended publication allocation, rather than a setup refusal.
fn fork_publication_metadata_pressure(reserve_child: bool, copy_nodes_available: u64) {
    use carrick_el1::memory::reservations::{HOST_RESERVE, Refusal};
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 1);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal.census_fork(request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(request, plan, &words, no_cow(), 0)
        .unwrap();
    let before: Vec<_> = parent_tables
        .words
        .iter()
        .map(|word| word.load(Ordering::Acquire))
        .collect();
    let layout = {
        let mut root = portal.root(parent, 0).unwrap();
        root.reserve_fork_certificate(request).unwrap();
        root.layout()
    };
    if reserve_child {
        portal
            .root_any(request.child_mm, 0)
            .unwrap()
            .secure_host_nodes(HOST_RESERVE)
            .unwrap();
    }
    let spare_mm = ReservationMm::new(80).unwrap();
    let spare_index = spaces
        .publish_closed(spare_mm.raw(), ROOT + 0x300000, ROOT + 0x300000)
        .unwrap();
    region
        .table()
        .publish(spare_index.index(), spare_mm, layout)
        .unwrap();
    let mut spare = region
        .table()
        .lock_el1_resolved(spare_index.index(), spare_mm, &view, 0)
        .unwrap();
    // One node for the child's certificate, then zero or one copied node.
    for index in 0..=copy_nodes_available {
        let va = VA + index * 8192;
        spare
            .import(
                ReservationRange::new(va, va + 4096).unwrap(),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
    }
    let filler_mm = ReservationMm::new(81).unwrap();
    let filler_index = spaces
        .publish_closed(filler_mm.raw(), ROOT + 0x400000, ROOT + 0x400000)
        .unwrap();
    region
        .table()
        .publish(filler_index.index(), filler_mm, layout)
        .unwrap();
    let mut filler = region
        .table()
        .lock_el1_resolved(filler_index.index(), filler_mm, &view, 0)
        .unwrap();
    let mut imported = 0u64;
    loop {
        let va = VA + imported * 8192;
        match filler.import(
            ReservationRange::new(va, va + 4096).unwrap(),
            ReservationProtection::READ_WRITE,
            true,
        ) {
            Ok(()) => imported += 1,
            Err(Refusal::MetadataRequired) => break,
            other => panic!("unexpected metadata-pressure setup result {other:?}"),
        }
    }
    assert!(imported > 512, "exhaust the actual bootstrap metadata pool");
    spare.abort_import().unwrap();
    drop(spare);
    drop(filler);

    let error = match portal.publish_fork(plan, &words, 0) {
        Err(error) => error,
        Ok(_) => panic!("exhausted publication must refuse before child admission"),
    };
    assert_eq!(error.errno(), 11);
    assert_eq!(error, MmError::MetadataRequired);
    assert_eq!(
        portal.root(parent, 0).unwrap().generation(),
        request.parent_generation
    );
    assert!(!portal.root(parent, 0).unwrap().fork_pending());
    assert!(!portal.root_any(request.child_mm, 0).unwrap().is_admitted());
    assert!(
        portal
            .root_any(request.child_mm, 0)
            .unwrap()
            .mapping(VA)
            .is_none()
    );
    assert!(
        portal
            .root_any(request.child_mm, 0)
            .unwrap()
            .mapping(VA + 0x0100_0000)
            .is_none()
    );
    for (word, original) in parent_tables.words.iter().zip(&before) {
        assert_eq!(
            word.load(Ordering::Acquire),
            *original,
            "refusal restores every parent descriptor"
        );
    }
    assert!(spaces.grant(spaces.find(78).unwrap(), 78).is_none());

    // Returning actual shared metadata permits the same exact fork to finish;
    // no retry loop, fresh generation, or widened capacity hides the refusal.
    region
        .table()
        .lock_el1_resolved(filler_index.index(), filler_mm, &view, 0)
        .unwrap()
        .abort_import()
        .unwrap();
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(request, scratch, &words, no_cow(), 0)
        .unwrap();
    let mut pending = portal.publish_fork(plan, &words, 0).unwrap();
    pending.abort(&portal, &words, 0).unwrap();
}

#[test]
fn owner_fork_metadata_child_reserve_preserves_original_refusal() {
    fork_publication_metadata_pressure(false, 0);
}

#[test]
fn owner_fork_metadata_copy_node_preserves_original_refusal() {
    fork_publication_metadata_pressure(true, 0);
}

#[test]
fn owner_fork_metadata_partial_copy_preserves_original_refusal() {
    fork_publication_metadata_pressure(true, 1);
}

#[test]
pub(crate) fn owner_fork_child_has_live_private_cow_and_parent_stays_unchanged_on_abort() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    assert_eq!(
        plan.custody()
            .iter()
            .filter(|item| matches!(item, carrick_el1_abi::PortalForkCustody::Frame { .. }))
            .count(),
        2
    );
    let original = parent_tables.words[1536].load(Ordering::Acquire);
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        parent_tables.words[1536].load(Ordering::Acquire)
    ));
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        child.words[1536].load(Ordering::Acquire)
    ));
    assert!(spaces.grant(spaces.find(78).unwrap(), 78).is_none());
    assert!(
        portal
            .begin(
                portal.admitted_handle(parent, 0).unwrap(),
                GuestVa::new(VA),
                1,
                TransferIntent::UserRead,
                0
            )
            .is_err()
    );
    assert!(
        words.loads.get() <= 4 * 512 * 2,
        "fork must walk only own live tables"
    );
    unpublished.abort(&portal, &words, 0).unwrap();
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );
}

/// #3422, on the ARM owner MMU: a sibling's fault selection of the parent,
/// bound into its parked request's reply, holds the fork's publication back
/// and leaves the parent untouched; once the selection leaves the reply, the
/// rerun publishes. This fixture has no scheduler zone, so the gate answers
/// a bare `Busy`; with a zone it is `MmError::Wait` on the parent's
/// `Selection` release (`compact_native_fork_waits_for_a_bound_fault_selection_then_publishes`,
/// the same neutral gate on x86).
#[test]
fn owner_fork_waits_for_a_bound_fault_selection_then_publishes() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let prepare = || {
        portal
            .prepare_fork(
                request,
                ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
                &words,
                no_cow(),
                0,
            )
            .unwrap()
    };
    // The ring counts the sibling's selection as it binds it into the reply.
    assert!(spaces.bind_selection(parent.raw()));
    let original = parent_tables.words[1536].load(Ordering::Acquire);
    assert!(
        matches!(
            portal.publish_fork(prepare(), &words, 0),
            Err(MmError::Busy)
        ),
        "a fork over a bound fault selection must not publish"
    );
    assert_eq!(
        parent_tables.words[1536].load(Ordering::Acquire),
        original,
        "a held-back fork leaves the parent untouched"
    );
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm),
        "no child is admitted"
    );
    // The selection leaves the reply (the host's take or the ring's drop).
    spaces.unbind_selection(parent.raw()).unwrap();
    let mut unpublished = portal.publish_fork(prepare(), &words, 0).unwrap();
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        parent_tables.words[1536].load(Ordering::Acquire)
    ));
    unpublished.abort(&portal, &words, 0).unwrap();
}

#[test]
fn owner_fork_portal_preserves_bound_selection_wait_then_publishes() {
    use carrick_aarch64::fork::ForkCustody;
    use carrick_el1_abi::{
        Aarch64ParkedContext, MmPortalSlots, PortalForkCustody, PortalForkRequest, PortalWaitCause,
        PortalWaitEnrollment, TrapFrame,
    };
    use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};
    use carrick_sched_core::{BoundedSpin, Claim, ThreadIdentity, Waker};

    struct ParentFrames;
    impl ForkCustody for ParentFrames {
        type Retention = ();

        fn retain(
            &self,
            _: PortalForkRequest,
            selected: PortalForkCustody,
        ) -> Result<Option<()>, carrick_hal::TrapError> {
            assert!(matches!(
                selected,
                PortalForkCustody::Frame { ipa: IPA, .. }
            ));
            Ok(Some(()))
        }
    }

    let region = Region::new();
    let zone = region.zone();
    let spaces = &zone.spaces;
    let parent = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), spaces, &view)
        .with_zone(zone)
        .unwrap();
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let storage = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: the slot is at its aligned offset within the retained zeroed ABI region.
    let slots = unsafe {
        &*storage
            .as_ptr()
            .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.fork(0).unwrap();
    let mut unpublished = None;
    let mut run = |mut frame: TrapFrame, effect: &mut dyn FnMut() -> bool| {
        fork::serve_fork_slot(&mut frame, slot, |frame, service| {
            let child = fork::publish_fork_service(frame, service, &portal, &words, || {
                assert!(effect());
            })?;
            let completion = child.completion();
            unpublished = Some(child);
            Ok(completion)
        });
        Ok(frame)
    };

    let original = parent_tables.words[1536].load(Ordering::Acquire);
    assert!(spaces.bind_selection(parent.raw()));
    let handle = portal.admitted_handle(parent, 0).unwrap();
    let observed = portal
        .observe_wait(handle, PortalWaitCause::Selection)
        .unwrap()
        .unwrap();
    let mut custody_exchanges = 0;
    let result = carrick_aarch64::fork::prepare(request, slot, &ParentFrames, |frame, effect| {
        run(frame, &mut || {
            custody_exchanges += 1;
            effect()
        })
    });
    let wait = match result {
        Err(carrick_hal::TrapError::OwnerForkWait(wait)) => wait,
        Ok(Err(errno)) => panic!("a held selection returned errno {errno}; expected an owner wait"),
        Ok(Ok(_)) => panic!("a fork published while a parent selection was still bound"),
        Err(error) => panic!("a held selection returned {error}; expected an owner wait"),
    };
    assert_eq!(
        custody_exchanges, 1,
        "the wait settles after the physical exchange"
    );
    assert_eq!(wait, observed);
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );

    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 101,
            serial: 1001,
            mm: parent.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let record_ref = zone.record_ref(record);
    let operation = OperationToken::new(701, 11).unwrap();
    let operation_identity = operation.identity();
    let mut delivered = None;
    let complete = |owned: OwnedObjectWakeEffects<'_, Aarch64ParkedContext>| {
        let _ = owned.defer_handbacks();
    };
    PortalWaitEnrollment::for_owner(zone, handle, wait)
        .unwrap()
        .park_host(record, operation, &complete)
        .unwrap();
    assert!(matches!(zone.record(record).claim(), Claim::Parked { .. }));

    zone.release_bound_selection(
        NonZeroU64::new(parent.raw()).unwrap(),
        SpaceReleaseVenue {
            zone,
            waker: Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&|_, _, owned| complete(owned)),
        },
    )
    .unwrap();
    zone.take_completion_handbacks(&BoundedSpin(0), &mut |record| {
        assert!(delivered.replace(record).is_none());
    });
    assert_eq!(delivered, Some(record_ref));
    // SAFETY: this test owns the record and has received its host handback.
    assert_eq!(
        unsafe { zone.record(record).take_object_operation() }
            .unwrap()
            .identity(),
        operation_identity
    );
    zone.free_record(record);

    let released = portal
        .observe_wait(handle, PortalWaitCause::Selection)
        .unwrap()
        .unwrap();
    assert!(released.revision() > observed.revision());
    let pending = carrick_aarch64::fork::prepare(request, slot, &ParentFrames, run)
        .unwrap()
        .unwrap();
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        parent_tables.words[1536].load(Ordering::Acquire)
    ));
    let receipt = pending
        .finish(true, |frame, _| {
            assert_eq!(slot.finish_request(), Some((request, true)));
            let completion = unpublished.take().unwrap().commit(&portal, 0).unwrap();
            assert!(slot.complete_finish_receipt(completion));
            Ok(frame)
        })
        .unwrap();
    assert_eq!(receipt.completion().child.mm(), request.child_mm);
}

fn run_owner_fork_wait_then_publishes(
    expected_cause: carrick_el1_abi::PortalWaitCause,
    hold_contention: impl for<'a> FnOnce(
        &'a Region,
        &'a MmPortal<'a, NoPin>,
        &'a carrick_el1_abi::MmPortalSlots,
        carrick_el1_abi::El1MmHandle,
        &'a core::sync::atomic::AtomicBool,
    ) -> Box<dyn FnOnce() + 'a>,
    custody_fails_once: bool,
) {
    use carrick_aarch64::fork::ForkCustody;
    use carrick_el1_abi::{
        Aarch64ParkedContext, MmPortalSlots, PortalForkCustody, PortalForkRequest,
        PortalWaitEnrollment, TrapFrame,
    };
    use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::{BoundedSpin, Claim, ThreadIdentity};
    use core::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    struct ParentFrames(AtomicBool);
    impl ForkCustody for ParentFrames {
        type Retention = ();

        fn retain(
            &self,
            _: PortalForkRequest,
            selected: PortalForkCustody,
        ) -> Result<Option<()>, carrick_hal::TrapError> {
            assert!(matches!(
                selected,
                PortalForkCustody::Frame { ipa: IPA, .. }
            ));
            if self.0.swap(false, AtomicOrdering::AcqRel) {
                return Ok(None);
            }
            Ok(Some(()))
        }
    }

    let region = Region::new();
    let zone = region.zone();
    let spaces = &zone.spaces;
    let parent = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), spaces, &view)
        .with_zone(zone)
        .unwrap();
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let storage = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: the slot is at its aligned offset within the retained zeroed ABI region.
    let slots = unsafe {
        &*storage
            .as_ptr()
            .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    assert!(slots.bind_carrier(NonZeroU64::MIN));
    let slot = slots.fork(0).unwrap();
    let pending_slot_occupied = AtomicBool::new(false);
    let mut unpublished = None;
    let mut run = |mut frame: TrapFrame, effect: &mut dyn FnMut() -> bool| {
        fork::serve_fork_slot(&mut frame, slot, |frame, service| {
            let _grant =
                fork::check_fork_admission(frame, slots, &portal, zone, service.request(), || {
                    Some(pending_slot_occupied.load(AtomicOrdering::Acquire))
                })?;
            let child = fork::publish_fork_service(frame, service, &portal, &words, || {
                assert!(effect());
            })?;
            let completion = child.completion();
            unpublished = Some(child);
            Ok(completion)
        });
        Ok(frame)
    };

    let handle = portal.admitted_handle(parent, 0).unwrap();
    let observed = portal
        .observe_wait(handle, expected_cause)
        .unwrap()
        .unwrap();
    let release = hold_contention(&region, &portal, slots, handle, &pending_slot_occupied);
    let custody = ParentFrames(AtomicBool::new(custody_fails_once));
    let result =
        carrick_aarch64::fork::prepare(request, slot, &custody, |frame, effect| run(frame, effect));
    let wait = match result {
        Err(carrick_hal::TrapError::OwnerForkWait(wait)) => wait,
        Ok(Err(errno)) => {
            panic!("{expected_cause:?} contention returned errno {errno}; expected OwnerForkWait")
        }
        Ok(Ok(_)) => panic!("{expected_cause:?} contention published while held"),
        Err(error) => {
            panic!("{expected_cause:?} contention returned {error}; expected OwnerForkWait")
        }
    };
    assert_eq!(wait.cause(), expected_cause);
    assert_eq!(wait, observed);
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );

    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 101,
            serial: 1001,
            mm: parent.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let record_ref = zone.record_ref(record);
    let operation = OperationToken::new(701, 11).unwrap();
    let operation_identity = operation.identity();
    let mut delivered = None;
    let complete = |owned: OwnedObjectWakeEffects<'_, Aarch64ParkedContext>| {
        let _ = owned.defer_handbacks();
    };
    PortalWaitEnrollment::for_owner(zone, handle, wait)
        .unwrap()
        .park_host(record, operation, &complete)
        .unwrap();
    assert!(matches!(zone.record(record).claim(), Claim::Parked { .. }));

    release();
    zone.take_completion_handbacks(&BoundedSpin(0), &mut |record| {
        assert!(delivered.replace(record).is_none());
    });
    assert_eq!(delivered, Some(record_ref));
    // SAFETY: this test owns the record and has received its host handback.
    assert_eq!(
        unsafe { zone.record(record).take_object_operation() }
            .unwrap()
            .identity(),
        operation_identity
    );
    zone.free_record(record);

    let released = portal
        .observe_wait(handle, expected_cause)
        .unwrap()
        .unwrap();
    assert!(released.revision() > observed.revision());
    let request = fork_request_with_root(
        &region,
        spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let pending = carrick_aarch64::fork::prepare(request, slot, &custody, run)
        .unwrap()
        .unwrap();
    let receipt = pending
        .finish(true, |frame, _| {
            assert_eq!(slot.finish_request(), Some((request, true)));
            let completion = unpublished.take().unwrap().commit(&portal, 0).unwrap();
            assert!(slot.complete_finish_receipt(completion));
            Ok(frame)
        })
        .unwrap();
    assert_eq!(receipt.completion().child.mm(), request.child_mm);
}

#[test]
fn owner_fork_portal_preserves_held_editor_wait_then_publishes() {
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::Editor,
        |region, portal, _slots, handle, _occupied| {
            let index = region.zone().spaces.find(handle.mm().raw()).unwrap();
            let access = portal.space_access(1).unwrap();
            let editor = access
                .try_begin_edit(
                    index,
                    handle.mm().raw(),
                    carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                )
                .unwrap();
            Box::new(move || drop(editor))
        },
        false,
    );
}

#[test]
fn owner_fork_portal_preserves_reservations_wait_then_publishes() {
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::Reservations,
        |_region, portal, _slots, handle, _occupied| {
            let root = portal.root(handle.mm(), 1).unwrap();
            Box::new(move || drop(root))
        },
        false,
    );
}

#[test]
fn owner_fork_portal_preserves_pending_fork_wait_then_publishes() {
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::PendingEdit,
        |_region, portal, _slots, handle, _occupied| {
            let mut root = portal.root(handle.mm(), 1).unwrap();
            let carrick_el1::memory::reservations::Decision::Work(pending) = root
                .mprotect(
                    ReservationRange::new(VA, VA + 4096).unwrap(),
                    ReservationProtection::from_bits(1).unwrap(),
                )
                .unwrap()
            else {
                panic!("fixture needs pending proposal");
            };
            drop(root);
            Box::new(move || {
                let mut root = portal.root(handle.mm(), 1).unwrap();
                root.refuse(pending).unwrap();
                drop(root);
            })
        },
        false,
    );
}

#[test]
fn owner_fork_admission_preserves_gate_wait_directly() {
    let region = Region::new();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap();
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        &zone.spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let storage = carrick_test_support::TestEl1Region::zeroed();
    let slots = unsafe {
        &*storage
            .as_ptr()
            .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            .cast::<carrick_el1_abi::MmPortalSlots>()
    };
    assert!(slots.bind_carrier(NonZeroU64::MIN));
    let handle = portal.admitted_handle(parent, 0).unwrap();
    let index = zone.spaces.find(parent.raw()).unwrap();
    portal.space_access(1).unwrap().raise(index);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let err = fork::check_fork_admission(&mut frame, slots, &portal, zone, request, || Some(false))
        .unwrap_err();
    assert!(matches!(
        err,
        MmError::Wait(wait) if wait.handle() == handle && wait.cause() == carrick_el1_abi::PortalWaitCause::Gate
    ));
}

#[test]
fn owner_fork_portal_preserves_gate_wait_then_publishes() {
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::Gate,
        |region, portal, _slots, handle, _occupied| {
            let zone = region.zone();
            let index = zone.spaces.find(handle.mm().raw()).unwrap();
            let access = portal.space_access(1).unwrap();
            access.raise(index);
            Box::new(move || {
                portal.space_access(1).unwrap().lower(index);
            })
        },
        false,
    );
}

#[test]
fn owner_fork_portal_refuses_declined_custody_as_stale_not_busy() {
    use carrick_aarch64::fork::ForkCustody;
    use carrick_el1_abi::{MmPortalSlots, PortalForkCustody, PortalForkRequest, TrapFrame};

    struct DecliningFrames;
    impl ForkCustody for DecliningFrames {
        type Retention = ();
        fn retain(
            &self,
            _: PortalForkRequest,
            _: PortalForkCustody,
        ) -> Result<Option<()>, carrick_hal::TrapError> {
            Ok(None)
        }
    }

    let region = Region::new();
    let zone = region.zone();
    let spaces = &zone.spaces;
    let parent = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), spaces, &view)
        .with_zone(zone)
        .unwrap();
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let storage = carrick_test_support::TestEl1Region::zeroed();
    let slots = unsafe {
        &*storage
            .as_ptr()
            .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    let slot = slots.fork(0).unwrap();
    let run = |mut frame: TrapFrame, effect: &mut dyn FnMut() -> bool| {
        fork::serve_fork_slot(&mut frame, slot, |frame, service| {
            let child = fork::publish_fork_service(frame, service, &portal, &words, || {
                let _ = effect();
            })?;
            Ok(child.completion())
        });
        Ok(frame)
    };
    let result = carrick_aarch64::fork::prepare(request, slot, &DecliningFrames, run).unwrap();
    assert_eq!(result.err(), Some(MmError::Stale.errno()));
}

#[test]
fn owner_fork_portal_preserves_outstanding_transfer_wait_then_publishes() {
    use carrick_sched_core::Waker;
    use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::Transfer,
        |region, _portal, slots, handle, _occupied| {
            let zone = region.zone();
            let mm = NonZeroU64::new(handle.mm().raw()).unwrap();
            assert!(zone.spaces.bind_selection(mm.get()));
            let window = carrick_el1_abi::PortalGrantWindow {
                operation: carrick_el1_abi::PortalOperation {
                    carrier: handle.carrier(),
                    mm: handle.mm(),
                    incarnation: handle.incarnation(),
                    sequence: NonZeroU64::new(1).unwrap(),
                },
                mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
                range: carrick_el1_abi::ReservationRange::new(VA, VA + 4096).unwrap(),
                protection: carrick_el1_abi::ReservationProtection::READ,
                fault_page: VA,
                host_backing: None,
                fork_sequence: None,
            };
            assert!(slots.grant(0).unwrap().publish_fault_selection(9, window));
            Box::new(move || {
                assert!(slots.grant(0).unwrap().cancel_fault_selection(window, 9));
                zone.release_bound_selection(
                    mm,
                    SpaceReleaseVenue {
                        zone,
                        waker: Waker::Host,
                        deliver: SpaceWakeDelivery::Captured(&|_, _, owned| {
                            let _ = owned.defer_handbacks();
                        }),
                    },
                )
                .unwrap();
            })
        },
        false,
    );
}

#[test]
fn owner_fork_portal_preserves_cross_mm_transfer_wait_then_publishes() {
    use carrick_sched_core::Waker;
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::Transfer,
        |region, _portal, slots, _handle, _occupied| {
            let zone = region.zone();
            let other_mm = admit_notified(region, 79, ROOT + 0x400000, 1, 0);
            let other_index = zone.spaces.find(other_mm.raw()).unwrap();
            let source = carrick_el1_abi::HostBackingIdentity::new(
                NonZeroU64::new(71).unwrap(),
                NonZeroU64::new(4).unwrap(),
                4096,
            );
            {
                let setup_venue = SpaceReleaseVenue {
                    zone,
                    waker: Waker::Host,
                    deliver: SpaceWakeDelivery::Captured(&|_, _, owned| {
                        let _ = owned.defer_handbacks();
                    }),
                };
                let mut root = region
                    .table()
                    .lock_in(
                        SpaceAccess::notified(setup_venue),
                        other_index.index(),
                        other_mm,
                        0,
                    )
                    .unwrap();
                root.retire_opaque(ReservationRange::new(VA, VA + 4096).unwrap())
                    .unwrap();
                root.insert_opaque_backed(
                    ReservationRange::new(VA, VA + 4096).unwrap(),
                    ReservationProtection::READ_WRITE,
                    carrick_el1_abi::ReservationNodeFlags::PRIVATE,
                    Some(source),
                )
                .unwrap();
            }
            assert!(slots.grant(0).unwrap().enter_writing_for_test());
            Box::new(move || {
                slots.grant(0).unwrap().abort_writing_for_test();
                let mailbox = FrameGrantMailbox::new();
                let dummy_req = carrick_core_abi::FrameGrantRequest {
                    mm_key: other_mm.raw(),
                    reservation_incarnation: carrick_el1_abi::ReservationIncarnation::new(1)
                        .unwrap(),
                    request_generation: 1,
                    fault_va: VA,
                    requested_len: 4096,
                    access: 1,
                };
                while mailbox.try_publish_request(dummy_req) {}
                let venue = SpaceReleaseVenue {
                    zone,
                    waker: Waker::Host,
                    deliver: SpaceWakeDelivery::Captured(&|_, _, owned| {
                        let _ = owned.defer_handbacks();
                    }),
                };
                let published = (carrick_core::mm::fault::FileFaultVenue {
                    roots: region.table(),
                    spaces: SpaceAccess::notified(venue),
                    slots,
                    worker: 0,
                    mailbox: &mailbox,
                })
                .try_publish(other_mm.raw(), VA, 1)
                .unwrap();
                assert!(published);
                assert!(!slots.has_outstanding_transfer(other_mm));
            })
        },
        false,
    );
}

#[test]
fn owner_fork_portal_preserves_occupied_fork_slot_wait_then_publishes() {
    use carrick_sched_core::Waker;
    use carrick_sched_core::spaces::notification::{
        SpaceReleaseVenue, SpaceWaitCause, SpaceWakeDelivery,
    };
    run_owner_fork_wait_then_publishes(
        carrick_el1_abi::PortalWaitCause::PendingEdit,
        |region, _portal, _slots, handle, occupied| {
            let zone = region.zone();
            occupied.store(true, core::sync::atomic::Ordering::Release);
            Box::new(move || {
                occupied.store(false, core::sync::atomic::Ordering::Release);
                let entry = zone
                    .space_entry(NonZeroU64::new(handle.mm().raw()).unwrap())
                    .unwrap();
                let lease = entry.notifications(handle.incarnation()).unwrap();
                let venue = SpaceReleaseVenue {
                    zone,
                    waker: Waker::Host,
                    deliver: SpaceWakeDelivery::Captured(&|_, _, owned| {
                        let _ = owned.defer_handbacks();
                    }),
                };
                venue.publish(lease.reserve(SpaceWaitCause::PendingEdit));
            })
        },
        false,
    );
}

/// #3408: the root's sparse mmap arena is reserved as tagged placeholders,
/// invalid words only the root's own host process replaces. A native child
/// has no such path, so it inherits none: its backing probe read them as a
/// foreign block, and its anonymous `mmap` there left the ring as ENOSYS.
/// #3415: an untagged absent page inside a private mapping (the host's
/// first-touch arming of an untouched page) names a frame only the parent's
/// host publishes, so the child gets none either and takes its own first
/// touch (copied as it was, the child's first store found an occupied page
/// with nothing to publish and the child died). Every other absent word is
/// inherited as it is: an untouched `[heap]` or host-mapped page lies
/// outside every reservation node, yet the child's COW write resolves
/// through its retained output (dropping it SIGSEGVed the child on HVF).
#[test]
fn owner_fork_child_drops_placeholders_and_private_absent_pages() {
    // A live user block or page, invalidated: VALID clear, nG set, the
    // output retained.
    const BLOCK: u64 = 1 | (1 << 6) | (3 << 8) | (1 << 10) | (1 << 53) | (1 << 54);
    // `SW_RESERVATION_PLACEHOLDER`, as `reserve_placeholder` sets it (the
    // mmu-core witness pins the bit).
    const PLACEHOLDER: u64 = 1 << 62;
    let invalid = |output: u64, flags: u64| (output | flags) & !1 | (1 << 11);
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    // L1[2] and L2[64]: whole 1 GiB and 2 MiB placeholders past every
    // mapping. L2[65]: an untagged absent 2 MiB word past every mapping (an
    // untouched heap span). L3[1]: an untagged absent page of the imported
    // mapping `[VA, VA + 8 KiB)`. L3[2]: an absent page past it (a guest
    // PROT_NONE page no node covers). L3[3]: what is left of a placeholder
    // block the host split there.
    let gib = invalid(2 << 30, BLOCK) | PLACEHOLDER;
    let two_mib = invalid(VA + (64 << 21), BLOCK) | PLACEHOLDER;
    let heap = invalid(VA + (65 << 21), BLOCK);
    let mapped = invalid(IPA + 4096, RW);
    let prot_none = invalid(VA + 2 * 4096, RW);
    let split = invalid(VA + 3 * 4096, RW) | PLACEHOLDER;
    let words = [
        (512 + 2, gib),
        (1024 + 64, two_mib),
        (1024 + 65, heap),
        (1536 + 1, mapped),
        (1536 + 2, prot_none),
        (1536 + 3, split),
    ];
    for (index, word) in words {
        parent_tables.words[index].store(word, Ordering::Relaxed);
    }
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let fork_words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal.census_fork(request, &fork_words, 0).unwrap();
    let plan = portal
        .prepare_fork(request, plan, &fork_words, no_cow(), 0)
        .unwrap();
    let mut unpublished = portal.publish_fork(plan, &fork_words, 0).unwrap();
    let child_word = |index: usize| child.words[index].load(Ordering::Acquire);
    assert_eq!(child_word(512 + 2), 0, "1 GiB placeholder");
    assert_eq!(child_word(1024 + 64), 0, "2 MiB placeholder");
    assert_eq!(child_word(1536 + 3), 0, "split placeholder page");
    assert_eq!(child_word(1024 + 65), heap, "an untouched heap span");
    assert_eq!(
        child_word(1536 + 1),
        0,
        "an absent page of a private mapping"
    );
    assert_eq!(child_word(1536 + 2), prot_none, "an absent page past it");
    // The parent keeps every word: its host process still owns the arena.
    for (index, word) in words {
        assert_eq!(parent_tables.words[index].load(Ordering::Acquire), word);
    }
    unpublished.abort(&portal, &fork_words, 0).unwrap();
}

/// #3623: an outgrown copy against an unmoved parent (generation and
/// operation sequence unchanged since census) must refuse as `NoMemory`,
/// never `ParentChanged`/`Busy` with no release edge. A fresh census
/// counting the extra table still prepares.
#[test]
fn owner_fork_refuses_unmoved_outgrown_tables_without_busy() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit_kind(&region, &spaces, 77, ROOT, 1, 0, false);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    // Simulate a table-census mismatch with an unmoved parent: neither the
    // generation nor the operation sequence advances.
    parent_tables.words[1024 + 1].store((ROOT + 4 * 4096) | 3, Ordering::Release);
    parent_tables.words[2048].store((IPA + 0x20_0000) | RW, Ordering::Release);
    assert_eq!(
        portal
            .prepare_fork(request, scratch, &words, no_cow(), 0)
            .map(|_| ())
            .err(),
        Some(MmError::NoMemory),
        "an unmoved outgrown copy must refuse, never answer ParentChanged/Busy without a release edge"
    );
    // A fresh census counts the extra table and prepares.
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(request, scratch, &words, no_cow(), 0)
        .unwrap();
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    unpublished.abort(&portal, &words, 0).unwrap();
}

/// #3836 (ARM): a sibling's `TransferContinuation` (`MmPortal::begin` +
/// `select`) selects a backing window *before* the fork's census, and
/// production `serve_grant` applies that grant *after* the fork's census
/// (adding a new leaf to the parent's page tables). Because `grant_target`
/// advances `operation_sequence` on an authenticated grant, `run_owner_fork_prepare`
/// sees a moved parent and converts `ForkError::Outgrown` into
/// `MmError::RebaseOutgrewLoan` ("not now") instead of `MmError::NoMemory`
/// (`ENOMEM`). Also covers three concurrency & negative boundaries:
/// 1. An unauthenticated (stale `mapping_incarnation`) grant refuses with
///    `DescriptorRefusal::StaleRoot` and leaves `operation_sequence` unchanged.
/// 2. A concurrent sibling fault selected before the first grant's sequence
///    advance still authenticates and applies cleanly without being starved
///    or reordered.
/// 3. During `fork_pending`, an unauthorized grant (`fork_sequence: None`)
///    still refuses with `DescriptorRefusal::StaleRoot` without moving
///    `operation_sequence`, while a fork-authorized grant is accepted (never
///    refused with `MmError::Busy`).
#[test]
fn arm_fork_rebases_when_preselected_grant_applies_after_census() {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorRefusal, DescriptorTxn,
        DescriptorTxnId, PageSpan, TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    // Reserve a second disjoint page at `VA + 8192` for a concurrent sibling fault.
    {
        use carrick_el1::memory::reservations::{Decision, Placement};
        let mut root = portal.root(parent, 0).unwrap();
        if let Decision::Work(req) = root
            .mmap(
                Placement::Fixed(VA + 8192),
                4096,
                ReservationProtection::READ_WRITE,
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
    // Both pages (`VA` at index 1536 and `VA + 8192` at index 1538) are
    // initially absent so the fork census counts `custody = 0`.
    parent_tables.words[1536].store(0, Ordering::Release);
    parent_tables.words[1538].store(0, Ordering::Release);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let residency = residency();

    // 1. Two siblings start transfers and select backing windows for disjoint
    //    pages BEFORE the fork's census (claiming sequences S and S+1).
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
        panic!("absent page must select a backing window");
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
        panic!("concurrent absent page must select a backing window");
    };

    // 2. Fork censuses the parent AFTER the sibling's selection (claiming
    //    sequence S+1) and BEFORE the grant is applied: census counts `custody = 0`.
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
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
                frame_id: nz(21),
                mapping_id: nz(22),
                owner_generation: nz(23),
                inventory_revision: nz(24),
            },
        },
        tables: TableGrants::new(&[]).unwrap(),
    };
    let slot = carrick_el1_abi::PortalGrantSlot::new();

    // Negative 1: an unauthenticated grant (stale mapping incarnation) refuses
    // with StaleRoot and must NOT advance `operation_sequence`.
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
        "an unauthenticated grant must leave operation_sequence unchanged"
    );

    // 3. Sibling applies the preselected grant through production `serve_grant`.
    assert!(slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.outcome, DescriptorOutcome::Applied(_)));
    assert!(slot.take_receipt(window, &txn).is_some());

    // 4. Fork prepares with its pre-grant census-sized scratch: the copy
    //    outgrows `custody` and MUST answer `RebaseOutgrewLoan` (contention),
    //    never `MmError::NoMemory` (ENOMEM).
    let mut intent = carrick_sched_core::ForkIntentSlot::none();
    assert_eq!(
        portal
            .prepare_and_publish_loaned_fork_with_intent(
                request,
                scratch,
                &words,
                no_cow(),
                0,
                &mut intent,
            )
            .err(),
        Some(LoanedForkError::Prepare(MmError::RebaseOutgrewLoan)),
        "a grant applied after census must surface as RebaseOutgrewLoan, never NoMemory"
    );
    let seq_after_first = portal.root(parent, 0).unwrap().operation_sequence();
    assert!(
        seq_after_first > seq_at_census,
        "an authenticated grant application must advance operation_sequence"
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
                frame_id: nz(25),
                mapping_id: nz(26),
                owner_generation: nz(27),
                inventory_revision: nz(28),
            },
        },
        tables: TableGrants::new(&[]).unwrap(),
    };
    assert!(slot.submit(concurrent_window, &concurrent_txn));
    let concurrent_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("concurrent fault after sequence advance must succeed")
        .expect("receipt");
    assert!(
        matches!(concurrent_receipt.outcome, DescriptorOutcome::Applied(_)),
        "sequence advance must not invalidate or reorder a legitimate concurrent fault: {:?}",
        concurrent_receipt.outcome
    );
    assert!(
        slot.take_receipt(concurrent_window, &concurrent_txn)
            .is_some()
    );
    assert!(
        portal.root(parent, 0).unwrap().operation_sequence() > seq_after_first,
        "second authenticated grant must advance operation_sequence monotonically"
    );

    // 5. Re-census on a fresh sequence (as the rerun does) and publish
    //    (`fork_pending == true`), then check both `fork_pending` boundaries:
    //    - Negative 2: an unauthorized grant (`fork_sequence: None`) still
    //      refuses with `StaleRoot` without advancing `operation_sequence`.
    //    - Negative 3: a fork-authorized grant during `fork_pending` must NOT
    //      fail with `MmError::Busy` from `next_transfer_sequence`.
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
            no_cow(),
            0,
            &mut intent,
        )
        .expect("fresh census after grant must publish");
    let fork_seq = unpublished.completion().request.operation.sequence;
    let seq_during_fork = portal.root(parent, 0).unwrap().operation_sequence();
    assert!(slot.submit(window, &txn));
    let unauth_fork_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("unauthorized grant during fork_pending must refuse as StaleRoot, not Busy")
        .expect("receipt");
    assert_eq!(
        unauth_fork_receipt.outcome,
        DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
        "an unauthorized grant during fork_pending must refuse as before"
    );
    assert!(slot.take_receipt(window, &txn).is_some());
    assert_eq!(
        portal.root(parent, 0).unwrap().operation_sequence(),
        seq_during_fork,
        "an unauthorized grant during fork_pending must leave operation_sequence unchanged"
    );
    let fork_auth_window = carrick_el1_abi::PortalGrantWindow {
        fork_sequence: Some(fork_seq),
        ..window
    };
    assert!(slot.submit(fork_auth_window, &txn));
    let fork_receipt = serve_grant(&portal, &slot, &words, &residency, 0, || {})
        .expect("fork-authorized grant during fork_pending must not fail with Busy")
        .expect("receipt");
    assert_ne!(
        fork_receipt.outcome,
        DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
        "fork-authorized grant must remain authenticated during fork_pending"
    );
    assert!(slot.take_receipt(fork_auth_window, &txn).is_some());
    unpublished.abort(&portal, &words, 0).unwrap();
}

#[test]
fn owner_fork_refuses_stale_unchanged_shared_leaf_during_custody() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit_kind(&region, &spaces, 77, ROOT, 1, 0, false);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    parent_tables.words[1536].store((IPA + 4096) | RW, Ordering::Release);
    // A parent word changed during custody: contention, the fork reruns
    // from a fresh snapshot (#2890), never a refusal answered as a fault.
    assert!(matches!(
        portal.publish_fork(plan, &words, 0),
        Err(MmError::ParentChanged)
    ));
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );
}

#[test]
fn owner_fork_refuses_outstanding_copy_and_keeps_peer_same_va_separate() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 1, 0);
    let peer = admit(&region, &spaces, 79, ROOT + 0x300000, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 1);
    let peer_tables = Tables::new(ROOT + 0x300000, IPA + 0x300000, 1);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let mut transfer = portal
        .begin(
            portal.admitted_handle(parent, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let selected_chunk = selected(select(&portal, &transfer, &parent_tables));
    let arenas = [&parent_tables, &child, &supply, &peer_tables];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let fence = portal
        .revalidate(&transfer, selected_chunk, &words, 0)
        .unwrap()
        .unwrap();
    assert!(matches!(
        portal.prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            1
        ),
        Err(MmError::Busy)
    ));
    fence.complete(&mut transfer).unwrap();
    let peer_copy = portal
        .begin(
            portal.admitted_handle(peer, 0).unwrap(),
            GuestVa::new(VA),
            4,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    assert_eq!(
        selected(select(&portal, &peer_copy, &peer_tables)).ipa,
        IPA + 0x300000
    );
}

/// A closed child is built from the live parent's owner graph while another
/// admitted MM uses the same guest VA. Exercise the census, preparation,
/// physical-selection receipt, descriptor publication and final admission in
/// one transaction; none of those steps may consult the peer's translation.
#[test]
fn owner_fork_publishes_child_with_two_live_same_va_mms() {
    let pool_root = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE;
    let parent_root = pool_root;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 2, parent_root, 2, 0);
    let peer_root = pool_root + 0xc00000;
    let peer = admit(&region, &spaces, 4, peer_root, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(parent_root, IPA, 2);
    let peer_tables = Tables::new(peer_root, IPA + 0x300000, 1);
    let child = Tables {
        base: pool_root + 0x400000,
        words: (0..(2 * 1024 * 1024 / 8))
            .map(|_| core::sync::atomic::AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    };
    let supply = Tables::new(pool_root + 0x800000, 0, 0);
    // Bootstrap maps the whole EL1-only hole with a coarse descriptor, but
    // only the identity page is per-MM data. Carrier code/mailboxes and
    // unmapped stage-2 gaps must keep their inherited output; requesting
    // physical copies of those pages refuses the first real bootstrap fork.
    let control = carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE - 0x20000;
    let indices = carrick_mmu_core::aarch64::indices(control);
    parent_tables.words[512 + indices[1]].store((parent_root + 0x4000) | 3, Ordering::Release);
    parent_tables.words[2048 + indices[2]].store(0xb000_0000 | (RW & !3) | 1, Ordering::Release);
    let request = fork_request(&region, &spaces, parent, 3, &child, &supply);
    // Before bootstrap relocation, BIND admitted the fixed primary and Fork
    // stage 3 refused it with EINVAL. All live owner roots must now be pool
    // roots while the child and peer remain separate MM identities.
    assert_eq!(
        fork::fork_table_window(request, carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE).err(),
        Some(3)
    );
    let primary = fork::fork_table_window(request, parent_root).unwrap();
    assert_eq!(primary.physical_base, parent_root);
    assert_eq!(primary.words as u64, parent_root);
    let outside_pool = carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_BASE
        + carrick_el1_abi::AARCH64_STAGE1_TABLE_POOL_SIZE;
    let mut wrong_child = request;
    wrong_child.child_tables =
        carrick_el1_abi::PortalForkTableArena::new(outside_pool, 0x200000).unwrap();
    assert_eq!(
        fork::fork_table_window(wrong_child, parent_root).err(),
        Some(1)
    );
    let mut wrong_parent = request;
    wrong_parent.parent_tables =
        carrick_el1_abi::PortalForkTableArena::new(outside_pool, 0x200000).unwrap();
    assert_eq!(
        fork::fork_table_window(wrong_parent, parent_root).err(),
        Some(2)
    );
    assert_eq!(
        fork::fork_table_window(request, outside_pool).err(),
        Some(3)
    );
    let arenas = [&parent_tables, &child, &supply, &peer_tables];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };

    let scratch = portal.census_fork(request, &words, 0).unwrap();
    struct ExactParentFrames;
    impl carrick_aarch64::fork::ForkCustody for ExactParentFrames {
        type Retention = ();
        fn retain(
            &self,
            _: carrick_el1_abi::PortalForkRequest,
            selected: carrick_el1_abi::PortalForkCustody,
        ) -> Result<Option<()>, carrick_hal::TrapError> {
            Ok(match selected {
                carrick_el1_abi::PortalForkCustody::Frame { ipa, .. } => {
                    ipa == IPA || ipa == IPA + 4096
                }
                carrick_el1_abi::PortalForkCustody::StructuralCopy {
                    source_ipa,
                    destination_ipa,
                    len,
                    ..
                } => {
                    let offset = carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE
                        - (carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE - 0x20000);
                    (0xb000_0000 + offset
                        ..0xb000_0000 + offset + carrick_el1_abi::CARRICK_IDENTITY_PAGE_SIZE)
                        .contains(&source_ipa)
                        && destination_ipa == 0xa000_0000 + (source_ipa - 0xb000_0000)
                        && len == 4096
                }
                _ => false,
            }
            .then_some(()))
        }
    }
    let slot = carrick_el1_abi::PortalForkSlot::new();
    let unpublished = core::cell::RefCell::new(None);
    let pending =
        carrick_aarch64::fork::prepare(request, &slot, &ExactParentFrames, |frame, effect| {
            let service = slot.claim().unwrap();
            let plan = portal
                .prepare_fork(request, scratch, &words, no_cow(), 0)
                .unwrap();
            assert_eq!(
                plan.custody().len(),
                6,
                "two user frames plus four identity pages, no carrier code or gaps"
            );
            for (index, selected) in plan.custody().iter().copied().enumerate() {
                assert!(service.retain(index as u64, selected, || {
                    assert!(effect());
                }));
            }
            let child = portal.publish_fork(plan, &words, 0).unwrap();
            service.publish_detached(child.completion()).unwrap();
            *unpublished.borrow_mut() = Some(child);
            Ok(frame)
        })
        .unwrap()
        .unwrap();
    let receipt = pending
        .finish(true, |frame, _| {
            assert_eq!(slot.finish_request(), Some((request, true)));
            let receipt = unpublished
                .borrow_mut()
                .as_mut()
                .unwrap()
                .commit(&portal, 0)
                .unwrap();
            assert!(slot.complete_finish_receipt(receipt));
            Ok(frame)
        })
        .unwrap()
        .completion();
    assert_eq!(receipt.child.mm(), request.child_mm);
    spaces.open(spaces.find(3).unwrap());

    for offset in [0, 0x4000, 0x10000, 0x1e0000, 0x1e8000, 0x1fc000] {
        assert_eq!(
            fork_translate(&words, child.base, control + offset),
            0xb000_0000 + offset,
            "carrier code, mailboxes, and stage-2 gaps retain their output"
        );
    }
    for offset in (0..carrick_el1_abi::CARRICK_IDENTITY_PAGE_SIZE).step_by(4096) {
        let va = carrick_el1_abi::CARRICK_IDENTITY_PAGE_BASE + offset;
        assert_eq!(
            fork_translate(&words, child.base, va),
            request.kernel_control_ipa + (va - control),
            "the child owns its identity bytes"
        );
        assert_eq!(
            fork_translate(&words, parent_root, va),
            0xb000_0000 + va - control
        );
    }
    assert_eq!(
        fork_translate(
            &words,
            child.base,
            carrick_el1_abi::AARCH64_STAGE1_TABLES_ALIAS_BASE
        ),
        child.base,
        "the table alias names the child's private root"
    );

    for (mm, expected_ipa) in [
        (parent, IPA),
        (request.child_mm, IPA),
        (peer, IPA + 0x300000),
    ] {
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(VA),
                1,
                TransferIntent::UserRead,
                0,
            )
            .unwrap();
        let selection = match portal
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
        {
            TransferStep::Selected(selection) => selection,
            other => panic!("owner fork transfer did not select resident frame: {other:?}"),
        };
        assert_eq!(selection.ipa, expected_ipa);
    }
}

#[test]
fn owner_fork_untouched_private_file_reads_source_and_child_write_stays_private() {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, PageSpan,
        TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit_kind(&region, &spaces, 77, ROOT, 1, 0, false);
    let view = nodes(&region);
    let source = carrick_el1_abi::HostBackingIdentity::new(
        NonZeroU64::new(71).unwrap(),
        NonZeroU64::new(4).unwrap(),
        4096,
    );
    {
        let mut root = region
            .table()
            .lock_el1_resolved(spaces.find(77).unwrap().index(), parent, &view, 0)
            .unwrap();
        root.retire_opaque(ReservationRange::new(VA, VA + 4096).unwrap())
            .unwrap();
        root.insert_opaque_backed(
            ReservationRange::new(VA, VA + 4096).unwrap(),
            ReservationProtection::READ_WRITE,
            carrick_el1_abi::ReservationNodeFlags::PRIVATE,
            Some(source),
        )
        .unwrap();
    }
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 0);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    assert_eq!(
        plan.custody(),
        &[carrick_el1_abi::PortalForkCustody::HostBacking {
            handle: source.handle(),
            generation: source.generation()
        }]
    );
    let completion = portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    spaces.open(spaces.find(78).unwrap());
    let fault_slots = Box::new(carrick_el1_abi::MmPortalSlots::new());
    assert!(fault_slots.bind_carrier(NonZeroU64::new(1).unwrap()));
    let fault_mailbox = FrameGrantMailbox::new();
    assert!(
        (carrick_el1::fault::FileFaultVenue {
            roots: region.table(),
            spaces: carrick_sched_core::spaces::notification::SpaceAccess::source_free(&spaces),
            slots: &fault_slots,
            worker: 0,
            mailbox: &fault_mailbox
        })
        .publish(78, VA, 1)
    );
    let fault_request = fault_mailbox.claim_request().unwrap();
    let fault_window = fault_slots
        .grant(0)
        .unwrap()
        .fault_selection(78, fault_request.request_generation)
        .unwrap();
    assert_eq!(fault_window.host_backing, Some(source));
    assert!(fault_slots.has_outstanding_transfer(request.child_mm));
    assert!(
        fault_slots
            .grant(0)
            .unwrap()
            .cancel_fault_selection(fault_window, fault_request.request_generation)
    );
    let transfer = portal
        .begin(
            completion.child,
            GuestVa::new(VA),
            4,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    let residency = residency();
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
        panic!("untouched file must use retained owner source");
    };
    assert_eq!(window.host_backing, Some(source));
    let file_bytes = [0x5a; 4096];
    let mut child_bytes = file_bytes;
    let nz = |value| NonZeroU64::new(value).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(78),
            generation: nz(1),
        },
        root: SubstrateGpa(child.base),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA + 0x100000,
                len: 4096,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 4096),
            backing: BackingIdentity {
                frame_id: nz(2),
                mapping_id: nz(3),
                owner_generation: nz(4),
                inventory_revision: nz(5),
            },
        },
        tables: TableGrants::NONE,
    };
    let grant_slot = carrick_el1_abi::PortalGrantSlot::new();
    assert!(grant_slot.submit(window, &txn));
    let receipt = serve_grant(&portal, &grant_slot, &words, &residency, 0, || {})
        .unwrap()
        .unwrap();
    assert!(matches!(receipt.outcome, DescriptorOutcome::Applied(_)));
    assert!(grant_slot.take_receipt(window, &txn).is_some());
    let chunk = selected(
        portal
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
            .unwrap(),
    );
    assert_eq!(
        &child_bytes[(chunk.ipa - (IPA + 0x100000)) as usize..][..4],
        &[0x5a; 4]
    );
    let write = portal
        .begin(
            completion.child,
            GuestVa::new(VA),
            4,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let selected_write = selected(
        portal
            .select(
                &write,
                &words,
                carrick_core::mm::transaction::SelectionVenues {
                    prepared: &mut NoopPreparedResolver,
                    cow: &mut NoopCowResolver,
                    residency: &residency,
                    slot: 0,
                },
            )
            .unwrap(),
    );
    let copy = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = copy
        .submit(
            selected_write
                .request(TransferIntent::UserWrite, retained())
                .unwrap(),
        )
        .unwrap();
    serve_transfer(&portal, copy.claim().unwrap(), &words, 0, || {
        assert!(ticket.copy_requested(|_| {
            child_bytes[..4].copy_from_slice(b"fork");
            true
        }));
    })
    .unwrap();
    assert_eq!(ticket.take_completion().unwrap().completed, 4);
    assert_eq!(&child_bytes[..4], b"fork");
    assert_eq!(file_bytes, [0x5a; 4096]);
    assert_eq!(
        parent_tables.words[1536].load(Ordering::Acquire),
        0,
        "parent remains untouched"
    );
    assert_eq!(
        region
            .table()
            .lock_el1_resolved(spaces.find(77).unwrap().index(), parent, &view, 0)
            .unwrap()
            .mapping(VA)
            .unwrap()
            .host_backing,
        Some(source)
    );
}

fn fork_translate<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>(
    words: &W,
    root: u64,
    va: u64,
) -> u64 {
    let mut table = root;
    for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
        let descriptor = words.load(table + ((va >> shift) & 511) * 8).unwrap();
        if level == 3 || descriptor & 3 != 3 {
            let span = 1u64 << shift;
            return (descriptor & 0x0000_ffff_ffff_f000 & !(span - 1)) + (va & (span - 1));
        }
        table = descriptor & 0x0000_ffff_ffff_f000;
    }
    unreachable!()
}

#[test]
fn owner_fork_resident_child_cow_copies_with_production_classifier() {
    fork_child_write_preparation(false);
}

#[test]
fn owner_fork_prepares_copyout_without_publishing_bytes() {
    fork_child_write_preparation(true);
}

#[test]
fn owner_fork_racing_a_return_drain_waits_for_copy_and_cow_settlement() {
    fork_child_write_preparation_mode(false, true);
}

/// Selection's view of a COW write whose physical replacement must be
/// supplied: the owner returns its typed COW supply step.
struct NeedsCowSupply;
impl carrick_el1::fault::CowResolver for NeedsCowSupply {
    fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
        panic!("the owner must retain the typed COW supply result")
    }

    fn resolve_cow_outcome(&mut self, _: u64, _: u64, _: u64) -> carrick_el1::fault::CowResolution {
        carrick_el1::fault::CowResolution::NeedsSupply
    }
}

/// A parent whose private anonymous heap is mapped by `blocks` 2 MiB L2
/// blocks (or one 1 GiB L1 block), forked through the production owner.
struct BlockFork {
    region: Region,
    spaces: AddressSpaces,
    parent: ReservationMm,
    parent_tables: Tables,
    child: Tables,
    supply: Tables,
    request: carrick_el1_abi::PortalForkRequest,
}

const BLOCK_IPA: u64 = 0x1_0000_0000;
const COPY_L2: u64 = ROOT + 0x4000;
const COPY_L3: u64 = ROOT + 0x5000;
const SPLIT_TABLES: [u64; 2] = [ROOT + 0x14000, ROOT + 0x15000];

impl BlockFork {
    /// `blocks == 0` maps one 1 GiB L1 block instead.
    fn new(blocks: usize) -> Self {
        let region = Region::new();
        let spaces = AddressSpaces::new();
        let pages = if blocks == 0 { 1 << 18 } else { blocks * 512 };
        let parent = admit(&region, &spaces, 77, ROOT, pages, 0);
        let parent_tables = Tables::new(ROOT, IPA, 0);
        // The MM's COW copy window, as the host provisions it.
        let indices = carrick_mmu_core::aarch64::indices(carrick_el1_abi::EL1_COW_COPY_BASE);
        assert_eq!(indices[0], 0);
        assert_ne!(
            indices[1], 1,
            "the copy window must not share the heap's L1 entry"
        );
        parent_tables.words[512 + indices[1]].store(COPY_L2 | 3, Ordering::Release);
        parent_tables.words[2048 + indices[2]].store(COPY_L3 | 3, Ordering::Release);
        for page in 0..2 {
            parent_tables.words[2560 + indices[3] + page].store(
                carrick_el1_abi::EL1_COW_COPY_BASE + page as u64 * 4096,
                Ordering::Release,
            );
        }
        if blocks == 0 {
            parent_tables.words[512 + 1].store(BLOCK_IPA | (RW & !2), Ordering::Release);
        } else {
            for block in 0..blocks {
                parent_tables.words[1024 + block].store(
                    (BLOCK_IPA + ((block as u64) << 21)) | (RW & !2),
                    Ordering::Release,
                );
            }
        }
        let child = Tables::new(ROOT + 0x100000, 0, 0);
        let supply = Tables::new(ROOT + 0x200000, 0, 0);
        let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
        Self {
            region,
            spaces,
            parent,
            parent_tables,
            child,
            supply,
            request,
        }
    }

    fn words(&self) -> ForkWords<'_> {
        ForkWords {
            arenas: Box::leak(Box::new([&self.parent_tables, &self.child, &self.supply])),
            loads: core::cell::Cell::new(0),
        }
    }

    /// Resolve one parent write at `far` through the existing EL1 COW owner,
    /// with `grant` (replacement IPA, split tables) published first.
    fn resolve(
        &self,
        words: &ForkWords<'_>,
        far: u64,
        grant: (u64, &[u64]),
    ) -> (carrick_el1::cow::GuestCowOutcome, Vec<(u64, u64)>) {
        let nz = |v| NonZeroU64::new(v).unwrap();
        let pool = Box::leak(Box::new(carrick_el1_abi::CowGrantPool::new()));
        pool.publish_with_tables(
            77,
            grant.0,
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: nz(11),
                mapping_id: nz(12),
                owner_generation: nz(13),
                inventory_revision: nz(14),
            },
            carrick_el1_abi::CowSplitTables::new(grant.1).unwrap(),
        )
        .unwrap();
        let residency = residency();
        let _editor = self
            .spaces
            .try_begin_edit(
                self.spaces.find(77).unwrap(),
                77,
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap();
        let copies = core::cell::RefCell::new(Vec::new());
        let outcome = carrick_el1::cow::resolve_guest_cow(
            &carrick_el1::cow::GuestCowVenue {
                words,
                root: carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
                pool,
                residency: &residency,
                copy_window: carrick_el1::cow::CowCopyWindow::target(
                    words,
                    carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
                ),
                publish_executable: None,
            },
            self.parent.raw(),
            far,
            |source, target| {
                copies.borrow_mut().push((
                    fork_translate(words, ROOT, source),
                    fork_translate(words, ROOT, target),
                ))
            },
            || {},
        )
        .unwrap();
        (outcome, copies.into_inner())
    }
}

/// #2276 structural budget, production owner fork: a 64 MiB private heap of
/// 2 MiB blocks forks with table work independent of its block count. Each
/// block is armed in place (one live edit, one custody record, no table),
/// and a copyout into any of them selects the existing COW supply instead of
/// EFAULT. Round 4's fork-time split linked 512 + 512 table words per block.
#[test]
fn owner_fork_private_blocks_arm_in_place_without_table_work() {
    use carrick_core::mm::transaction::{SelectionVenues, TransferStep};
    const BLOCKS: usize = 32;
    let fork = BlockFork::new(BLOCKS);
    let view = nodes(&fork.region);
    let portal = MmPortal::new(NonZeroU64::MIN, fork.region.table(), &fork.spaces, &view);
    let words = fork.words();
    let scratch = portal.census_fork(fork.request, &words, 0).unwrap();
    let (child_words, parent_words, _, custody) = scratch.allocation_counts();
    assert_eq!(parent_words, 0, "no parent table for any private block");
    assert_eq!(
        child_words,
        5 * 512,
        "the child copies the root, L1, heap L2 and copy-window L2/L3 only"
    );
    assert_eq!(custody, BLOCKS, "one frame record per block");
    let plan = portal
        .prepare_fork(fork.request, scratch, &words, no_cow(), 0)
        .unwrap();
    let block_custody = plan
        .custody()
        .iter()
        .filter(|record| {
            matches!(record, carrick_el1_abi::PortalForkCustody::Frame { len, shared: false, .. }
                if *len == 1 << 21)
        })
        .count();
    assert_eq!(block_custody, BLOCKS);
    let completion = portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    assert_eq!(completion.parent_tables_used, 0);
    for block in 0..BLOCKS {
        for (graph, name) in [(&fork.parent_tables, "parent"), (&fork.child, "child")] {
            let word = graph.words[1024 + block].load(Ordering::Acquire);
            assert!(
                carrick_mmu_core::aarch64::descriptor_txn::guest_cow::is_guest_cow_write_leaf(
                    2, word
                ),
                "{name} block {block} is an armed EL1-private block: {word:#x}"
            );
        }
    }

    let transfer = portal
        .begin(
            portal.admitted_handle(fork.parent, 0).unwrap(),
            GuestVa::new(VA + (5 << 21) + 0x2_ded0),
            16,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let residency = residency();
    let step = portal
        .select(
            &transfer,
            &words,
            SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NeedsCowSupply,
                residency: &residency,
                slot: 0,
            },
        )
        .unwrap();
    assert!(
        matches!(step, TransferStep::CowSupply(_)),
        "a block-backed output selects COW supply, got {step:?}"
    );
}

/// #2276: a 1 GiB private block forks with no table work and no ENOMEM.
/// Round 4 needed 513 + 513 table pages for it and refused the fork.
#[test]
fn owner_fork_one_gib_private_block_forks_without_table_work() {
    let fork = BlockFork::new(0);
    let view = nodes(&fork.region);
    let portal = MmPortal::new(NonZeroU64::MIN, fork.region.table(), &fork.spaces, &view);
    let words = fork.words();
    let scratch = portal.census_fork(fork.request, &words, 0).unwrap();
    let (child_words, parent_words, _, _) = scratch.allocation_counts();
    assert_eq!(parent_words, 0);
    assert_eq!(child_words, 4 * 512, "root, L1 and copy-window L2/L3 only");
    let plan = portal
        .prepare_fork(fork.request, scratch, &words, no_cow(), 0)
        .unwrap();
    let completion = portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    assert_eq!(completion.parent_tables_used, 0);
    let word = fork.parent_tables.words[512 + 1].load(Ordering::Acquire);
    assert!(carrick_mmu_core::aarch64::descriptor_txn::guest_cow::is_guest_cow_write_leaf(1, word));
    // The first write splits L1 then L2 with exactly two granted tables.
    let far = VA + 0x2345_6789;
    let (outcome, copies) = fork.resolve(&words, far, (IPA + 0x10_0000, &SPLIT_TABLES));
    let carrick_el1::cow::GuestCowOutcome::Resolved(done) = outcome else {
        panic!("first write into a 1 GiB block resolves in EL1: {outcome:?}")
    };
    assert_eq!(done.tables_linked, 2);
    assert_eq!(done.span_va, VA + 0x2345_4000);
    assert_eq!(done.span_len, 0x4000);
    assert_eq!(done.old_ipa, BLOCK_IPA + 0x2345_4000);
    assert_eq!(copies.len(), 4);
    assert_eq!(
        fork.parent_tables.words[512 + 1].load(Ordering::Acquire),
        SPLIT_TABLES[0] | 3,
        "the L1 block became a table with table attributes only"
    );
    assert_eq!(fork_translate(&words, ROOT, far), IPA + 0x10_0000 + 0x2789);
    assert_eq!(
        fork_translate(&words, fork.child.base, far),
        BLOCK_IPA + 0x2345_6789,
        "the child keeps the old frame"
    );
}

/// #2276: the first COW write into an armed 2 MiB block is resolved by the
/// existing EL1 owner: the repoint splits exactly that block with the
/// grant's one table and moves only the fault's 16 KiB granule. A later
/// write in the same block splits nothing and takes a table-less grant; a
/// table-less grant can never split a block.
#[test]
fn owner_fork_private_block_splits_once_on_first_cow_write() {
    const BLOCKS: usize = 4;
    let fork = BlockFork::new(BLOCKS);
    let view = nodes(&fork.region);
    let portal = MmPortal::new(NonZeroU64::MIN, fork.region.table(), &fork.spaces, &view);
    let words = fork.words();
    let scratch = portal.census_fork(fork.request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(fork.request, scratch, &words, no_cow(), 0)
        .unwrap();
    portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    let block = VA + (2 << 21);
    let (outcome, _) = fork.resolve(&words, block + 0x2_ded0, (IPA + 0x10_0000, &[]));
    assert_eq!(
        outcome,
        carrick_el1::cow::GuestCowOutcome::Declined(carrick_el1_abi::CowDecline::PoolEmpty),
        "a table-less grant cannot split a block: the owner asks for supply"
    );
    let (outcome, copies) = fork.resolve(
        &words,
        block + 0x2_ded0,
        (IPA + 0x10_0000, &SPLIT_TABLES[..1]),
    );
    let carrick_el1::cow::GuestCowOutcome::Resolved(first) = outcome else {
        panic!("first block write resolves in EL1: {outcome:?}")
    };
    assert_eq!((first.span_va, first.span_len), (block + 0x2_c000, 0x4000));
    assert_eq!(first.tables_linked, 1);
    assert_eq!(
        copies,
        (0..4)
            .map(|page| (
                BLOCK_IPA + (2 << 21) + 0x2_c000 + page * 4096,
                IPA + 0x10_0000 + page * 4096
            ))
            .collect::<Vec<_>>(),
        "only the fault's granule is copied"
    );
    assert_eq!(
        fork.parent_tables.words[1024 + 2].load(Ordering::Acquire),
        SPLIT_TABLES[0] | 3
    );
    for other in [0, 1, 3] {
        assert!(
            carrick_mmu_core::aarch64::descriptor_txn::guest_cow::is_guest_cow_write_leaf(
                2,
                fork.parent_tables.words[1024 + other].load(Ordering::Acquire)
            ),
            "untouched block {other} stays an armed block"
        );
    }
    let split = &fork.parent_tables.words[((SPLIT_TABLES[0] - ROOT) / 8) as usize..][..512];
    let armed = split
        .iter()
        .filter(|leaf| {
            carrick_mmu_core::aarch64::descriptor_txn::guest_cow::is_guest_cow_write_leaf(
                3,
                leaf.load(Ordering::Acquire),
            )
        })
        .count();
    assert_eq!(armed, 512 - 4, "every unmoved page stays COW-armed");

    let (outcome, _) = fork.resolve(&words, block + 0x10_0008, (IPA + 0x20_0000, &[]));
    let carrick_el1::cow::GuestCowOutcome::Resolved(second) = outcome else {
        panic!("a later write in the split block resolves without tables: {outcome:?}")
    };
    assert_eq!(second.tables_linked, 0);
    assert_eq!(second.span_va, block + 0x10_0000);
    assert_eq!(
        fork_translate(&words, fork.child.base, block + 0x10_0008),
        BLOCK_IPA + (2 << 21) + 0x10_0008,
        "the child still maps the shared block"
    );
}

/// #2276 P0-2: a parent write into an armed block while its fork is still
/// unpublished splits that block in ring. Abort then keeps the live split
/// table; restoring the block would drop the parent's copied page.
#[test]
fn owner_fork_abort_keeps_a_block_split_by_a_pending_parent_write() {
    let fork = BlockFork::new(1);
    let view = nodes(&fork.region);
    let portal = MmPortal::new(NonZeroU64::MIN, fork.region.table(), &fork.spaces, &view);
    let words = fork.words();
    let scratch = portal.census_fork(fork.request, &words, 0).unwrap();
    let plan = portal
        .prepare_fork(fork.request, scratch, &words, no_cow(), 0)
        .unwrap();
    let mut pending = portal.publish_fork(plan, &words, 0).unwrap();
    let (outcome, _) = fork.resolve(&words, VA + 0x1234, (IPA + 0x10_0000, &SPLIT_TABLES[..1]));
    let carrick_el1::cow::GuestCowOutcome::Resolved(done) = outcome else {
        panic!("pending-fork parent write resolves in EL1: {outcome:?}")
    };
    pending.reconcile_parent_write(&words, done).unwrap();
    pending.abort(&portal, &words, 0).unwrap();
    assert_eq!(
        fork.parent_tables.words[1024].load(Ordering::Acquire),
        SPLIT_TABLES[0] | 3,
        "abort keeps the live split table"
    );
    assert_eq!(fork_translate(&words, ROOT, VA + 0x1234), IPA + 0x10_1234);
    assert_eq!(
        fork_translate(&words, ROOT, VA + 0x10_0000),
        BLOCK_IPA + 0x10_0000,
        "unmoved pages keep the original frame"
    );
}

fn fork_child_write_preparation(prepare_first: bool) {
    fork_child_write_preparation_mode(prepare_first, false);
}

fn fork_child_write_preparation_mode(prepare_first: bool, race_drain: bool) {
    use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let copy_base = carrick_el1_abi::EL1_COW_COPY_BASE;
    let indices = carrick_mmu_core::aarch64::indices(copy_base);
    parent_tables.words[512 + indices[1]].store((ROOT + 0x4000) | 3, Ordering::Release);
    parent_tables.words[2048 + indices[2]].store((ROOT + 0x5000) | 3, Ordering::Release);
    for page in 0..2 {
        parent_tables.words[2560 + indices[3] + page]
            .store(copy_base + page as u64 * 4096, Ordering::Release);
    }
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    let receipt = portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    spaces.open(spaces.find(78).unwrap());
    let original = [0x5a; 8192];
    let replacement = core::cell::RefCell::new([0; 16384]);
    let pool = carrick_el1_abi::CowGrantPool::new();
    let nz = |v| NonZeroU64::new(v).unwrap();
    let replacement_ipa = IPA + 0x100000;
    pool.publish(
        78,
        replacement_ipa,
        BackingIdentity {
            frame_id: nz(11),
            mapping_id: nz(12),
            owner_generation: nz(13),
            inventory_revision: nz(14),
        },
    )
    .unwrap();
    let residency = residency();
    if prepare_first {
        use carrick_core::mm::transaction::{SelectionVenues, UserWriteRequest, UserWriteVenue};
        use carrick_core::mm::transfer::ValidatedChunk;
        use carrick_el1::fault::{CowResolver, NoopPreparedResolver};
        struct OwnedOutput<'a, W> {
            words: &'a W,
            root: u64,
            pool: &'a carrick_el1_abi::CowGrantPool,
            residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
            original: &'a [u8],
            replacement: &'a core::cell::RefCell<[u8; 16384]>,
            replacement_ipa: u64,
        }
        impl<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords> CowResolver
            for OwnedOutput<'_, W>
        {
            fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
                panic!("typed COW outcome required")
            }
            fn resolve_cow_outcome(
                &mut self,
                root: u64,
                mm: u64,
                address: u64,
            ) -> carrick_el1::fault::CowResolution {
                assert_eq!(mm, 78);
                assert_eq!(
                    root & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
                    self.root
                );
                let outcome = carrick_el1::cow::resolve_guest_cow(
                    &carrick_el1::cow::GuestCowVenue {
                        words: self.words,
                        root: carrick_mmu_core::aarch64::SubstrateGpa(self.root),
                        pool: self.pool,
                        residency: self.residency,
                        copy_window: carrick_el1::cow::CowCopyWindow::target(
                            self.words,
                            carrick_mmu_core::aarch64::SubstrateGpa(self.root),
                        ),
                        publish_executable: None,
                    },
                    mm,
                    address,
                    |source, target| {
                        let source = fork_translate(self.words, self.root, source) - IPA;
                        let target =
                            fork_translate(self.words, self.root, target) - self.replacement_ipa;
                        self.replacement.borrow_mut()[target as usize..target as usize + 4096]
                            .copy_from_slice(
                                &self.original[source as usize..source as usize + 4096],
                            );
                    },
                    || {},
                );
                carrick_el1::fault::handle_cow_outcome(outcome, &mut None)
            }
        }
        struct OutputVenue<'a, W> {
            cow: OwnedOutput<'a, W>,
            prepared: NoopPreparedResolver,
            copied: usize,
        }
        impl<'a, W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>
            UserWriteVenue<carrick_el1_abi::Aarch64ParkedContext> for OutputVenue<'a, W>
        {
            type Prepared = NoopPreparedResolver;
            type Cow = OwnedOutput<'a, W>;
            type Error = ();
            fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
                let residency = self.cow.residency;
                SelectionVenues {
                    prepared: &mut self.prepared,
                    cow: &mut self.cow,
                    residency,
                    slot: 0,
                }
            }
            fn settle_completions(
                &mut self,
                _: &UserWriteRequest<'_>,
            ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
                Ok(())
            }
            fn supply_cow(
                &mut self,
                _: carrick_el1_abi::PortalGrantWindow,
            ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
                panic!("the exact child grant is already supplied")
            }
            fn copy(
                &mut self,
                fence: &ValidatedChunk<'_, carrick_el1_abi::Aarch64ParkedContext>,
                bytes: &[u8],
            ) -> bool {
                let selected = fence.selected();
                assert_eq!(selected.handle().mm().raw(), 78);
                assert_eq!(selected.ipa, self.cow.replacement_ipa);
                self.cow.replacement.borrow_mut()[..bytes.len()].copy_from_slice(bytes);
                self.copied += bytes.len();
                true
            }
        }
        let mut venue = OutputVenue {
            cow: OwnedOutput {
                words: &words,
                root: child.base,
                pool: &pool,
                residency: &residency,
                original: &original,
                replacement: &replacement,
                replacement_ipa,
            },
            prepared: NoopPreparedResolver,
            copied: 0,
        };
        let prepared = portal.prepare_user_write(
            carrick_core::mm::transaction::UserWriteTarget {
                handle: receipt.child,
                address: carrick_guest_arch::UserVa::new(VA),
                len: carrick_guest_arch::GuestLen::new(4),
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &words,
            &mut venue,
        );
        assert_eq!(prepared, Ok(()));
        assert_eq!(venue.copied, 0, "preparation must not publish output");
        assert_eq!(&replacement.borrow()[..4], &[0x5a; 4]);
        let result = portal.write_user_bytes(
            UserWriteRequest {
                handle: receipt.child,
                address: carrick_guest_arch::UserVa::new(VA),
                bytes: b"fork",
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &words,
            &mut venue,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(
            venue.copied, 4,
            "the shared owner protocol commits the child output once"
        );
    } else {
        let _editor = spaces
            .try_begin_edit(
                spaces.find(78).unwrap(),
                78,
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap();
        let outcome = carrick_el1::cow::resolve_guest_cow(
            &carrick_el1::cow::GuestCowVenue {
                words: &words,
                root: carrick_mmu_core::aarch64::SubstrateGpa(child.base),
                pool: &pool,
                residency: &residency,
                copy_window: carrick_el1::cow::CowCopyWindow::target(
                    &words,
                    carrick_mmu_core::aarch64::SubstrateGpa(child.base),
                ),
                publish_executable: None,
            },
            receipt.child.mm().raw(),
            VA,
            |source, target| {
                let source = fork_translate(&words, child.base, source) - IPA;
                let target = fork_translate(&words, child.base, target) - replacement_ipa;
                replacement.borrow_mut()[target as usize..target as usize + 4096]
                    .copy_from_slice(&original[source as usize..source as usize + 4096]);
            },
            || {},
        );
        assert!(
            matches!(outcome, Ok(carrick_el1::cow::GuestCowOutcome::Resolved(_))),
            "{outcome:?}"
        );
        replacement.borrow_mut()[..4].copy_from_slice(b"fork");
    }
    if race_drain {
        use carrick_el1::memory::{DelegatedAnonymous, RetiredTerminal, serve_delegated_anonymous};
        use carrick_el1_abi::{CurrentTask, ReturnJournal, ReturnSettlementRequest, TrapFrame};
        use carrick_hal::return_settlement::{
            CowSettled, ExclusionSettlement, ReturnJournalAccess, SettlementLock,
            settle_cow_then_returns, settle_ring_owned_returns,
        };
        use carrick_sched_core::spaces::notification::{ExclusionRefusal, SpaceAccess};

        assert!(
            pool.has_completions_for(78),
            "the real COW completion is outstanding"
        );
        let task = CurrentTask::new();
        task.execution.task.store(101, Ordering::Relaxed);
        task.mm.thread_generation.store(1, Ordering::Relaxed);
        task.mm.key.store(78, Ordering::Relaxed);
        let mut frame = TrapFrame {
            slot: 0,
            elr: 0x40004,
            ..TrapFrame::default()
        };
        frame.x[0] = VA + 4096;
        frame.x[1] = 4096;
        frame.x[8] = 215;
        let mut editor = ForkAnonymousEditor {
            arenas: &arenas,
            pool: carrick_mmu_core::aarch64::descriptor_txn::TableWindow {
                words: child.words.as_ptr().cast_mut(),
                physical_base: child.base,
                byte_len: child.words.len() * 8,
            },
        };
        assert_eq!(
            serve_delegated_anonymous(
                &mut frame,
                &carrick_el1_abi::Counters::default(),
                &task,
                SpaceAccess::source_free(&spaces),
                region.table(),
                &mut editor,
                None
            ),
            DelegatedAnonymous::Served
        );
        let grandchild = Tables::new(ROOT + 0x300000, 0, 0);
        let grand_supply = Tables::new(ROOT + 0x400000, 0, 0);
        let request = fork_request(
            &region,
            &spaces,
            receipt.child.mm(),
            79,
            &grandchild,
            &grand_supply,
        );
        let all = [&parent_tables, &child, &supply, &grandchild, &grand_supply];
        let words = ForkWords {
            arenas: &all,
            loads: core::cell::Cell::new(0),
        };
        // The child's own COW write completed in the guest and the carrier
        // has not settled it: its replacement leaf is not the carrier's yet.
        // A fork arming it would break the carrier's publication (#2890's
        // `guest MMU publication live descriptor mismatch`), so the fork is
        // contention until the settlement below.
        assert_eq!(
            portal
                .prepare_fork(
                    request,
                    ForkScratch::new(
                        request,
                        portal.fork_mapping_count(receipt.child.mm(), 0).unwrap()
                    )
                    .unwrap(),
                    &words,
                    &pool,
                    1
                )
                .err(),
            Some(MmError::CowUnsettled),
            "an unsettled parent COW completion refuses the fork as contention"
        );
        let mut transfer = portal
            .begin(
                receipt.child,
                GuestVa::new(VA),
                4,
                TransferIntent::UserRead,
                0,
            )
            .unwrap();
        let selected = selected(select(&portal, &transfer, &child));
        let mut fence = Some(
            portal
                .revalidate(&transfer, selected, &words, 0)
                .unwrap()
                .unwrap(),
        );
        assert!(
            matches!(
                portal.prepare_fork(
                    request,
                    ForkScratch::new(
                        request,
                        portal.fork_mapping_count(receipt.child.mm(), 0).unwrap()
                    )
                    .unwrap(),
                    &words,
                    &pool,
                    1
                ),
                Err(MmError::Busy)
            ),
            "the real copy fence refuses fork publication"
        );
        assert!(
            grandchild.words[1536..1538]
                .iter()
                .all(|word| word.load(Ordering::Acquire) == 0),
            "the fixture has structural tables, but no child user leaf is armed"
        );

        struct Journal<'a> {
            table: &'a carrick_el1::memory::reservations::SharedReservations,
            index: usize,
            mm: ReservationMm,
        }
        impl ReturnJournalAccess for Journal<'_> {
            type Error = carrick_el1_abi::Refusal;
            fn with_journal<R>(
                &self,
                step: impl FnOnce(&mut dyn ReturnJournal) -> Result<R, Self::Error>,
            ) -> Result<R, Self::Error> {
                step(&mut self.table.lock(self.index, self.mm)?)
            }
        }
        struct Returns<'a, W> {
            words: &'a W,
            root: u64,
            pool: &'a carrick_el1_abi::CowGrantPool,
            applied: usize,
        }
        impl<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>
            carrick_el1_abi::OwedReturnRetirement for Returns<'_, W>
        {
            type Prepared = Vec<RetiredTerminal>;
            type Error = ();
            fn prepare(
                &mut self,
                request: &ReturnSettlementRequest,
            ) -> Result<Vec<RetiredTerminal>, ()> {
                assert!(
                    !self.pool.has_completions_for(78),
                    "COW must settle before returns are staged"
                );
                let mut terminals = Vec::new();
                for owed in request.iter() {
                    carrick_el1::memory::owed_retired_terminals::<
                        carrick_mmu_core::owner_mmu::Aarch64Mmu,
                    >(
                        &|pa| self.words.load(pa).ok(),
                        self.root,
                        owed.range.start(),
                        owed.range.len(),
                        &mut |terminal| terminals.push(terminal),
                    )
                    .unwrap();
                }
                Ok(terminals)
            }
            fn apply(&mut self, terminals: Vec<RetiredTerminal>) {
                assert!(carrick_el1::memory::clear_retired_terminals(
                    &|pa, old, new| self.words.compare_exchange(pa, old, new).ok(),
                    &terminals
                ));
                self.applied += terminals.len();
            }
        }
        struct Drain<'a, W> {
            journal: Journal<'a>,
            returns: Returns<'a, W>,
            lock: &'a SettlementLock,
            replacement: u64,
            completions: usize,
        }
        impl<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords> ExclusionSettlement
            for Drain<'_, W>
        {
            type Error = ();
            type Returns = ();
            fn settle_cow_completions(
                &mut self,
                excluded: &carrick_sched_core::ExcludedEditor<'_>,
            ) -> Result<(), ()> {
                for completion in self.returns.pool.completions(excluded) {
                    assert_eq!(completion.new_ipa, self.replacement);
                    // The replacement still has its real retired descriptor:
                    // clearing it first would violate the COW publication postcondition.
                    let mut terminals = Vec::new();
                    carrick_el1::memory::owed_retired_terminals::<
                        carrick_mmu_core::owner_mmu::Aarch64Mmu,
                    >(
                        &|pa| self.returns.words.load(pa).ok(),
                        self.returns.root,
                        VA + 4096,
                        4096,
                        &mut |terminal| terminals.push(terminal),
                    )
                    .unwrap();
                    assert_eq!(terminals.len(), 1);
                    assert!(self.returns.pool.finish(excluded, &completion.grant));
                    self.completions += 1;
                }
                Ok(())
            }
            fn reclaim_retired_holders(
                &mut self,
                _: &carrick_sched_core::ExcludedEditor<'_>,
            ) -> Result<(), ()> {
                Ok(()) // This COW-ordering schedule has no retired fork holder.
            }
            fn settle_owed_returns(
                &mut self,
                excluded: &carrick_sched_core::ExcludedEditor<'_>,
                cow: &CowSettled<'_>,
            ) -> Result<(), ()> {
                let guard = self.lock.lock(excluded);
                let outcome = settle_ring_owned_returns(
                    excluded,
                    cow,
                    &guard,
                    false,
                    &self.journal,
                    &mut self.returns,
                )
                .unwrap();
                assert!(
                    matches!(outcome, carrick_el1_abi::SettlementOutcome::Settled(receipt)
                    if receipt.freed == 1)
                );
                Ok(())
            }
        }
        let access = SpaceAccess::source_free(&spaces);
        let index = spaces.find(78).unwrap();
        let exclusion = match access.try_exclude_editor(index, 78) {
            Ok(exclusion) => exclusion,
            Err(ExclusionRefusal::Busy) => {
                fence.take().unwrap().complete(&mut transfer).unwrap();
                access.try_exclude_editor(index, 78).unwrap()
            }
            Err(reason) => panic!("live holder exclusion: {reason:?}"),
        };
        let lock = SettlementLock::new();
        let mut drain = Drain {
            journal: Journal {
                table: region.table(),
                index: index.index(),
                mm: receipt.child.mm(),
            },
            returns: Returns {
                words: &words,
                root: child.base,
                pool: &pool,
                applied: 0,
            },
            lock: &lock,
            replacement: replacement_ipa,
            completions: 0,
        };
        settle_cow_then_returns(&mut drain, exclusion.proof()).unwrap();
        drop(exclusion);
        assert_eq!((drain.completions, drain.returns.applied), (1, 1));
        assert!(!pool.has_completions_for(78));
        if let Some(fence) = fence.take() {
            fence.complete(&mut transfer).unwrap();
        }
        // The intervening copy consumed a newer owner sequence. The old
        // fork attempt must remain unarmed; its owned syscall starts a fresh
        // internal transaction after the fence/settlement release.
        assert!(matches!(
            portal.prepare_fork(
                request,
                ForkScratch::new(
                    request,
                    portal.fork_mapping_count(receipt.child.mm(), 0).unwrap()
                )
                .unwrap(),
                &words,
                &pool,
                1
            ),
            Err(MmError::ParentChanged)
        ));
        assert_eq!(grandchild.words[1536].load(Ordering::Acquire), 0);
        let mut request = request;
        {
            let mut root = region
                .table()
                .lock_el1_resolved(index.index(), receipt.child.mm(), &view, 1)
                .unwrap();
            request.operation.sequence = root.next_transfer_sequence().unwrap();
            request.parent_generation = root.generation();
        }
        let plan = portal
            .prepare_fork(
                request,
                ForkScratch::new(
                    request,
                    portal.fork_mapping_count(receipt.child.mm(), 0).unwrap(),
                )
                .unwrap(),
                &words,
                &pool,
                1,
            )
            .unwrap();
        portal
            .publish_fork(plan, &words, 1)
            .unwrap()
            .commit(&portal, 1)
            .unwrap();
        assert_eq!(fork_translate(&words, grandchild.base, VA), replacement_ipa);
        assert_eq!(
            grandchild.words[1537].load(Ordering::Acquire),
            0,
            "the retired replacement page must not arm in the grandchild"
        );
    }
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(fork_translate(&words, ROOT, VA), IPA);
    assert_eq!(fork_translate(&words, child.base, VA), replacement_ipa);
    assert_eq!(&replacement.borrow()[..4], b"fork");
}

/// The production anonymous editors over fixture table arenas: stage-1
/// probe, permission and retirement steps of the real descriptor code.
pub(crate) mod anonymous_editor {
    use super::Tables;
    use carrick_el1::memory::{
        AnonymousBackingProbe, AnonymousPermissionEditor, AnonymousRetirementEditor, Stage1Backing,
        classify_stage1_range,
    };
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_mmu_core::aarch64::{
        GuestPermissionEdit, GuestPermissionEditError, GuestRetirementError,
        protect_existing_el1_private_pages, retire_existing_el1_private_pages,
    };
    use core::sync::atomic::Ordering;

    pub(crate) struct ForkAnonymousEditor<'a> {
        pub(crate) arenas: &'a [&'a Tables],
        pub(crate) pool: TableWindow,
    }
    impl ForkAnonymousEditor<'_> {
        const TTBR_BADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
        fn table_for(&self, ttbr0: u64) -> Option<&Tables> {
            let root = ttbr0 & Self::TTBR_BADDR_MASK;
            self.arenas.iter().copied().find(|table| table.base == root)
        }
    }
    impl AnonymousBackingProbe for ForkAnonymousEditor<'_> {
        fn backing(
            &mut self,
            ttbr0: carrick_guest_arch::AddressSpaceRegister,
            va: carrick_guest_arch::UserVa,
            len: carrick_guest_arch::GuestLen,
        ) -> Stage1Backing {
            let root = ttbr0.raw() & Self::TTBR_BADDR_MASK;
            let read = |pa: u64| {
                self.arenas.iter().find_map(|table| {
                    pa.checked_sub(table.base)
                        .filter(|offset| offset.is_multiple_of(8))
                        .and_then(|offset| table.words.get(offset as usize / 8))
                        .map(|word| word.load(Ordering::Acquire))
                })
            };
            classify_stage1_range(&read, root, va.raw(), len.raw())
        }
        fn stock_span(
            &mut self,
            _mm_key: carrick_el1_abi::ReservationMm,
            _va: carrick_guest_arch::UserVa,
        ) -> Option<carrick_guest_arch::UserRange> {
            None
        }
    }
    impl AnonymousPermissionEditor for ForkAnonymousEditor<'_> {
        fn protect_and_invalidate(
            &mut self,
            ttbr0: carrick_guest_arch::AddressSpaceRegister,
            edit: GuestPermissionEdit,
        ) -> Result<(), GuestPermissionEditError> {
            let root = ttbr0.raw() & Self::TTBR_BADDR_MASK;
            let table = self
                .table_for(ttbr0.raw())
                .ok_or(GuestPermissionEditError::TableOutsidePrimary)?;
            unsafe {
                protect_existing_el1_private_pages(
                    table.words.as_ptr().cast_mut(),
                    root,
                    table.words.len() * 8,
                    Some(self.pool),
                    edit,
                )?;
            }
            Ok(())
        }
    }
    impl AnonymousRetirementEditor for ForkAnonymousEditor<'_> {
        fn retire_and_invalidate(
            &mut self,
            _mm: carrick_el1_abi::ReservationMm,
            ttbr0: carrick_guest_arch::AddressSpaceRegister,
            address: carrick_guest_arch::UserVa,
            len: carrick_guest_arch::GuestLen,
        ) -> Result<(), GuestRetirementError> {
            let root = ttbr0.raw() & Self::TTBR_BADDR_MASK;
            let table = self
                .table_for(ttbr0.raw())
                .ok_or(GuestRetirementError::TableOutsidePrimary)?;
            unsafe {
                retire_existing_el1_private_pages(
                    table.words.as_ptr().cast_mut(),
                    root,
                    table.words.len() * 8,
                    Some(self.pool),
                    address.raw(),
                    len.raw(),
                )?;
            }
            Ok(())
        }
    }
}
use anonymous_editor::ForkAnonymousEditor;

// #1846 slice C: a native child's anonymous syscall must retain its own
// execution lane while another participant holds the reservation root.
// The production delegate currently counts this as a forward.
#[test]
fn anonymous_munmap_root_busy_requests_wait_without_counted_forward() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1_abi::{AnonymousLeave, Counters, CurrentTask, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_sched_core::spaces::notification::SpaceAccess;

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let held = portal.root(mm, 1).unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    let arenas = [&tables];
    let task = CurrentTask::new();
    task.execution.task.store(101, Ordering::Relaxed);
    task.mm.thread_generation.store(1, Ordering::Relaxed);
    task.mm.key.store(mm.raw(), Ordering::Relaxed);
    let mut frame = TrapFrame {
        slot: 0,
        elr: 0x40004,
        ..TrapFrame::default()
    };
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.x[8] = 215;
    let counters = Counters::default();
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let route = serve_delegated_anonymous(
        &mut frame,
        &counters,
        &task,
        SpaceAccess::source_free(&spaces),
        region.table(),
        &mut editor,
        None,
    );
    assert_ne!(route, DelegatedAnonymous::Forward, "Busy must ask to park");
    assert_eq!(
        counters.anonymous_leaves[AnonymousLeave::RootBusy as usize].load(Ordering::Relaxed),
        0
    );
    drop(held);
}

#[test]
fn anonymous_munmap_editor_busy_requests_wait_without_counted_forward() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1_abi::{AnonymousLeave, Counters, CurrentTask, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_sched_core::spaces::notification::SpaceAccess;

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let held = spaces
        .try_begin_edit(
            spaces.find(mm.raw()).unwrap(),
            mm.raw(),
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    let arenas = [&tables];
    let task = CurrentTask::new();
    task.execution.task.store(101, Ordering::Relaxed);
    task.mm.thread_generation.store(1, Ordering::Relaxed);
    task.mm.key.store(mm.raw(), Ordering::Relaxed);
    let mut frame = TrapFrame {
        slot: 0,
        elr: 0x40004,
        ..TrapFrame::default()
    };
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.x[8] = 215;
    let counters = Counters::default();
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let route = serve_delegated_anonymous(
        &mut frame,
        &counters,
        &task,
        SpaceAccess::source_free(&spaces),
        region.table(),
        &mut editor,
        None,
    );
    assert_ne!(route, DelegatedAnonymous::Forward, "Busy must ask to park");
    assert_eq!(
        counters.anonymous_leaves[AnonymousLeave::EditorBusy as usize].load(Ordering::Relaxed),
        0
    );
    drop(held);
}

#[test]
fn anonymous_munmap_busy_parks_once_then_completes_or_cancels() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served, ThreadCpu};
    use carrick_el1_abi::{AnonymousLeave, Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;

    for cause in [
        SpaceWaitCause::Reservations,
        SpaceWaitCause::Editor,
        SpaceWaitCause::PreparedOverlap,
        // A host pause of the MM (#2749): its raised gate is contention too.
        SpaceWaitCause::Gate,
    ] {
        let region = Region::new();
        let zone = region.zone();
        let mm = admit_notified(&region, 77, ROOT, 2, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
            .with_zone(zone)
            .unwrap();
        let slot = SlotId::from_index(0).unwrap();
        zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
        zone.publish_slot(
            slot,
            mm.raw(),
            None,
            0,
            &carrick_sched_core::OwedPasses::new(),
        );
        assert!(
            zone.occupancy
                .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, mm.raw())
        );
        zone.enter_guest(slot);
        let task = CurrentTask::new();
        task.set(
            El1TaskId::from_linux_tid(101),
            carrick_el1_abi::SnapshotGeneration::from_raw(1),
            5,
        );
        task.mm.key.store(mm.raw(), Ordering::Release);
        task.mm.thread_generation.store(1101, Ordering::Release);
        task.linux.mark_pending_host_work();
        let counters = Counters::default();
        let tables = Tables::new(ROOT, IPA, 0);
        let maintenance = CallerInvalidatesAsid;
        let prepared = (cause == SpaceWaitCause::PreparedOverlap).then(|| {
            let nz = |value| NonZeroU64::new(value).unwrap();
            let published = execute_descriptor_op(
                &tables.live(&maintenance),
                SubstrateGpa(ROOT),
                DescriptorOp::Prepare {
                    publication: GuestLeafPublication {
                        va: VA,
                        ipa: IPA,
                        len: 4096,
                        writable: true,
                        executable: false,
                    },
                    resident: PageSpan::new(VA, 4096),
                    backing: BackingIdentity {
                        frame_id: nz(1),
                        mapping_id: nz(2),
                        owner_generation: nz(3),
                        inventory_revision: nz(4),
                    },
                },
                &TableGrants::NONE,
                &mut InlineJournal::new(),
            );
            assert!(
                matches!(published, DescriptorOutcome::Applied(_)),
                "{published:?}"
            );
            let transfer = portal
                .begin(
                    portal.admitted_handle(mm, 0).unwrap(),
                    GuestVa::new(VA),
                    4096,
                    TransferIntent::UserWrite,
                    0,
                )
                .unwrap();
            let request = selected(select(&portal, &transfer, &tables))
                .request(TransferIntent::UserWrite, retained())
                .unwrap();
            let permit = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
                .unwrap()
                .unwrap();
            (permit, request)
        });
        let arenas = [&tables];
        let mut editor = ForkAnonymousEditor {
            arenas: &arenas,
            pool: TableWindow {
                words: tables.words.as_ptr().cast_mut(),
                physical_base: tables.base,
                byte_len: tables.words.len() * 8,
            },
        };
        let mut frame = TrapFrame {
            slot: 0,
            elr: 0x1004,
            ..TrapFrame::default()
        };
        frame.x[0] = VA;
        frame.x[1] = 4096;
        frame.x[8] = 215;
        let access = carrick_el1::substrate::sched::object_wait::space_access(zone, slot);
        let held_root =
            (cause == SpaceWaitCause::Reservations).then(|| portal.root(mm, 1).unwrap());
        let held_editor = (cause == SpaceWaitCause::Editor).then(|| {
            access
                .try_begin_edit(
                    zone.spaces.find(mm.raw()).unwrap(),
                    mm.raw(),
                    carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                )
                .unwrap()
        });
        let held_gate = (cause == SpaceWaitCause::Gate).then(|| {
            access
                .try_exclude_editor(zone.spaces.find(mm.raw()).unwrap(), mm.raw())
                .unwrap()
        });
        assert_eq!(
            serve_delegated_anonymous(
                &mut frame,
                &counters,
                &task,
                access,
                region.table(),
                &mut editor,
                None
            ),
            DelegatedAnonymous::Contended(cause),
            "leaves={:?}",
            counters
                .anonymous_leaves
                .each_ref()
                .map(|counter| counter.load(Ordering::Relaxed)),
        );
        let mut cpu = FakeCpu::default();
        let mut sched = Sched {
            handoff: None,
            zone,
            slot,
            task: &task,
            cpu: &mut cpu,
            user: &HardwareUserWord,
            counters: &counters,
        };
        assert!(matches!(
            park_anonymous_edit(
                &mut sched,
                &mut frame,
                region.table(),
                cause,
                carrick_core_abi::service::ServiceOrigin::Initial
            ),
            Some(Served::Idle),
        ));
        assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 1);
        let source = zone
            .space_entry(NonZeroU64::new(mm.raw()).unwrap())
            .unwrap()
            .live_notifications()
            .unwrap();
        let key = source.key(cause);
        assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
        drop(held_root);
        drop(held_editor);
        drop(held_gate);
        if let Some((permit, request)) = prepared {
            portal.cancel_prepared(permit, request, 0).unwrap();
        }
        assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
        let switched = zone
            .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
            .unwrap();
        // SAFETY: switch_in_full assigned this exact record to the execution slot.
        let context = unsafe { zone.record(switched.record()).ctx_mut() };
        assert_eq!(context.native.pc, 0x1000);
        sched.cpu.load(&mut frame, context);
        assert_eq!(
            serve_delegated_anonymous(
                &mut frame,
                &counters,
                &task,
                access,
                region.table(),
                &mut editor,
                None
            ),
            DelegatedAnonymous::Served,
            "cause={cause:?}, leaves={:?}",
            counters
                .anonymous_leaves
                .each_ref()
                .map(|counter| counter.load(Ordering::Relaxed)),
        );
        for leave in [
            AnonymousLeave::RootBusy,
            AnonymousLeave::EditorBusy,
            AnonymousLeave::NoGrant,
        ] {
            assert_eq!(
                counters.anonymous_leaves[leave as usize].load(Ordering::Relaxed),
                0
            );
        }
        assert_eq!(counters.forwarded[215].load(Ordering::Relaxed), 0);
    }
}

/// Host-heap metadata extents for the bank provisioning witnesses; it
/// frees what the table didn't publish, and the rest when dropped (declare
/// it before the region).
#[derive(Default)]
struct HostBankAllocator(std::sync::Mutex<Vec<(usize, core::alloc::Layout)>>);
unsafe impl carrick_core::mm::reservation::ReservationMetadataAllocator for HostBankAllocator {
    fn allocate_with_extent(
        &self,
        layout: core::alloc::Layout,
    ) -> Result<(*mut u8, carrick_core_abi::ExtentGrantReceipt), carrick_core_abi::MetadataMiss>
    {
        // SAFETY: the allocation is retained in self until after the table drops.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(carrick_core_abi::MetadataMiss::Exhausted);
        }
        self.0.lock().unwrap().push((ptr as usize, layout));
        Ok((
            ptr,
            carrick_core_abi::ExtentGrantReceipt {
                base_va: ptr as u64,
                size: layout.size(),
                token: ptr as u64,
            },
        ))
    }
    fn deallocate(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        let mut allocations = self.0.lock().unwrap();
        if let Some(index) = allocations
            .iter()
            .position(|(candidate, _)| *candidate == ptr as usize)
        {
            allocations.swap_remove(index);
        }
        // SAFETY: the reservation owner returned this exact allocation.
        unsafe { std::alloc::dealloc(ptr, layout) };
    }
}
impl Drop for HostBankAllocator {
    fn drop(&mut self) {
        for (ptr, layout) in self.0.get_mut().unwrap().drain(..) {
            // SAFETY: the region and reservation table were declared after
            // this allocator and have already dropped their references.
            unsafe { std::alloc::dealloc(ptr as *mut u8, layout) };
        }
    }
}

#[test]
fn anonymous_contention_then_metadata_provisions_without_park_serial_host() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served};
    use carrick_el1_abi::{Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_sched_core::spaces::notification::SpaceWaitCause;

    let metadata = HostBankAllocator::default();
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap();
    let slot = SlotId::from_index(0).unwrap();
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        mm.raw(),
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(
        zone.occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, mm.raw())
    );
    zone.enter_guest(slot);
    let task = CurrentTask::new();
    task.set(
        El1TaskId::from_linux_tid(101),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    task.mm.key.store(mm.raw(), Ordering::Release);
    task.mm.thread_generation.store(1101, Ordering::Release);
    let counters = Counters::default();
    let tables = Tables::new(ROOT, IPA, 0);
    let arenas = [&tables];
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let mut frame = TrapFrame {
        slot: 0,
        elr: 0x1004,
        ..TrapFrame::default()
    };
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.x[8] = 215;
    let access = carrick_el1::substrate::sched::object_wait::space_access(zone, slot);
    let held = portal.root(mm, 1).unwrap();
    assert_eq!(
        serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            access,
            region.table(),
            &mut editor,
            None,
        ),
        DelegatedAnonymous::Contended(SpaceWaitCause::Reservations)
    );
    drop(held);
    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
    let generation = region.table().storage_generation();
    let mut cpu = FakeCpu::default();
    let mut sched = Sched {
        handoff: None,
        zone,
        slot,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: &counters,
    };
    assert_eq!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Reservations,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            None,
        ),
        Some(Served::Returned { switched: false })
    );
    assert_eq!(frame.elr, 0x1000);
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 0);
    assert_eq!(region.table().storage_generation(), generation + 1);
    // Returned is the ARM scheduler's owned completion: execution resumes at
    // the original SVC, after the bank publication and without a handback.
    // The executing x86 binding below also proves the replayed syscall result.
}

/// #3259, on the ARM park venue: a delegated anonymous call whose metadata
/// provisioning meets another supplier's held bank window parks on its
/// space's `Metadata` release, never forwards or refuses. The window's real
/// close (through the zone's release venue) wakes it; its replay provisions
/// the bank it needed and is served: Busy once, then success.
#[test]
fn anonymous_edit_parks_on_a_held_bank_window_until_its_close_serial_host() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served, ThreadCpu};
    use carrick_el1_abi::{AnonymousLeave, Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_sched_core::spaces::notification::SpaceWaitCause;

    let metadata = HostBankAllocator::default();
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 2, 0);
    let slot = SlotId::from_index(0).unwrap();
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        mm.raw(),
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(
        zone.occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, mm.raw())
    );
    zone.enter_guest(slot);
    let task = CurrentTask::new();
    task.set(
        El1TaskId::from_linux_tid(101),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    task.mm.key.store(mm.raw(), Ordering::Release);
    task.mm.thread_generation.store(1101, Ordering::Release);
    task.linux.mark_pending_host_work();
    let counters = Counters::default();
    let tables = Tables::new(ROOT, IPA, 0);
    let arenas = [&tables];
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let mut frame = TrapFrame {
        slot: 0,
        elr: 0x1004,
        ..TrapFrame::default()
    };
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.x[8] = 215;
    let access = carrick_el1::substrate::sched::object_wait::space_access(zone, slot);
    let leaves = |counters: &Counters| {
        counters
            .anonymous_leaves
            .each_ref()
            .map(|counter| counter.load(Ordering::Relaxed))
    };
    let source = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap();
    let key = source.key(SpaceWaitCause::Metadata);
    // Another supplier holds the bank window; its close publishes through
    // the zone's own release venue, as every production supplier's does.
    let waiters = access.venue();
    let window = region
        .table()
        .open_bank_window_for_test(&waiters)
        .expect("the peer supplier opens the bank window");
    let generation = region.table().storage_generation();

    // The serving call needs a bank: not now, on the window's release.
    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
    assert_eq!(
        serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            access,
            region.table(),
            &mut editor,
            None,
        ),
        DelegatedAnonymous::Contended(SpaceWaitCause::Metadata),
        "a held bank window is not now, leaves={:?}",
        leaves(&counters),
    );
    let mut cpu = FakeCpu::default();
    let mut sched = Sched {
        handoff: None,
        zone,
        slot,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: &counters,
    };
    // The venue's reprobe meets the same window and parks on Metadata,
    // observed before it tried.
    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
    assert!(matches!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Metadata,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            None,
        ),
        Some(Served::Idle),
    ));
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 1);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
    assert_eq!(region.table().storage_generation(), generation);

    // The window's close is the wake.
    drop(window);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    let switched = zone
        .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    // SAFETY: switch_in_full assigned this exact record to the execution slot.
    let context = unsafe { zone.record(switched.record()).ctx_mut() };
    assert_eq!(context.native.pc, 0x1000);
    sched.cpu.load(&mut frame, context);

    // The resumed replay provisions the bank it needed, and is served.
    assert!(carrick_core::mm::reservation::inject_metadata_required_once());
    assert_eq!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Metadata,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            None,
        ),
        Some(Served::Returned { switched: false })
    );
    assert_eq!(region.table().storage_generation(), generation + 1);
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 1);
    // Returned resumes the original SVC with the bank published. The
    // replayed call's service after publication is witnessed on the neutral
    // entry (`two_isa_held_bank_window_parks_the_call_on_metadata`): on a host
    // build, a notified root lock reaches banks through a resolved view, not
    // by identity as the image does, so it can't relock here.
    assert_eq!(frame.elr, 0x1000);
    assert_eq!(
        leaves(&counters).iter().sum::<u64>(),
        0,
        "nothing left the ring"
    );
    assert_eq!(
        counters.anonymous_leaves[AnonymousLeave::RootUnavailableMetadataRequired as usize]
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(counters.forwarded[215].load(Ordering::Relaxed), 0);
}

/// #3260, on the ARM park venue: a conflicting anonymous `mmap` over an
/// owed return, while a peer's settlement doorbell holds the MM's claim,
/// parks on `Reservations` with one reprobe that publishes nothing. Main's
/// reprobe classified the claim under the root, and the root's drop
/// published the `Reservations` release the coordinator had observed, so
/// the park saw `Changed` and the call reprobed until the settlement ended.
/// A release that does not end the settlement wakes it, and its reprobe
/// through the venue parks it again, publishing nothing. The peer's doorbell
/// through `service_settlement_doorbell`, whose epilogue releases the claim
/// and then publishes (a test service, as both hosts' epilogues do), wakes
/// it, and its replay is served.
#[test]
fn anonymous_edit_parks_once_on_a_held_settlement_claim_serial_host() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served, ThreadCpu};
    use carrick_el1_abi::{Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        TableWindow, execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;

    const MUNMAP: u64 = 215;
    const MMAP: u64 = 222;
    let metadata = HostBankAllocator::default();
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let slot = SlotId::from_index(0).unwrap();
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        mm.raw(),
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(
        zone.occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, mm.raw())
    );
    zone.enter_guest(slot);
    let task = CurrentTask::new();
    task.set(
        El1TaskId::from_linux_tid(101),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    task.mm.key.store(mm.raw(), Ordering::Release);
    task.mm.thread_generation.store(1101, Ordering::Release);
    task.linux.mark_pending_host_work();
    let counters = Counters::default();
    let tables = Tables::new(ROOT, IPA, 0);
    let nz = |v| NonZeroU64::new(v).unwrap();
    // Two resident EL1-private pages at VA: the munmap below retires them
    // in ring, which owes their return.
    let prepared = execute_descriptor_op(
        &tables.live(&CallerInvalidatesAsid),
        SubstrateGpa(ROOT),
        DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: 8192,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 8192),
            backing: BackingIdentity {
                frame_id: nz(1),
                mapping_id: nz(2),
                owner_generation: nz(3),
                inventory_revision: nz(4),
            },
        },
        &TableGrants::NONE,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(prepared, DescriptorOutcome::Applied(_)),
        "{prepared:?}"
    );
    let arenas = [&tables];
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let access = carrick_el1::substrate::sched::object_wait::space_access(zone, slot);
    let call = |nr: u64, args: [u64; 6]| {
        let mut frame = TrapFrame {
            slot: 0,
            elr: 0x1004,
            ..TrapFrame::default()
        };
        frame.x[..6].copy_from_slice(&args);
        frame.x[8] = nr;
        frame
    };
    let index = zone.spaces.find(mm.raw()).unwrap();
    // The root through the zone's release venue, as every notified holder
    // locks it; these guards drop before the call observes anything.
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap();
    let owed = || {
        let root = portal.root(mm, 1).unwrap();
        let mut rows = Vec::new();
        root.observe_deferred_returns(&mut |row| rows.push(row.range));
        rows
    };
    let mut munmap = call(MUNMAP, [VA, 8192, 0, 0, 0, 0]);
    assert_eq!(
        serve_delegated_anonymous(
            &mut munmap,
            &counters,
            &task,
            access,
            region.table(),
            &mut editor,
            None,
        ),
        DelegatedAnonymous::Served
    );
    assert_eq!(owed(), [ReservationRange::new(VA, VA + 8192).unwrap()]);
    // A peer's doorbell claims the MM's settlement and is out at its
    // carrier: the claim is held, the root is free.
    let claim = portal
        .root(mm, 1)
        .unwrap()
        .claim_return_settlement(1)
        .expect("the peer claims the settlement");
    // MAP_FIXED anonymous over the owed range needs that return settled:
    // the venue drives a settlement, which the peer already has in flight.
    let mut frame = call(MMAP, [VA, 4096, 3, 0x32, u64::MAX, 0]);
    assert!(matches!(
        serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            access,
            region.table(),
            &mut editor,
            None,
        ),
        DelegatedAnonymous::Settle(_)
    ));
    let ring = |_: &mut carrick_el1_abi::ReturnSettlementDoorbell| {
        panic!("a held claim rings no second doorbell");
    };
    let source = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap();
    let key = source.key(SpaceWaitCause::Reservations);
    // The production probes, as both venues call them (the doorbell's on
    // the first lap, the reprobe's after): each answers the settlement and
    // publishes nothing, so the park's observation holds.
    let observed = source.observe(SpaceWaitCause::Reservations);
    assert_eq!(
        carrick_el1::memory::drive_return_settlement(&task, access, region.table(), 0, ring),
        carrick_el1::memory::SettlementProbe::Park(SpaceWaitCause::Reservations)
    );
    assert_eq!(
        source.observe(SpaceWaitCause::Reservations),
        observed,
        "the doorbell's probe published the Reservations release it parks on: a self-funded rerun"
    );
    assert_eq!(
        carrick_el1::memory::probe_parked_anonymous_edit(
            &frame,
            &task,
            access,
            region.table(),
            index,
            mm,
            0,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
        ),
        Some(Some(SpaceWaitCause::Reservations))
    );
    assert_eq!(
        source.observe(SpaceWaitCause::Reservations),
        observed,
        "the reprobe published the Reservations release it parks on: a self-funded rerun"
    );
    // The venue, settlement first, parks it after one probe.
    let mut cpu = FakeCpu::default();
    let mut sched = Sched {
        handoff: None,
        zone,
        slot,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: &counters,
    };
    assert!(matches!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Reservations,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            Some(&ring),
        ),
        Some(Served::Idle),
    ));
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 1);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
    assert_eq!(
        source.observe(SpaceWaitCause::Reservations),
        observed,
        "the park's probe moved the release it cites"
    );

    // A release that does not end the settlement: a sibling takes and drops
    // the root through the zone's release venue, which publishes
    // `Reservations` and wakes the parked call while the claim is held.
    drop(portal.root(mm, 1).unwrap());
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    let observed = source.observe(SpaceWaitCause::Reservations);
    let switched = zone
        .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    // SAFETY: switch_in_full assigned this exact record to the execution slot.
    let context = unsafe { zone.record(switched.record()).ctx_mut() };
    assert_eq!(context.native.pc, 0x1000);
    sched.cpu.load(&mut frame, context);
    // The woken call's reprobe, through the venue with no doorbell: the
    // claim is still held, so it parks again, and its probe publishes
    // nothing, so the park holds.
    assert!(matches!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Reservations,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            None,
        ),
        Some(Served::Idle),
    ));
    assert_eq!(
        source.observe(SpaceWaitCause::Reservations),
        observed,
        "the woken call's reprobe published the Reservations release it parks on"
    );
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 2);
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);

    // The peer's doorbell, through the carrier's one doorbell entry: its
    // epilogue releases the exact claim, then publishes `Reservations`
    // through the zone's release venue, as both hosts' epilogues do. That is
    // the wake.
    struct PeerDoorbell<'a> {
        table: &'a carrick_el1::memory::reservations::SharedReservations,
        publish: &'a dyn Fn(),
        released: usize,
    }
    impl carrick_hal::return_settlement::SettlementDoorbellService for PeerDoorbell<'_> {
        type Error = ();
        fn settle_own(
            &mut self,
            _: carrick_core_abi::ReservationMm,
        ) -> Result<carrick_core_abi::SettlementDoorbellReply, ()> {
            // What the carrier settles is not this witness's subject.
            Ok(carrick_core_abi::SettlementDoorbellReply::Stale)
        }
        fn drain_table(
            &mut self,
            _: carrick_core_abi::ReservationMm,
            _: carrick_hal::return_settlement::OwnSettled,
        ) -> Result<carrick_core_abi::SettlementDoorbellAnswer, ()> {
            unreachable!("a stale MM never drains the shared table")
        }
        fn release(
            &mut self,
            _: carrick_core_abi::ReservationMm,
            claim: carrick_core_abi::SettlementClaim,
        ) -> Result<(), ()> {
            if self.table.release_return_settlement(claim) {
                self.released += 1;
                (self.publish)();
            }
            Ok(())
        }
    }
    let publish = || {
        access
            .venue()
            .unwrap()
            .publish(source.reserve(SpaceWaitCause::Reservations));
    };
    let mut doorbell = PeerDoorbell {
        table: region.table(),
        publish: &publish,
        released: 0,
    };
    assert_eq!(
        carrick_hal::return_settlement::service_settlement_doorbell(&mut doorbell, mm, claim, true,),
        Ok(carrick_core_abi::SettlementDoorbellReply::Stale.into())
    );
    assert_eq!(doorbell.released, 1);
    assert!(!region.table().return_settlement_claimed_at(index.index()));
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    let switched = zone
        .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    // SAFETY: switch_in_full assigned this exact record to the execution slot.
    let context = unsafe { zone.record(switched.record()).ctx_mut() };
    assert_eq!(context.native.pc, 0x1000);
    sched.cpu.load(&mut frame, context);
    // The replay's reprobe finds no settlement in flight and reruns the
    // call, which drives the settlement itself.
    assert_eq!(
        edit_wait::park_anonymous_edit_with_allocator(
            &mut sched,
            &mut frame,
            region.table(),
            SpaceWaitCause::Reservations,
            carrick_core_abi::service::ServiceOrigin::Initial,
            &metadata,
            None,
        ),
        Some(Served::Returned { switched: false })
    );
    assert_eq!(frame.elr, 0x1000);
    assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 2);
}

#[test]
fn owner_fork_guest_prot_none_mprotect_serves_parent_and_child_and_cow_isolates_writes() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1_abi::{Counters, CowDecline, CurrentTask, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, LiveDescriptorWords,
        PageSpan, TableGrants, TableWindow, execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{
        GuestLeafPublication, LeafAccess, SubstrateGpa, terminal_descriptor_is_fork_cow,
        terminal_descriptor_permits_el0, terminal_descriptor_permits_host_buffer,
    };
    use carrick_sched_core::spaces::notification::SpaceAccess;

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 0);
    let child = Tables::new(ROOT + 0x10_0000, 0, 0);
    let supply = Tables::new(ROOT + 0x20_0000, 0, 0);
    let nz = |v| NonZeroU64::new(v).unwrap();

    // Publish two resident EL1-private RW pages at VA before the guest calls mprotect.
    let prepared = execute_descriptor_op(
        &parent_tables.live(&CallerInvalidatesAsid),
        SubstrateGpa(ROOT),
        DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: 8192,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 8192),
            backing: BackingIdentity {
                frame_id: nz(1),
                mapping_id: nz(2),
                owner_generation: nz(3),
                inventory_revision: nz(4),
            },
        },
        &TableGrants::NONE,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(prepared, DescriptorOutcome::Applied(_)),
        "{prepared:?}"
    );

    let copy_base = carrick_el1_abi::EL1_COW_COPY_BASE;
    let indices = carrick_mmu_core::aarch64::indices(copy_base);
    parent_tables.words[512 + indices[1]].store((ROOT + 0x4000) | 3, Ordering::Release);
    parent_tables.words[2048 + indices[2]].store((ROOT + 0x5000) | 3, Ordering::Release);
    for page in 0..2 {
        parent_tables.words[2560 + indices[3] + page]
            .store(copy_base + page as u64 * 4096, Ordering::Release);
    }

    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let fork_leaf = |root: u64, va: u64| -> u64 {
        let mut table = root;
        for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
            let descriptor = words.load(table + ((va >> shift) & 511) * 8).unwrap();
            if level == 3 || descriptor & 3 != 3 {
                return descriptor;
            }
            table = descriptor & 0x0000_ffff_ffff_f000;
        }
        unreachable!()
    };
    let counters = Box::new(Counters::default());
    let guest_mprotect = |mm_key: u64, va: u64, len: u64, prot: u64| {
        let task = CurrentTask::new();
        task.execution.task.store(mm_key + 100, Ordering::Relaxed);
        task.mm.thread_generation.store(1, Ordering::Relaxed);
        task.mm.key.store(mm_key, Ordering::Relaxed);
        let mut frame = TrapFrame {
            slot: 0,
            elr: 0x40004,
            ..TrapFrame::default()
        };
        frame.x[0] = va;
        frame.x[1] = len;
        frame.x[2] = prot;
        frame.x[8] = 226;
        let mut editor = ForkAnonymousEditor {
            arenas: &arenas,
            pool: TableWindow {
                words: supply.words.as_ptr().cast_mut(),
                physical_base: supply.base,
                byte_len: supply.words.len() * 8,
            },
        };
        let route = serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            SpaceAccess::source_free(&spaces),
            region.table(),
            &mut editor,
            None,
        );
        (route, frame.x[0] as i64)
    };

    // Apply PROT_NONE through the guest path (nr 226) before fork, leaving a valid AP_PRIV_RO leaf.
    assert_eq!(
        guest_mprotect(77, VA, 8192, 0),
        (DelegatedAnonymous::Served, 0)
    );
    for page in 0..2 {
        let leaf = fork_leaf(ROOT, VA + page * 4096);
        assert_ne!(leaf & 1, 0, "guest PROT_NONE keeps resident leaf valid");
        assert!(!terminal_descriptor_permits_el0(leaf, LeafAccess::Read));
        assert!(!terminal_descriptor_permits_host_buffer(
            leaf,
            LeafAccess::Read
        ));
    }

    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    let receipt = portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    spaces.open(spaces.find(78).unwrap());
    for root in [ROOT, child.base] {
        for page in 0..2 {
            let leaf = fork_leaf(root, VA + page * 4096);
            assert!(terminal_descriptor_is_fork_cow(leaf));
            assert!(!terminal_descriptor_permits_el0(leaf, LeafAccess::Read));
            assert!(!terminal_descriptor_permits_el0(leaf, LeafAccess::Write));
        }
    }

    // Child mprotect(PROT_READ), then widen to PROT_READ|PROT_WRITE and narrow page 1 back to PROT_READ.
    assert_eq!(
        guest_mprotect(78, VA, 8192, 1),
        (DelegatedAnonymous::Served, 0)
    );
    for page in 0..2 {
        let leaf = fork_leaf(child.base, VA + page * 4096);
        assert!(terminal_descriptor_is_fork_cow(leaf));
        assert!(terminal_descriptor_permits_el0(leaf, LeafAccess::Read));
        assert!(!terminal_descriptor_permits_el0(leaf, LeafAccess::Write));
        assert!(
            !terminal_descriptor_permits_el0(fork_leaf(ROOT, VA + page * 4096), LeafAccess::Read),
            "child mprotect must not alter parent descriptors"
        );
    }
    assert_eq!(
        guest_mprotect(78, VA, 8192, 3),
        (DelegatedAnonymous::Served, 0)
    );
    assert_eq!(
        guest_mprotect(78, VA + 4096, 4096, 1),
        (DelegatedAnonymous::Served, 0)
    );
    for page in 0..2 {
        let leaf = fork_leaf(child.base, VA + page * 4096);
        assert!(terminal_descriptor_is_fork_cow(leaf));
        assert!(
            !terminal_descriptor_permits_el0(leaf, LeafAccess::Write),
            "COW leaf must never grant EL0 write before COW copy"
        );
    }

    // Parent also mprotects its COW-armed copy (widen to RW, narrow page 1 to PROT_NONE).
    assert_eq!(
        guest_mprotect(77, VA, 8192, 3),
        (DelegatedAnonymous::Served, 0)
    );
    assert_eq!(
        guest_mprotect(77, VA + 4096, 4096, 0),
        (DelegatedAnonymous::Served, 0)
    );
    assert!(terminal_descriptor_is_fork_cow(fork_leaf(ROOT, VA)));
    assert!(!terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA),
        LeafAccess::Write
    ));
    assert!(!terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA + 4096),
        LeafAccess::Read
    ));

    let original = [0x5a_u8; 8192];
    let child_replacement = core::cell::RefCell::new([0_u8; 16384]);
    let parent_replacement = core::cell::RefCell::new([0_u8; 16384]);
    let pool = carrick_el1_abi::CowGrantPool::new();
    let child_ipa = IPA + 0x10_0000;
    let parent_ipa = IPA + 0x20_0000;
    pool.publish(
        78,
        child_ipa,
        BackingIdentity {
            frame_id: nz(11),
            mapping_id: nz(12),
            owner_generation: nz(13),
            inventory_revision: nz(14),
        },
    )
    .unwrap();
    pool.publish(
        77,
        parent_ipa,
        BackingIdentity {
            frame_id: nz(21),
            mapping_id: nz(22),
            owner_generation: nz(23),
            inventory_revision: nz(24),
        },
    )
    .unwrap();
    let residency = residency();

    // Child write to narrowed RO page 1 declines COW; write to widened RW page 0 COW-copies.
    {
        let _editor = spaces
            .try_begin_edit(
                spaces.find(78).unwrap(),
                78,
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap();
        let child_venue = carrick_el1::cow::GuestCowVenue {
            words: &words,
            root: SubstrateGpa(child.base),
            pool: &pool,
            residency: &residency,
            copy_window: carrick_el1::cow::CowCopyWindow::target(&words, SubstrateGpa(child.base)),
            publish_executable: None,
        };
        assert_eq!(
            carrick_el1::cow::resolve_guest_cow(
                &child_venue,
                receipt.child.mm().raw(),
                VA + 4096,
                |_, _| panic!("RO COW page must not copy"),
                || {},
            ),
            Ok(carrick_el1::cow::GuestCowOutcome::Declined(
                CowDecline::NoWriteIntent
            ))
        );
        let outcome = carrick_el1::cow::resolve_guest_cow(
            &child_venue,
            receipt.child.mm().raw(),
            VA,
            |source, target| {
                let source = fork_translate(&words, child.base, source) - IPA;
                let target = fork_translate(&words, child.base, target) - child_ipa;
                child_replacement.borrow_mut()[target as usize..target as usize + 4096]
                    .copy_from_slice(&original[source as usize..source as usize + 4096]);
            },
            || {},
        );
        assert!(
            matches!(outcome, Ok(carrick_el1::cow::GuestCowOutcome::Resolved(_))),
            "{outcome:?}"
        );
    }
    child_replacement.borrow_mut()[..4].copy_from_slice(b"chld");
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(fork_translate(&words, child.base, VA), child_ipa);
    assert!(terminal_descriptor_permits_el0(
        fork_leaf(child.base, VA),
        LeafAccess::Write
    ));
    assert!(!terminal_descriptor_permits_el0(
        fork_leaf(child.base, VA + 4096),
        LeafAccess::Write
    ));
    assert_eq!(fork_translate(&words, ROOT, VA), IPA);

    // Parent write to narrowed PROT_NONE page 1 declines COW; write to widened RW page 0 COW-copies
    // from the untouched original bytes without observing or disturbing the child's private copy.
    {
        let _editor = spaces
            .try_begin_edit(
                spaces.find(77).unwrap(),
                77,
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap();
        let parent_venue = carrick_el1::cow::GuestCowVenue {
            words: &words,
            root: SubstrateGpa(ROOT),
            pool: &pool,
            residency: &residency,
            copy_window: carrick_el1::cow::CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
            publish_executable: None,
        };
        assert_eq!(
            carrick_el1::cow::resolve_guest_cow(
                &parent_venue,
                parent.raw(),
                VA + 4096,
                |_, _| panic!("PROT_NONE COW page must not copy"),
                || {},
            ),
            Ok(carrick_el1::cow::GuestCowOutcome::Declined(
                CowDecline::NoWriteIntent
            ))
        );
        let outcome = carrick_el1::cow::resolve_guest_cow(
            &parent_venue,
            parent.raw(),
            VA,
            |source, target| {
                let source = fork_translate(&words, ROOT, source) - IPA;
                let target = fork_translate(&words, ROOT, target) - parent_ipa;
                parent_replacement.borrow_mut()[target as usize..target as usize + 4096]
                    .copy_from_slice(&original[source as usize..source as usize + 4096]);
            },
            || {},
        );
        assert!(
            matches!(outcome, Ok(carrick_el1::cow::GuestCowOutcome::Resolved(_))),
            "{outcome:?}"
        );
    }
    assert_eq!(&parent_replacement.borrow()[..4], &[0x5a; 4]);
    parent_replacement.borrow_mut()[..4].copy_from_slice(b"prnt");
    assert_eq!(&child_replacement.borrow()[..4], b"chld");
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(fork_translate(&words, ROOT, VA), parent_ipa);
    assert_eq!(fork_translate(&words, child.base, VA), child_ipa);
    assert!(terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA),
        LeafAccess::Write
    ));
    assert!(!terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA + 4096),
        LeafAccess::Read
    ));

    // After the compound COW copy disarmed page 1 onto each process's new
    // private frame, widening page 1 back to PROT_READ|PROT_WRITE must be
    // served in ring (not refused as PermissionWidening -> Forward -> ENOSYS)
    // and isolate subsequent writes to each process's private frame.
    assert_eq!(
        guest_mprotect(78, VA + 4096, 4096, 3),
        (DelegatedAnonymous::Served, 0)
    );
    assert!(terminal_descriptor_permits_el0(
        fork_leaf(child.base, VA + 4096),
        LeafAccess::Write
    ));
    let child_page1_offset = (fork_translate(&words, child.base, VA + 4096) - child_ipa) as usize;
    assert_eq!(child_page1_offset, 4096);
    child_replacement.borrow_mut()[child_page1_offset..child_page1_offset + 4]
        .copy_from_slice(b"chp1");
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(&parent_replacement.borrow()[4096..4100], &[0x5a; 4]);

    assert_eq!(
        guest_mprotect(77, VA + 4096, 4096, 3),
        (DelegatedAnonymous::Served, 0)
    );
    assert!(terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA + 4096),
        LeafAccess::Write
    ));
    let parent_page1_offset = (fork_translate(&words, ROOT, VA + 4096) - parent_ipa) as usize;
    assert_eq!(parent_page1_offset, 4096);
    parent_replacement.borrow_mut()[parent_page1_offset..parent_page1_offset + 4]
        .copy_from_slice(b"prp1");
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(&child_replacement.borrow()[4096..4100], b"chp1");
    assert_eq!(&parent_replacement.borrow()[4096..4100], b"prp1");

    // Host-lane COW repoint (`repoint_preserving_attributes` + `clear_el1_cow_arm` +
    // `set_writable_preserving_attributes`) must likewise restore `SW_EL1_MAY_WRITE`
    // as the write ceiling on a narrowed compound neighbour so a subsequent
    // `guest_mprotect(PROT_READ | PROT_WRITE)` returns `Served` (not `Forward`).
    #[derive(Clone, Copy)]
    struct HostTableResolver {
        base: u64,
        ptr: *mut u8,
        len: usize,
    }
    unsafe impl Send for HostTableResolver {}
    unsafe impl Sync for HostTableResolver {}
    unsafe impl carrick_mmu_core::aarch64::HostArenaResolver for HostTableResolver {
        fn host_ptr_for_range(&self, base: u64, len: usize) -> Option<*mut u8> {
            let offset = usize::try_from(base.checked_sub(self.base)?).ok()?;
            (offset.is_multiple_of(8) && offset.checked_add(len)? <= self.len)
                .then(|| unsafe { self.ptr.add(offset) })
        }
        fn publish_user_executable(
            &self,
            _output: u64,
            _len: u64,
        ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
            Ok(())
        }
    }
    assert_eq!(
        guest_mprotect(77, VA + 4096, 4096, 1),
        (DelegatedAnonymous::Served, 0)
    );
    assert_eq!(
        unsafe {
            carrick_mmu_core::aarch64::arm_existing_el1_fork_pages(
                parent_tables.words.as_ptr().cast_mut(),
                ROOT,
                parent_tables.words.len() * 8,
                VA,
                8192,
            )
        },
        Ok(2)
    );
    let host_replacement = core::cell::RefCell::new([0_u8; 8192]);
    host_replacement
        .borrow_mut()
        .copy_from_slice(&parent_replacement.borrow()[..8192]);
    let host_ipa = IPA + 0x30_0000;
    let resolver = std::sync::Arc::new(HostTableResolver {
        base: ROOT,
        ptr: parent_tables.words.as_ptr().cast::<u8>().cast_mut(),
        len: parent_tables.words.len() * 8,
    });
    let mut host_live = unsafe {
        carrick_mmu_core::aarch64::PageTableManager::new_live(
            ROOT,
            carrick_mmu_core::aarch64::PageTableLayoutConfig::new(
                VA,
                parent_tables.words.len() * 8,
                0,
                0,
            ),
            parent_tables.words.len() * 8,
            resolver.clone(),
        )
        .unwrap()
    };
    assert_eq!(
        host_live.repoint_preserving_attributes(VA, host_ipa, 8192, None),
        Ok(true)
    );
    assert_eq!(host_live.clear_el1_cow_arm(VA, 8192, None), Ok(true));
    assert_eq!(
        host_live.set_writable_preserving_attributes(VA, 4096, None),
        Ok(true)
    );
    unsafe {
        host_live.sync_to_host(*resolver).unwrap();
    }
    assert!(!terminal_descriptor_is_fork_cow(fork_leaf(ROOT, VA + 4096)));
    assert!(!terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA + 4096),
        LeafAccess::Write
    ));
    assert_eq!(
        guest_mprotect(77, VA + 4096, 4096, 3),
        (DelegatedAnonymous::Served, 0)
    );
    assert!(terminal_descriptor_permits_el0(
        fork_leaf(ROOT, VA + 4096),
        LeafAccess::Write
    ));
    let host_page1_offset = (fork_translate(&words, ROOT, VA + 4096) - host_ipa) as usize;
    assert_eq!(host_page1_offset, 4096);
    host_replacement.borrow_mut()[host_page1_offset..host_page1_offset + 4]
        .copy_from_slice(b"hsp1");
    assert_eq!(original, [0x5a; 8192]);
    assert_eq!(&child_replacement.borrow()[4096..4100], b"chp1");
    assert_eq!(&parent_replacement.borrow()[4096..4100], b"prp1");
    assert_eq!(&host_replacement.borrow()[4096..4100], b"hsp1");
}

struct FailingForkWords<'a> {
    inner: ForkWords<'a>,
    live_cas: core::cell::Cell<usize>,
    fail_at: usize,
}
impl carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords for FailingForkWords<'_> {
    fn load(
        &self,
        pa: u64,
    ) -> Result<u64, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.inner.load(pa)
    }
    fn compare_exchange(
        &self,
        pa: u64,
        before: u64,
        after: u64,
    ) -> Result<bool, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        let count = self.live_cas.get() + 1;
        self.live_cas.set(count);
        if count == self.fail_at {
            return Err(
                carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal::TableOutsidePrimary,
            );
        }
        self.inner.compare_exchange(pa, before, after)
    }
    fn store_unlinked(
        &self,
        pa: u64,
        value: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.inner.store_unlinked(pa, value)
    }
    fn publish_barrier(&self) {
        self.inner.publish_barrier()
    }
    fn invalidate_range(&self, va: u64, len: u64) {
        self.inner.invalidate_range(va, len)
    }
}

#[test]
fn owner_fork_live_store_failure_restores_parent_and_refuses_child() {
    for block in [false, true] {
        let region = Region::new();
        let spaces = AddressSpaces::new();
        let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
        let parent_tables = Tables::new(ROOT, IPA, 2);
        let child = Tables::new(ROOT + 0x100000, 0, 0);
        let supply = Tables::new(ROOT + 0x200000, 0, 0);
        if block {
            parent_tables.words[1024].store((IPA & !0x1fffff) | (RW & !2), Ordering::Release);
        }
        let before = parent_tables
            .words
            .iter()
            .map(|word| word.load(Ordering::Acquire))
            .collect::<Vec<_>>();
        let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
        let arenas = [&parent_tables, &child, &supply];
        let words = FailingForkWords {
            inner: ForkWords {
                arenas: &arenas,
                loads: core::cell::Cell::new(0),
            },
            live_cas: core::cell::Cell::new(0),
            fail_at: 2,
        };
        let plan = portal
            .prepare_fork(
                request,
                ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
                &words,
                no_cow(),
                0,
            )
            .unwrap();
        assert!(matches!(
            portal.publish_fork(plan, &words, 0),
            Err(MmError::Core)
        ));
        let after = parent_tables
            .words
            .iter()
            .map(|word| word.load(Ordering::Acquire))
            .collect::<Vec<_>>();
        assert_eq!(
            after, before,
            "block={block}: physical failure lost the parent preimage"
        );
        assert!(
            !region
                .table()
                .admitted(spaces.find(78).unwrap().index(), request.child_mm)
        );
        assert!(!portal.root(parent, 0).unwrap().fork_pending());
    }
}

#[test]
fn owner_fork_parent_copyout_cow_reconciles_exact_pending_rollback() {
    owner_parent_copyout_rollback(false);
}
#[test]
fn owner_fork_parent_copyout_abort_retains_live_split_arena() {
    owner_parent_copyout_rollback(true);
}
fn owner_parent_copyout_rollback(mixed_block: bool) {
    use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let copy_base = carrick_el1_abi::EL1_COW_COPY_BASE;
    let indices = carrick_mmu_core::aarch64::indices(copy_base);
    parent_tables.words[512 + indices[1]].store((ROOT + 0x4000) | 3, Ordering::Release);
    parent_tables.words[2048 + indices[2]].store((ROOT + 0x5000) | 3, Ordering::Release);
    for page in 0..2 {
        parent_tables.words[2560 + indices[3] + page]
            .store(copy_base + page as u64 * 4096, Ordering::Release);
    }
    if mixed_block {
        parent_tables.words[1024].store(IPA | (RW & !2), Ordering::Release);
    }
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    let mut pending = portal.publish_fork(plan, &words, 0).unwrap();
    let handle = portal.admitted_handle(parent, 0).unwrap();
    assert!(matches!(
        portal.begin(handle, GuestVa::new(VA), 4, TransferIntent::UserWrite, 0),
        Err(MmError::Busy)
    ));
    let scoped = portal
        .begin_fork_parent_write(
            handle,
            GuestVa::new(VA),
            4,
            TransferIntent::UserWrite,
            request.operation.sequence,
            0,
        )
        .unwrap();
    assert_eq!(scoped.offset(), 0);
    assert!(
        portal
            .begin_fork_parent_write(
                handle,
                GuestVa::new(VA),
                4,
                TransferIntent::UserWrite,
                NonZeroU64::new(request.operation.sequence.get() + 10).unwrap(),
                0
            )
            .is_err()
    );
    let original = [0x5a; 8192];
    let replacement = core::cell::RefCell::new([0; 16384]);
    let pool = carrick_el1_abi::CowGrantPool::new();
    let nz = |v| NonZeroU64::new(v).unwrap();
    let replacement_ipa = IPA + 0x100000;
    pool.publish(
        77,
        replacement_ipa,
        BackingIdentity {
            frame_id: nz(11),
            mapping_id: nz(12),
            owner_generation: nz(13),
            inventory_revision: nz(14),
        },
    )
    .unwrap();
    let residency = residency();
    let _editor = spaces
        .try_begin_edit(
            spaces.find(77).unwrap(),
            77,
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    let outcome = carrick_el1::cow::resolve_guest_cow(
        &carrick_el1::cow::GuestCowVenue {
            words: &words,
            root: carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
            pool: &pool,
            residency: &residency,
            copy_window: carrick_el1::cow::CowCopyWindow::target(
                &words,
                carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
            ),
            publish_executable: None,
        },
        parent.raw(),
        VA,
        |source, target| {
            let source = fork_translate(&words, ROOT, source) - IPA;
            let target = fork_translate(&words, ROOT, target) - replacement_ipa;
            replacement.borrow_mut()[target as usize..target as usize + 4096]
                .copy_from_slice(&original[source as usize..source as usize + 4096]);
        },
        || {},
    );
    assert!(
        matches!(outcome, Ok(carrick_el1::cow::GuestCowOutcome::Resolved(_))),
        "{outcome:?}"
    );
    drop(_editor);
    let Ok(carrick_el1::cow::GuestCowOutcome::Resolved(completion)) = outcome else {
        panic!("owner COW receipt missing")
    };
    pending.reconcile_parent_write(&words, completion).unwrap();
    replacement.borrow_mut()[..4].copy_from_slice(b"ptid");
    assert_eq!(fork_translate(&words, child.base, VA), IPA);
    pending.abort(&portal, &words, 0).unwrap();
    assert_eq!(fork_translate(&words, ROOT, VA), replacement_ipa);
    assert_eq!(pending.completion().parent_tables_used != 0, mixed_block);
    assert_eq!(pending.completion().child_tables_used, 0);
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );
    assert_eq!(&replacement.borrow()[..4], b"ptid");
}

#[test]
fn owner_fork_dontfork_omits_and_wipeonfork_retains_zero_reservation() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    {
        let mut root = region
            .table()
            .lock_resolved(
                spaces.find(77).unwrap().index(),
                parent,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        root.set_flags(
            ReservationRange::new(VA, VA + 4096).unwrap(),
            ReservationNodeFlags::DONTFORK,
            ReservationNodeFlags::EMPTY,
        )
        .unwrap();
        root.set_flags(
            ReservationRange::new(VA + 4096, VA + 8192).unwrap(),
            ReservationNodeFlags::WIPEONFORK,
            ReservationNodeFlags::EMPTY,
        )
        .unwrap();
    }
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let before = [
        parent_tables.words[1536].load(Ordering::Acquire),
        parent_tables.words[1537].load(Ordering::Acquire),
    ];
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    assert!(plan.custody().is_empty());
    portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    let mut child_root = region
        .table()
        .lock_el1_resolved(spaces.find(78).unwrap().index(), request.child_mm, &view, 0)
        .unwrap();
    assert!(child_root.mapping(VA).is_none());
    assert!(
        child_root
            .mapping(VA + 4096)
            .unwrap()
            .flags
            .contains(ReservationNodeFlags::WIPEONFORK)
    );
    assert_eq!(child.words[1536].load(Ordering::Acquire), 0);
    assert_eq!(child.words[1537].load(Ordering::Acquire), 0);
    assert_eq!(
        [
            parent_tables.words[1536].load(Ordering::Acquire),
            parent_tables.words[1537].load(Ordering::Acquire)
        ],
        before
    );
}

#[test]
fn owner_fork_preserves_parent_owed_return_and_omits_retired_child_leaf() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let retired_range = ReservationRange::new(VA, VA + 4096).unwrap();
    let sequence;
    {
        let mut root = region
            .table()
            .lock_el1_resolved(spaces.find(77).unwrap().index(), parent, &view, 0)
            .unwrap();
        let carrick_el1::memory::reservations::Decision::Work(request) =
            root.munmap(retired_range).unwrap()
        else {
            panic!()
        };
        sequence = request.sequence;
        let slot = root.reserve_return(retired_range).unwrap();
        let completion = unsafe {
            carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                carrick_el1_abi::ReservationBackingReceipt {
                    receipt: sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(completion, slot).unwrap();
        assert!(root.fork_ready());
        let mut owed = 0;
        root.observe_deferred_returns(&mut |_| owed += 1);
        assert_eq!(owed, 1, "the retirement is owed until settled");
    }
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    // The retired owner terminal retains its physical address until the
    // parent's physical acknowledgement; Fork must not inherit it.
    parent_tables.words[1536].store(IPA | (1 << 56) | (1 << 55), Ordering::Release);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    portal
        .publish_fork(plan, &words, 0)
        .unwrap()
        .commit(&portal, 0)
        .unwrap();
    assert_eq!(child.words[1536].load(Ordering::Acquire), 0);
    {
        let mut child_root = region
            .table()
            .lock_el1_resolved(spaces.find(78).unwrap().index(), request.child_mm, &view, 0)
            .unwrap();
        assert!(child_root.authenticate_fork_origin(request));
        let mut wrong = request;
        wrong.operation.carrier = NonZeroU64::new(99).unwrap();
        assert!(!child_root.authenticate_fork_origin(wrong));
        let handle = unsafe {
            El1MmHandle::from_admitted_owner(
                request.operation.carrier,
                request.child_mm,
                NonZeroU64::new(child_root.incarnation().raw()).unwrap(),
            )
        };
        assert!(child_root.authenticate_fork_handle(handle));
        let wrong = unsafe {
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(99).unwrap(),
                handle.mm(),
                handle.incarnation(),
            )
        };
        assert!(!child_root.authenticate_fork_handle(wrong));
    }
    let mut parent_root = region
        .table()
        .lock_el1_resolved(spaces.find(77).unwrap().index(), parent, &view, 0)
        .unwrap();
    let mut owed = Vec::new();
    parent_root.observe_deferred_returns(&mut |row| owed.push(row));
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].range, retired_range);
    assert_eq!(owed[0].sequence, sequence);
    let child_root = region
        .table()
        .lock_el1_resolved(spaces.find(78).unwrap().index(), request.child_mm, &view, 0)
        .unwrap();
    child_root.observe_deferred_returns(&mut |_| panic!("parent return leaked into child"));
    // Two settlements of the parent's journal (its physical work elided):
    // the first frees the extent, the replay is stale.
    struct NoBacking;
    impl carrick_el1_abi::OwedReturnRetirement for NoBacking {
        type Prepared = ();
        type Error = core::convert::Infallible;
        fn prepare(
            &mut self,
            _: &carrick_el1_abi::ReturnSettlementRequest,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn apply(&mut self, (): ()) {}
    }
    let venue = Box::new(carrick_sched_core::AddressSpaces::new());
    let excluded = venue.unpublished(parent.raw()).unwrap();
    let settle = || {
        let request = carrick_el1_abi::ReturnJournal::owed_returns(&parent_root).unwrap();
        match request.retire_and_apply(
            &excluded,
            carrick_el1_abi::SettlementBound::WholeRequest,
            &mut NoBacking,
        ) {
            Ok(settled) => settled.unwrap(),
            Err(never) => match never {},
        }
    };
    let (first, replay) = (settle(), settle());
    let ack = |root: &mut _, settled: carrick_el1_abi::SettledReturns| {
        let [chunk] = <[_; 1]>::try_from(settled.into_chunks().collect::<Vec<_>>()).unwrap();
        assert_eq!(
            (
                chunk.slot(),
                chunk.epoch(),
                chunk.expected_start(),
                chunk.new_start()
            ),
            (
                owed[0].slot,
                owed[0].epoch,
                retired_range.start(),
                retired_range.end()
            )
        );
        carrick_el1_abi::ReturnJournal::acknowledge_chunk(root, chunk).unwrap()
    };
    assert_eq!(
        ack(&mut parent_root, first),
        carrick_el1_abi::ChunkAcknowledgement::Freed
    );
    assert_eq!(
        ack(&mut parent_root, replay),
        carrick_el1_abi::ChunkAcknowledgement::Stale
    );
}

#[test]
fn owner_fork_census_allocates_for_live_graph_not_physical_arena_capacity() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let parent = admit(&region, &spaces, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let mut request = fork_request(&region, &spaces, parent, 78, &child, &supply);
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    request.child_tables.len = 0x20_0000;
    request.parent_tables.len = 0x20_0000;
    // Keep physical supplies disjoint when expanding the unused capacity.
    request.parent_tables.base = ROOT + 0x400000;
    let scratch = portal.census_fork(request, &words, 0).unwrap();
    assert_eq!(scratch.allocation_counts(), (2048, 0, 2048, 2));
    let plan = portal
        .prepare_fork(request, scratch, &words, no_cow(), 0)
        .unwrap();
    assert_eq!(
        plan.custody()
            .iter()
            .filter(|item| matches!(item, carrick_el1_abi::PortalForkCustody::Frame { .. }))
            .count(),
        2
    );
    let original = parent_tables.words[1536].load(Ordering::Acquire);
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        parent_tables.words[1536].load(Ordering::Acquire)
    ));
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        child.words[1536].load(Ordering::Acquire)
    ));
    assert!(spaces.grant(spaces.find(78).unwrap(), 78).is_none());
    assert!(
        portal
            .begin(
                portal.admitted_handle(parent, 0).unwrap(),
                GuestVa::new(VA),
                1,
                TransferIntent::UserRead,
                0
            )
            .is_err()
    );
    assert!(
        words.loads.get() <= 3 * 4 * 512,
        "fork must walk only own live tables"
    );
    unpublished.abort(&portal, &words, 0).unwrap();
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
    assert!(
        !region
            .table()
            .admitted(spaces.find(78).unwrap().index(), request.child_mm)
    );
}

// Contract kernel.mm.prepared-copy: ready-source effects must retain semantic
// range admission without monopolizing the MM descriptor editor.
#[test]
fn prepared_copy_overlapping_munmap_waits_before_any_mutation() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1_abi::{Counters, CurrentTask, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
    use carrick_sched_core::spaces::notification::{SpaceAccess, SpaceWaitCause};

    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 2);
    let maintenance = CallerInvalidatesAsid;
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let chunk = selected(select(&portal, &transfer, &tables));
    let request = chunk
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let permit = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
        .unwrap()
        .unwrap();
    let task = CurrentTask::new();
    task.execution.task.store(101, Ordering::Relaxed);
    task.mm.thread_generation.store(1, Ordering::Relaxed);
    task.mm.key.store(mm.raw(), Ordering::Relaxed);
    let counters = Counters::default();
    let arenas = [&tables];
    let mut editor = ForkAnonymousEditor {
        arenas: &arenas,
        pool: TableWindow {
            words: tables.words.as_ptr().cast_mut(),
            physical_base: tables.base,
            byte_len: tables.words.len() * 8,
        },
    };
    let mut frame = TrapFrame {
        slot: 0,
        elr: 0x40004,
        ..TrapFrame::default()
    };
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.x[8] = 215;
    assert_eq!(
        serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            SpaceAccess::source_free(&spaces),
            region.table(),
            &mut editor,
            None,
        ),
        DelegatedAnonymous::Contended(SpaceWaitCause::PreparedOverlap)
    );
    assert_eq!(counters.forwarded[215].load(Ordering::Relaxed), 0);
    let mut root = portal.root(mm, 1).unwrap();
    assert!(
        matches!(
            root.munmap(ReservationRange::new(VA, VA + 4096).unwrap()),
            Err(carrick_el1::memory::reservations::Refusal::PreparedConflict)
        ),
        "overlapping munmap must wait before proposing mutation"
    );
    drop(root);
    portal.cancel_prepared(permit, request, 0).unwrap();
    assert!(
        portal
            .root(mm, 1)
            .unwrap()
            .munmap(ReservationRange::new(VA, VA + 4096).unwrap())
            .is_ok()
    );
}
#[test]
fn prepared_copy_releases_editor_for_unrelated_edit() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 2, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 2);
    let maintenance = CallerInvalidatesAsid;
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let chunk = selected(select(&portal, &transfer, &tables));
    let request = chunk
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let permit = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
        .unwrap()
        .unwrap();
    assert!(
        spaces
            .try_begin_edit(
                spaces.find(mm.raw()).unwrap(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap()
            )
            .is_some(),
        "ready consumption must not hold descriptor editor"
    );
    portal.cancel_prepared(permit, request, 0).unwrap();
}

#[test]
fn prepared_copy_el1_edit_parks_then_commit_or_cancel_wakes_exact_saved_syscall() {
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served, ThreadCpu};
    use carrick_el1_abi::{Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    for cancel in [false, true] {
        for nr in [215, 226, 216] {
            let region = Region::new();
            let zone = region.zone();
            let mm = admit_notified(&region, 77, ROOT, 2, 0);
            let view = nodes(&region);
            let portal = MmPortal::new(
                NonZeroU64::new(1).unwrap(),
                region.table(),
                &zone.spaces,
                &view,
            )
            .with_zone(zone)
            .unwrap();
            let tables = Tables::new(ROOT, IPA, 2);
            let maintenance = CallerInvalidatesAsid;
            let transfer = portal
                .begin(
                    portal.admitted_handle(mm, 0).unwrap(),
                    GuestVa::new(VA),
                    4096,
                    TransferIntent::UserWrite,
                    0,
                )
                .unwrap();
            let request = selected(select(&portal, &transfer, &tables))
                .request(TransferIntent::UserWrite, retained())
                .unwrap();
            let permit = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
                .unwrap()
                .unwrap();
            let slot = SlotId::from_index(0).unwrap();
            zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
            zone.publish_slot(
                slot,
                mm.raw(),
                None,
                0,
                &carrick_sched_core::OwedPasses::new(),
            );
            assert!(zone.occupancy.replace(
                carrick_sched_core::ExecutionSlot::zone(slot),
                0,
                mm.raw()
            ));
            zone.enter_guest(slot);
            let task = CurrentTask::new();
            task.set(
                El1TaskId::from_linux_tid(101),
                carrick_el1_abi::SnapshotGeneration::from_raw(1),
                5,
            );
            task.mm.key.store(mm.raw(), Ordering::Release);
            task.mm.thread_generation.store(1101, Ordering::Release);
            task.linux.mark_pending_host_work(); // deterministic leave, no WFI.
            let counters = Counters::default();
            let mut cpu = FakeCpu::default();
            let mut frame = TrapFrame::default();
            frame.x[8] = nr;
            frame.x[0] = VA;
            frame.x[1] = 4096;
            frame.x[2] = if nr == 216 { 4096 } else { 1 };
            if nr == 216 {
                frame.x[1] = 8192;
            }
            frame.elr = 0x1004;
            let original = frame.x;
            let key = portal.prepared_wait_key(transfer.handle).unwrap();
            let mut sched = Sched {
                handoff: None,
                zone,
                slot,
                task: &task,
                cpu: &mut cpu,
                user: &HardwareUserWord,
                counters: &counters,
            };
            assert!(matches!(
                park_prepared_edit(&mut sched, &mut frame, region.table()),
                Some(Served::Idle)
            ));
            assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
            assert_eq!(counters.forwarded[nr as usize].load(Ordering::Relaxed), 0);
            assert_eq!(
                portal
                    .root(mm, 1)
                    .unwrap()
                    .mapping(VA)
                    .unwrap()
                    .range
                    .start(),
                VA
            );
            let delivered = core::cell::Cell::new(false);
            let completion = |owned: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >| {
                assert!(!zone.object_queue_census(key.index()).unwrap().locked);
                let (_, effects) = owned.deliver_handbacks(&mut |_| panic!("available slot"));
                assert!(effects.queued_own);
                delivered.set(true);
            };
            let held_queue = zone
                .object_wait_with_completion(key, &carrick_sched_core::BoundedSpin(0), &completion)
                .unwrap();
            if cancel {
                portal.cancel_prepared(permit, request, 0).unwrap();
            } else {
                let wire = carrick_el1_abi::PortalTransferSlot::new();
                let mut ticket = wire.submit_commit(request, permit, 4096).unwrap();
                serve_transfer(
                    &portal,
                    wire.claim().unwrap(),
                    &tables.live(&maintenance),
                    0,
                    || {
                        assert!(ticket.copy_requested(|_| true));
                    },
                )
                .unwrap();
                assert_eq!(ticket.take_completion().unwrap().completed, 4096);
            }
            assert!(
                !delivered.get(),
                "commit/cancel must return before the queue holder unlocks"
            );
            assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
            drop(held_queue);
            assert!(delivered.get(), "the holder owns eventual wake delivery");
            assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
            let switched = zone
                .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
                .expect("settlement must queue waiter");
            // SAFETY: switch_in_full assigned the exact context to this slot.
            let context = unsafe { zone.record(switched.record()).ctx_mut() };
            assert_eq!(context.native.x, original);
            assert_eq!(context.native.pc, 0x1000);
            sched.cpu.load(&mut frame, context);
            assert!(park_prepared_edit(&mut sched, &mut frame, region.table()).is_none());
            let mut root = portal.root(mm, 1).unwrap();
            let range = ReservationRange::new(VA, VA + 4096).unwrap();
            let decision = match nr {
                215 => root.munmap(range),
                226 => root.mprotect(range, ReservationProtection::from_bits(1).unwrap()),
                _ => root.mremap(
                    ReservationRange::new(VA, VA + 8192).unwrap(),
                    4096,
                    carrick_el1::memory::reservations::MoveTarget::InPlace,
                ),
            }
            .unwrap();
            let carrick_el1::memory::reservations::Decision::Work(edit) = decision else {
                panic!("resumed edit must apply");
            };
            root.complete(unsafe {
                carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                    edit,
                    carrick_el1_abi::ReservationBackingReceipt {
                        receipt: 1,
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
                .unwrap()
            })
            .unwrap();
            match nr {
                215 => assert!(root.mapping(VA).is_none()),
                226 => assert_eq!(root.mapping(VA).unwrap().protection.bits(), 1),
                _ => assert!(root.mapping(VA + 4096).is_none()),
            }
            assert_eq!(zone.counters.el1_parks.load(Ordering::Relaxed), 1);
        }
    }
}

#[test]
fn prepared_copy_elastic_aggregate_prepare_and_settlement_have_linear_work() {
    for count in [16usize, 64, 256, 320] {
        let region = Region::new();
        let spaces = AddressSpaces::new();
        let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
        let tables = Tables::new(ROOT, IPA, 1);
        let transfer = portal
            .begin(
                portal.admitted_handle(mm, 0).unwrap(),
                GuestVa::new(VA),
                4096,
                TransferIntent::UserWrite,
                0,
            )
            .unwrap();
        let request = selected(select(&portal, &transfer, &tables))
            .request(TransferIntent::UserWrite, retained())
            .unwrap();
        let mut root = portal.root(mm, 1).unwrap();
        let mut permits = Vec::with_capacity(count);
        root.work = 0;
        for _ in 0..count {
            permits.push(unsafe { root.prepare_copy_for_fixture(request, None) }.unwrap());
        }
        assert_eq!(
            root.work, count,
            "preparation must not visit already active record pages"
        );
        assert!(root.has_prepared_copy());
        for permit in permits {
            assert!(
                region
                    .table()
                    .claim_prepared(Some(&view), permit, request)
                    .unwrap()
                    .release()
            );
        }
        root.reap_prepared();
        assert_eq!(
            root.work,
            count * 2,
            "each settlement unlinks one owned record directly"
        );
        assert!(!root.has_prepared_copy());
        root.work = 0;
        root.reap_prepared();
        assert_eq!(root.work, 0, "settled history must not accumulate");
    }
}

#[test]
fn prepared_copy_rejected_tuple_cannot_overwrite_concurrent_claim() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let permit = prepare_transfer(&portal, request, &tables.live(&CallerInvalidatesAsid), 0)
        .unwrap()
        .unwrap();
    let mut rejected = request;
    rejected.selected.offset += 1;
    let paused = std::sync::Barrier::new(2);
    let resume = std::sync::Barrier::new(2);
    let owner = region.table();
    std::thread::scope(|scope| {
        let rejecting = scope.spawn(|| {
            assert!(
                owner
                    .claim_prepared_with_rejection::<NoPin>(None, permit, rejected, || {
                        paused.wait();
                        resume.wait();
                    })
                    .is_err()
            );
        });
        paused.wait();
        // Old code releases early here; fixed code keeps rejection custody
        // until its sole rollback. Both paths must preserve the next claimant.
        let early = owner.claim_prepared::<NoPin>(None, permit, request).ok();
        resume.wait();
        rejecting.join().unwrap();
        let legitimate = early.unwrap_or_else(|| {
            owner
                .claim_prepared::<NoPin>(None, permit, request)
                .unwrap()
        });
        assert!(
            owner
                .claim_prepared::<NoPin>(None, permit, request)
                .is_err(),
            "rejection rollback must not make a legitimate COPYING claim stealable"
        );
        assert!(
            legitimate.release(),
            "legitimate claimant must settle successfully"
        );
    });
}

fn schedulerless_settlement_preserves_prepared_permit(cancel: bool) {
    use carrick_el1::substrate::sched::{FakeCpu, HardwareUserWord, Sched, Served};
    use carrick_el1_abi::{Counters, CurrentTask, El1TaskId, SlotId, TrapFrame};
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let plain = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    );
    let tables = Tables::new(ROOT, IPA, 1);
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let permit = prepare_transfer(&portal, request, &tables.live(&CallerInvalidatesAsid), 0)
        .unwrap()
        .unwrap();
    let slot = SlotId::from_index(0).unwrap();
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(
        slot,
        mm.raw(),
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    assert!(
        zone.occupancy
            .replace(carrick_sched_core::ExecutionSlot::zone(slot), 0, mm.raw())
    );
    zone.enter_guest(slot);
    let task = CurrentTask::new();
    task.set(
        El1TaskId::from_linux_tid(101),
        carrick_el1_abi::SnapshotGeneration::from_raw(1),
        5,
    );
    task.mm.key.store(mm.raw(), Ordering::Release);
    task.mm.thread_generation.store(1101, Ordering::Release);
    task.linux.mark_pending_host_work();
    let counters = Counters::default();
    let mut cpu = FakeCpu::default();
    let mut frame = TrapFrame::default();
    frame.x[8] = 215;
    frame.x[0] = VA;
    frame.x[1] = 4096;
    frame.elr = 0x1004;
    let original = frame.x;
    let mut sched = Sched {
        handoff: None,
        zone,
        slot,
        task: &task,
        cpu: &mut cpu,
        user: &HardwareUserWord,
        counters: &counters,
    };
    assert!(matches!(
        park_prepared_edit(&mut sched, &mut frame, region.table()),
        Some(Served::Idle)
    ));
    let key = portal.prepared_wait_key(transfer.handle).unwrap();
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
    if cancel {
        assert_eq!(
            plain.cancel_prepared(permit, request, 0),
            Err(MmError::Core)
        );
    } else {
        let wire = carrick_el1_abi::PortalTransferSlot::new();
        let mut ticket = wire.submit_commit(request, permit, 4096).unwrap();
        let copied = core::cell::Cell::new(false);
        assert_eq!(
            serve_transfer(
                &plain,
                wire.claim().unwrap(),
                &tables.live(&CallerInvalidatesAsid),
                0,
                || {
                    copied.set(true);
                    assert!(ticket.copy_requested(|_| true));
                }
            ),
            Err(MmError::Core)
        );
        assert!(
            !copied.get(),
            "delivery authentication must precede any copy effect"
        );
        assert_eq!(
            ticket.take_completion().unwrap().errno,
            MmError::Core.errno()
        );
    }
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 1);
    portal
        .cancel_prepared(permit, request, 0)
        .expect("delivery refusal must preserve rightful cancellation custody");
    assert_eq!(zone.object_queue_census(key.index()).unwrap().waiters, 0);
    let switched = zone
        .switch_in_full(slot, &carrick_sched_core::OwedPasses::new())
        .expect("correct cancellation must wake enrolled edit");
    let context = unsafe { zone.record(switched.record()).ctx_mut() };
    assert_eq!(context.native.x, original);
    assert_eq!(context.native.pc, 0x1000);
}

#[test]
fn prepared_copy_schedulerless_cancel_preserves_rightful_wake() {
    schedulerless_settlement_preserves_prepared_permit(true);
}

#[test]
fn prepared_copy_schedulerless_commit_refuses_before_copy_and_preserves_rightful_wake() {
    schedulerless_settlement_preserves_prepared_permit(false);
}

#[test]
fn prepared_copy_metadata_capacity_suspends_before_source_and_recovers_after_cancel() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let maintenance = CallerInvalidatesAsid;
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let mut permits = Vec::new();
    {
        let mut root = portal.root(mm, 1).unwrap();
        loop {
            match unsafe { root.prepare_copy_for_fixture(request, None) } {
                Ok(permit) => permits.push(permit),
                Err(carrick_el1::memory::reservations::Refusal::MetadataRequired) => break,
                other => panic!("unexpected admission {other:?}"),
            }
        }
    }
    assert!(
        permits.len() > 256,
        "record capacity follows elastic metadata authority, not a guessed slot cap"
    );
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_prepare(request).unwrap();
    serve_transfer(
        &portal,
        wire.claim().unwrap(),
        &tables.live(&maintenance),
        0,
        || panic!("capacity suspension must precede source consumption"),
    )
    .unwrap();
    assert_eq!(
        ticket.take_prepare_suspension(),
        Some(carrick_el1_abi::PortalPrepareSuspension::ReservationMetadata)
    );
    for permit in permits {
        portal.cancel_prepared(permit, request, 0).unwrap();
    }
    let recovered = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
        .unwrap()
        .unwrap();
    portal.cancel_prepared(recovered, request, 0).unwrap();
}

#[test]
fn prepared_copy_hardware_settlement_seam_needs_no_live_grant_or_descriptor_words() {
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::new(1).unwrap(), region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 1);
    let maintenance = CallerInvalidatesAsid;
    let transfer = portal
        .begin(
            portal.admitted_handle(mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let permit = prepare_transfer(&portal, request, &tables.live(&maintenance), 0)
        .unwrap()
        .unwrap();
    spaces.close(spaces.find(mm.raw()).unwrap());
    assert!(
        spaces
            .grant(spaces.find(mm.raw()).unwrap(), mm.raw())
            .is_none()
    );
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_commit(request, permit, 4096).unwrap();
    let root = portal.root(mm, 1).unwrap();
    // This is the exact hardware phase seam. It has no descriptor words or
    // SpaceGrant parameter; target-table lookup follows only the other phases.
    production::settle_prepared_service(&portal, wire.claim().unwrap(), permit, 0, || {
        assert!(ticket.copy_requested(|_| true))
    })
    .unwrap();
    assert_eq!(ticket.take_completion().unwrap().completed, 4096);
    drop(root);
}

fn prepare_reports_exact_release_cause(cause: carrick_el1_abi::PortalWaitCause) {
    use carrick_el1_abi::{PortalOwnerWait, PortalPrepareSuspension, PortalWaitCause};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let transfer = portal
        .begin(handle, GuestVa::new(VA), 4096, TransferIntent::UserWrite, 0)
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let entry = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap();
    let source = entry.notifications(handle.incarnation()).unwrap();
    let space_cause = match cause {
        PortalWaitCause::Editor => SpaceWaitCause::Editor,
        PortalWaitCause::Reservations => SpaceWaitCause::Reservations,
        PortalWaitCause::Gate => SpaceWaitCause::Gate,
        _ => unreachable!(),
    };
    let access = portal.space_access(1).unwrap();
    let editor = (cause == PortalWaitCause::Editor).then(|| {
        access
            .try_begin_edit(
                entry.index(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap()
    });
    let root = (cause == PortalWaitCause::Reservations).then(|| portal.root(mm, 1).unwrap());
    if cause == PortalWaitCause::Gate {
        access.raise(entry.index());
    }
    let revision = source.observe(space_cause).revision();
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_prepare(request).unwrap();
    let result = serve_transfer(
        &portal,
        wire.claim().unwrap(),
        &tables.live(&CallerInvalidatesAsid),
        0,
        || panic!("PREPARE suspension must precede source consumption"),
    );
    let actual = ticket.take_prepare_suspension();
    // Clean up before assertions, including the historical completed-error path.
    let _ = ticket.take_completion();
    drop(root);
    drop(editor);
    if cause == PortalWaitCause::Gate {
        access.lower(entry.index());
    }
    assert_eq!(result, Ok(()));
    assert_eq!(
        actual,
        Some(PortalPrepareSuspension::Owner(unsafe {
            PortalOwnerWait::from_owner(handle, cause, revision)
        }))
    );
}
#[test]
fn prepare_reports_editor_release_cause() {
    prepare_reports_exact_release_cause(carrick_el1_abi::PortalWaitCause::Editor);
}
#[test]
fn prepare_reports_root_release_cause() {
    prepare_reports_exact_release_cause(carrick_el1_abi::PortalWaitCause::Reservations);
}
#[test]
fn prepare_reports_gate_release_cause() {
    prepare_reports_exact_release_cause(carrick_el1_abi::PortalWaitCause::Gate);
}

fn owner_wait_enrollment_follows_only_its_real_release(
    cause: carrick_el1_abi::PortalWaitCause,
    before: bool,
) {
    use carrick_el1_abi::{PortalPrepareSuspension, PortalWaitCause};
    use carrick_sched_core::object_wait::{
        ObjectWaitError, OperationToken, OwnedObjectWakeEffects,
    };
    use carrick_sched_core::{BoundedSpin, Claim, ThreadIdentity};
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let transfer = portal
        .begin(handle, GuestVa::new(VA), 4096, TransferIntent::UserWrite, 0)
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let entry = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap();
    let access = portal.space_access(1).unwrap();
    let mut editor = (cause == PortalWaitCause::Editor).then(|| {
        access
            .try_begin_edit(
                entry.index(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
            )
            .unwrap()
    });
    let mut root = (cause == PortalWaitCause::Reservations).then(|| portal.root(mm, 1).unwrap());
    if cause == PortalWaitCause::Gate {
        access.raise(entry.index());
    }
    let pending = if cause == PortalWaitCause::PendingEdit {
        let mut root = portal.root(mm, 1).unwrap();
        let carrick_el1::memory::reservations::Decision::Work(request) = root
            .mprotect(
                ReservationRange::new(VA, VA + 4096).unwrap(),
                ReservationProtection::from_bits(1).unwrap(),
            )
            .unwrap()
        else {
            panic!("fixture needs pending proposal");
        };
        Some(request)
    } else {
        None
    };
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_prepare(request).unwrap();
    if cause == PortalWaitCause::Gate {
        // A peer's first-touch publication may close the gate AFTER SELECT.
        // Exercise the actual hardware preamble, before descriptor access or
        // the transfer body's already-tested owner wait handling.
        assert!(admit_service_root(&portal, wire.claim().unwrap()).is_none());
    } else {
        serve_transfer(
            &portal,
            wire.claim().unwrap(),
            &tables.live(&CallerInvalidatesAsid),
            0,
            || panic!("no consuming effect"),
        )
        .unwrap();
    }
    let Some(PortalPrepareSuspension::Owner(receipt)) = ticket.take_prepare_suspension() else {
        panic!("exact owner wait required");
    };
    assert_eq!(receipt.cause(), cause);
    let slots = region.portal_slots();
    assert!(slots.bind_carrier(handle.carrier()));
    let enrollment = slots.authenticate_wait(zone, receipt).unwrap();
    let other = Region::new();
    assert!(
        slots.authenticate_wait(other.zone(), receipt).is_err(),
        "same numeric identity cannot cross carrier regions"
    );
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 101,
            serial: 1001,
            mm: mm.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let operation = OperationToken::new(701, 11).unwrap();
    let complete = |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
        let _ = owned.defer_handbacks();
    };
    let release = |editor: &mut Option<_>, root: &mut Option<_>| {
        drop(root.take());
        drop(editor.take());
        if cause == PortalWaitCause::Gate {
            access.lower(entry.index());
        }
        if let Some(request) = pending {
            portal.root(mm, 1).unwrap().refuse(request).unwrap();
        }
    };
    if before {
        release(&mut editor, &mut root);
        let (error, returned) = enrollment
            .park_host(record, operation, &complete)
            .unwrap_err();
        assert_eq!(error, ObjectWaitError::Changed);
        assert_eq!(returned.index(), 701);
        assert!(!zone.record(record).has_object_operation());
    } else {
        enrollment.park_host(record, operation, &complete).unwrap();
        // A real, unrelated root/editor release must neither consume nor reschedule this operation.
        if cause != PortalWaitCause::Reservations {
            drop(portal.root(mm, 2).unwrap());
        } else {
            drop(
                access
                    .try_begin_edit(
                        entry.index(),
                        mm.raw(),
                        carrick_sched_core::EditorHolder::from_worker(2).unwrap(),
                    )
                    .unwrap(),
            );
        }
        assert!(matches!(zone.record(record).claim(), Claim::Parked { .. }));
        release(&mut editor, &mut root);
        let mut delivered = Vec::new();
        zone.take_completion_handbacks(&BoundedSpin(0), &mut |record| delivered.push(record));
        assert_eq!(delivered, [zone.record_ref(record)]);
        assert!(zone.record(record).object_host_continuation());
        assert_eq!(
            unsafe { zone.record(record).take_object_operation() }
                .unwrap()
                .index(),
            701
        );
        zone.take_completion_handbacks(&BoundedSpin(0), &mut |_| panic!("duplicate completion"));
    }
    zone.free_record(record);
    if cause == PortalWaitCause::Gate {
        // Resume the original selection and operation after the real producer
        // released it; no host byte has been consumed while parked.
        let mut resumed = wire.submit_prepare(request).unwrap();
        let (service, grant) = admit_service_root(&portal, wire.claim().unwrap()).unwrap();
        assert_eq!(grant.ttbr0, ROOT);
        serve_transfer(
            &portal,
            service,
            &tables.live(&CallerInvalidatesAsid),
            0,
            || panic!("PREPARE must not consume host bytes"),
        )
        .unwrap();
        let permit = resumed
            .take_prepared()
            .expect("gate release admits the exact original operation");
        portal.cancel_prepared(permit, request, 0).unwrap();
        assert_eq!(transfer.offset(), 0);
    }
}
#[test]
fn owner_wait_release_before_enrollment_never_parks_a_lost_edge() {
    use carrick_el1_abi::PortalWaitCause::*;
    for cause in [Editor, Reservations, Gate, PendingEdit] {
        owner_wait_enrollment_follows_only_its_real_release(cause, true);
    }
}
#[test]
fn owner_wait_unrelated_release_cannot_reschedule_and_real_release_delivers_once() {
    use carrick_el1_abi::PortalWaitCause::*;
    for cause in [Editor, Reservations, Gate, PendingEdit] {
        owner_wait_enrollment_follows_only_its_real_release(cause, false);
    }
}

#[test]
fn prepare_entry_refuses_another_incarnation_before_gate_wait() {
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let transfer = portal
        .begin(handle, GuestVa::new(VA), 4096, TransferIntent::UserWrite, 0)
        .unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let mut request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    request.operation.incarnation = NonZeroU64::new(handle.incarnation().get() + 1).unwrap();
    let index = zone.spaces.find(mm.raw()).unwrap();
    let access = portal.space_access(1).unwrap();
    access.raise(index);
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_prepare(request).unwrap();
    assert!(admit_service_root(&portal, wire.claim().unwrap()).is_none());
    assert!(ticket.take_prepare_suspension().is_none());
    let completion = ticket.take_completion().unwrap();
    assert_eq!(completion.completed, 0);
    assert_eq!(completion.errno, MmError::Stale.errno());
    access.lower(index);
}

#[test]
fn owner_wait_queue_admission_busy_retains_owned_handback_until_unlock() {
    use carrick_el1_abi::{PortalOwnerWait, PortalWaitCause};
    use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    use carrick_sched_core::{BoundedSpin, ThreadIdentity};
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let entry = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap();
    let source = entry.notifications(handle.incarnation()).unwrap();
    let revision = source.observe(SpaceWaitCause::Editor).revision();
    let editor = portal
        .space_access(1)
        .unwrap()
        .try_begin_edit(
            entry.index(),
            mm.raw(),
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    assert!(
        portal
            .space_access(0)
            .unwrap()
            .try_begin_edit(
                entry.index(),
                mm.raw(),
                carrick_sched_core::EditorHolder::from_worker(0).unwrap()
            )
            .is_none()
    );
    let receipt = unsafe { PortalOwnerWait::from_owner(handle, PortalWaitCause::Editor, revision) };
    let slots = region.portal_slots();
    assert!(slots.bind_carrier(handle.carrier()));
    let enrollment = slots.authenticate_wait(zone, receipt).unwrap();
    let delivered = core::cell::RefCell::new(Vec::new());
    let complete = |owned: OwnedObjectWakeEffects<'_, carrick_el1_abi::Aarch64ParkedContext>| {
        let _ = owned.deliver_handbacks(&mut |r| delivered.borrow_mut().push(r));
    };
    let queue = zone
        .object_wait_with_completion(
            source.key(SpaceWaitCause::Editor),
            &BoundedSpin(0),
            &complete,
        )
        .unwrap();
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 101,
            serial: 1001,
            mm: mm.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let result = enrollment.park_host(record, OperationToken::new(701, 11).unwrap(), &complete);
    assert!(
        delivered.borrow().is_empty(),
        "queue release is the admission producer"
    );
    drop(queue);
    let actual = delivered.borrow().clone();
    let expected = zone.record_ref(record);
    let operation = unsafe { zone.record(record).take_object_operation() };
    zone.free_record(record);
    drop(editor);
    assert_eq!(
        source.observe(SpaceWaitCause::Editor).revision(),
        revision + 1,
        "admission does not manufacture resource revisions"
    );
    assert!(
        result.is_ok(),
        "Busy must retain an owned admission handback: {result:?}"
    );
    assert_eq!(actual, [expected]);
    assert_eq!(operation.unwrap().index(), 701);
}

#[test]
fn selected_data_retains_exact_pre_selection_reservation_observation() {
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let transfer = portal
        .begin(handle, GuestVa::new(VA), 4, TransferIntent::UserRead, 0)
        .unwrap();
    let entry = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap();
    let source = entry.notifications(handle.incarnation()).unwrap();
    let revision = source.observe(SpaceWaitCause::Reservations).revision();
    let tables = Tables::new(ROOT, IPA, 1);
    let chosen = selected(select(&portal, &transfer, &tables));
    let wait = chosen.retry().unwrap();
    assert_eq!(wait.handle(), handle);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert_eq!(wait.revision(), revision);
    assert_ne!(
        source.observe(SpaceWaitCause::Reservations).revision(),
        revision
    );
}

#[test]
fn grant_gate_closed_after_selection_preserves_exact_owner_wait() {
    use carrick_el1_abi::PortalWaitCause;
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let transfer = portal
        .begin(handle, GuestVa::new(VA), 4, TransferIntent::UserWrite, 0)
        .unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    let TransferStep::Supply(window) = select(&portal, &transfer, &tables) else {
        panic!("must select untouched owner window");
    };
    let index = zone.spaces.find(mm.raw()).unwrap();
    let access = portal.space_access(1).unwrap();
    access.raise(index);
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, TableGrants,
    };
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: NonZeroU64::new(mm.raw()).unwrap(),
            generation: NonZeroU64::new(1).unwrap(),
        },
        root: carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
        op: DescriptorOp::Retire(PageSpan::new(VA, 4096)),
        tables: TableGrants::NONE,
    };
    let wire = carrick_el1_abi::PortalGrantSlot::new();
    assert!(wire.submit(window, &txn));
    let result = serve_grant(
        &portal,
        &wire,
        &tables.live(&CallerInvalidatesAsid),
        &residency(),
        0,
        || panic!("gate refusal must not complete a descriptor transaction"),
    );
    assert!(
        wire.withdraw(window, &txn),
        "the physical transaction must remain unclaimed"
    );
    assert!(!wire.has_outstanding_for(mm.raw()));
    access.lower(index);
    let Err(MmError::Wait(wait)) = result else {
        panic!("gate after selection must retain owner wait, got {result:?}");
    };
    assert_eq!(wait.handle(), handle);
    assert_eq!(wait.cause(), PortalWaitCause::Gate);
    assert_eq!(transfer.offset(), 0);
}

#[test]
fn grant_resume_reselects_exact_mapping_after_owner_edits_while_parked() {
    use carrick_el1::memory::reservations::{Decision, Placement};
    for change in ["unrelated", "range", "protection", "source"] {
        let region = Region::new();
        let zone = region.zone();
        let mm = admit_notified(&region, 77, ROOT, 1, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(
            NonZeroU64::new(1).unwrap(),
            region.table(),
            &zone.spaces,
            &view,
        )
        .with_zone(zone)
        .unwrap();
        let handle = portal.admitted_handle(mm, 0).unwrap();
        let transfer = portal
            .begin(handle, GuestVa::new(VA), 4, TransferIntent::UserWrite, 0)
            .unwrap();
        let tables = Tables::new(ROOT, IPA, 0);
        let residency = residency();
        let words = tables.live(&CallerInvalidatesAsid);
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
            panic!("missing initial supply");
        };
        let index = zone.spaces.find(mm.raw()).unwrap();
        let access = portal.space_access(1).unwrap();
        access.raise(index);
        assert!(matches!(
            grant_target(&portal, &window, 0),
            Err(MmError::Wait(_))
        ));
        let source = carrick_el1_abi::HostBackingIdentity::new(
            NonZeroU64::new(73).unwrap(),
            NonZeroU64::new(9).unwrap(),
            8192,
        );
        {
            let mut owner = portal.root(mm, 1).unwrap();
            let range = ReservationRange::new(VA, VA + 4096).unwrap();
            if change == "source" {
                owner.retire_opaque(range).unwrap();
                owner
                    .insert_opaque_backed(
                        range,
                        ReservationProtection::READ_WRITE,
                        carrick_el1_abi::ReservationNodeFlags::PRIVATE,
                        Some(source),
                    )
                    .unwrap();
            } else {
                let decision = match change {
                    "unrelated" => owner
                        .mmap(
                            Placement::Fixed(VA + 8192),
                            4096,
                            ReservationProtection::READ_WRITE,
                        )
                        .unwrap(),
                    "range" => owner.munmap(range).unwrap(),
                    "protection" => owner
                        .mprotect(range, ReservationProtection::from_bits(1).unwrap())
                        .unwrap(),
                    _ => unreachable!(),
                };
                let Decision::Work(request) = decision else {
                    panic!("missing owner edit");
                };
                // SAFETY: this isolated fixture has no resident descriptors or
                // backing. The edit completes with exactly zero physical work.
                let receipt = unsafe {
                    carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
                        request,
                        carrick_el1_abi::ReservationBackingReceipt {
                            receipt: request.sequence.raw(),
                            granted_bytes: 0,
                            returned_bytes: 0,
                        },
                    )
                }
                .unwrap();
                owner.complete(receipt).unwrap();
            }
        }
        access.lower(index);
        let current = portal.select(
            &transfer,
            &words,
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency,
                slot: 0,
            },
        );
        if change == "range" || change == "protection" {
            assert_eq!(current, Err(MmError::Fault), "{change}");
        } else {
            let Ok(TransferStep::Supply(fresh)) = current else {
                panic!("{change}: {current:?}");
            };
            if change == "source" {
                assert_ne!(
                    fresh.mapping_incarnation, window.mapping_incarnation,
                    "replacing the selected mapping must change its incarnation"
                );
            } else {
                assert_eq!(
                    fresh.mapping_incarnation, window.mapping_incarnation,
                    "an unrelated owner edit must retain this mapping's incarnation"
                );
            }
            assert_eq!(fresh.operation.incarnation, window.operation.incarnation);
            assert_eq!(fresh.host_backing, (change == "source").then_some(source));
        }
        assert_eq!(
            transfer.offset(),
            0,
            "no source bytes consumed before admission"
        );
        assert!(residency.lookup(mm.raw(), VA).is_none());
        assert_eq!(tables.words[1536].load(Ordering::Acquire), 0);
    }
}

#[test]
fn pending_brk_scrub_must_not_wait_for_its_own_gate() {
    use carrick_el1::memory::reservations::Decision;
    use carrick_el1_abi::{ReservationBackingReceipt, ReservationCompletion};
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let peer_mm = admit_notified(&region, 78, ROOT + 0x100000, 1, 0);
    let peer_tables = Tables::new(ROOT + 0x100000, IPA, 1);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let tables = Tables::new(ROOT, IPA, 0);
    // Put the retained nonidentity heap page at VA 0x2000 instead of VA.
    tables.words[512].store((ROOT + 8192) | 3, Ordering::Release);
    tables.words[1537].store((IPA + 4096) | RW, Ordering::Release);
    tables.words[1538].store(IPA | RW, Ordering::Release);
    {
        let mut root = portal.root(mm, 1).unwrap();
        let Decision::Work(grow) = root.brk(0x3000).unwrap() else {
            panic!("heap growth must produce a proposal");
        };
        // SAFETY: this VM-free substrate already installed the heap leaf above;
        // the completion is for exactly the held root's pending growth.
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
    let transfer = portal
        .begin(
            handle,
            GuestVa::new(0x2000),
            4096,
            TransferIntent::UserWrite,
            0,
        )
        .unwrap();
    let request = selected(select(&portal, &transfer, &tables))
        .request(TransferIntent::UserWrite, retained())
        .unwrap();
    let index = zone.spaces.find(mm.raw()).unwrap();
    let access = portal.space_access(1).unwrap();
    access.raise(index);
    let pending = {
        let venue = carrick_el1::memory::reservations::RootReleaseVenue::new(
            region.table(),
            access.venue().unwrap(),
        )
        .unwrap();
        let mut root = venue
            .lock_resolved(
                index.index(),
                mm,
                &view,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        root.begin_host_proposal().unwrap();
        let Decision::Work(request) = root.brk(0x2000).unwrap() else {
            panic!("heap contraction must produce a pending retirement");
        };
        request
    };
    // Match the production ordering: removed bytes are already inaccessible.
    // Both live MMs initially share fork-armed backing. Retiring this MM
    // must never zero the physical bytes visible through the peer's leaf.
    const COW: u64 = (1 << 55) | (1 << 56) | (1 << 57) | (1 << 7);
    tables.words[1538].fetch_or(COW, Ordering::AcqRel);
    peer_tables.words[1536].fetch_or(COW, Ordering::AcqRel);
    tables.words[1538].fetch_and(!1, Ordering::AcqRel);
    let wire = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = wire.submit_prepare(request).unwrap();
    let admitted = admit_service_root(&portal, wire.claim().unwrap());
    let suspension = ticket.take_prepare_suspension();
    assert!(admitted.is_none(), "ordinary UserWrite must stay excluded");
    assert!(
        matches!(suspension, Some(carrick_el1_abi::PortalPrepareSuspension::Owner(wait))
        if wait.cause() == carrick_el1_abi::PortalWaitCause::Gate)
    );
    assert_eq!(portal.root(mm, 1).unwrap().pending(), Some(pending));
    let maintenance =
        carrick_el1_abi::PortalBackingMaintenance::new(handle, pending, 0x2000).unwrap();
    assert_eq!(
        carrick_el1_abi::PortalBackingMaintenance::decode(maintenance.words()),
        Some(maintenance)
    );
    // All identity/range corruptions fail before physical selection or writes.
    for (field, value) in [
        (0, 2),
        (1, 78),
        (2, 2),
        (3, pending.generation.raw() + 1),
        (4, pending.sequence.raw() + 1),
        (5, 0x1000),
        (6, 0x4000),
        (7, 0x3000),
    ] {
        let mut words = maintenance.words();
        words[field] = value;
        if let Some(wrong) = carrick_el1_abi::PortalBackingMaintenance::decode(words) {
            assert!(
                portal.begin_backing_maintenance(wrong, 0).is_err(),
                "field {field}"
            );
        }
    }
    let copy_base = carrick_el1_abi::EL1_COW_COPY_BASE;
    let indices = carrick_mmu_core::aarch64::indices(copy_base);
    tables.words[512 + indices[1]].store((ROOT + 0x4000) | 3, Ordering::Release);
    tables.words[2048 + indices[2]].store((ROOT + 0x5000) | 3, Ordering::Release);
    for page in 0..2 {
        tables.words[2560 + indices[3] + page]
            .store(copy_base + page as u64 * 4096, Ordering::Release);
    }
    let pool = carrick_el1_abi::CowGrantPool::new();
    let resident = residency();
    // Hundreds of unrelated terminal leaves must not enlarge this scrub.
    for (lane, word) in tables.words[1539..2048].iter().enumerate() {
        word.store(
            (IPA + 0x100000 + lane as u64 * 4096) | RW,
            Ordering::Release,
        );
    }
    let arenas = [&tables, &peer_tables];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let venue = carrick_el1::cow::GuestCowVenue {
        words: &words,
        root: carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
        pool: &pool,
        residency: &resident,
        copy_window: carrick_el1::cow::CowCopyWindow::target(
            &words,
            carrick_mmu_core::aarch64::SubstrateGpa(ROOT),
        ),
        publish_executable: None,
    };
    assert_eq!(
        portal
            .begin_backing_maintenance(maintenance, 0)
            .unwrap()
            .scrub(&venue, |_, _| panic!("empty physical pool must not write"))
            .unwrap(),
        BackingMaintenanceProgress::Supply
    );
    // Physical supply is outside both root and editor custody.
    assert_eq!(portal.root(mm, 1).unwrap().pending(), Some(pending));
    let nz = |n| NonZeroU64::new(n).unwrap();
    // A supplied alias of the predecessor is not private replacement custody.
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
            .begin_backing_maintenance(maintenance, 0)
            .unwrap()
            .scrub(&venue, |_, _| panic!(
                "shared predecessor must never be scrubbed in place"
            ))
            .is_err()
    );
    {
        let excluded =
            access.raise_and_wait_for_editor(index, || panic!("service retained editor"));
        assert!(pool.revoke(&excluded, &aliased));
    }
    access.lower(index);
    let grant = pool
        .publish(
            mm.raw(),
            0xa000_0000,
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: nz(10),
                mapping_id: nz(11),
                owner_generation: nz(12),
                inventory_revision: nz(13),
            },
        )
        .unwrap();
    let mut physical = std::collections::BTreeMap::from([
        (IPA, vec![0xa5u8; 4096]),
        (grant.physical_ipa, vec![0xcdu8; 16384]),
    ]);
    let adjacent = tables.words[1537].load(Ordering::Acquire);
    words.loads.set(0);
    assert_eq!(
        portal
            .begin_backing_maintenance(maintenance, 0)
            .unwrap()
            .scrub(&venue, |source, destination| {
                assert_eq!(tables.words[1538].load(Ordering::Acquire) & 1, 0);
                assert_eq!(fork_translate(&words, ROOT, source), IPA);
                assert_eq!(
                    fork_translate(&words, ROOT, destination),
                    grant.physical_ipa
                );
                assert!(pool.authenticates_claimed(&grant));
                let mut stale = grant;
                stale.backing.owner_generation = nz(99);
                assert!(!pool.authenticates_claimed(&stale));
                let output = fork_translate(&words, ROOT, destination);
                physical.get_mut(&output).unwrap()[..4096].fill(0);
            })
            .unwrap(),
        BackingMaintenanceProgress::Complete { next: 0x3000 }
    );
    assert!(
        words.loads.get() <= 96,
        "one-page scrub walked {} descriptors",
        words.loads.get()
    );
    assert_eq!(tables.words[1537].load(Ordering::Acquire), adjacent);
    assert_eq!(tables.words[1538].load(Ordering::Acquire) & 1, 0);
    assert_eq!(fork_translate(&words, ROOT, 0x2000), grant.physical_ipa);
    let private_bytes = &physical[&grant.physical_ipa];
    assert!(private_bytes[..4096].iter().all(|byte| *byte == 0));
    assert!(private_bytes[4096..].iter().all(|byte| *byte == 0xcd));
    assert!(physical[&IPA].iter().all(|byte| *byte == 0xa5));
    let peer_read = portal
        .begin(
            portal.admitted_handle(peer_mm, 0).unwrap(),
            GuestVa::new(VA),
            4096,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();
    assert_eq!(selected(select(&portal, &peer_read, &peer_tables)).ipa, IPA);
    // The root commits only after the exact backing operation completed.
    portal
        .root(mm, 1)
        .unwrap()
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
    assert!(portal.begin_backing_maintenance(maintenance, 0).is_err());
    access.lower(index);
    // Regrowth revalidates the replacement, never the peer's old physical page.
    let grow = match portal.root(mm, 1).unwrap().brk(0x3000).unwrap() {
        Decision::Work(grow) => grow,
        _ => panic!("regrowth proposal"),
    };
    tables.words[1538].fetch_or(1, Ordering::AcqRel);
    portal
        .root(mm, 1)
        .unwrap()
        .complete(unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                grow,
                ReservationBackingReceipt {
                    receipt: 3,
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
            .unwrap()
        })
        .unwrap();
    assert_eq!(fork_translate(&words, ROOT, 0x2000), grant.physical_ipa);
    assert_eq!(private_bytes[..4096], [0; 4096]);
    let retirement = match portal.root(mm, 1).unwrap().brk(0x2000).unwrap() {
        Decision::Work(request) => request,
        _ => panic!("second retirement"),
    };
    access.raise(index);
    assert!(
        portal.begin_backing_maintenance(maintenance, 0).is_err(),
        "same VA after regrowth must not accept the predecessor's request"
    );
    portal.root(mm, 1).unwrap().refuse(retirement).unwrap();
    access.lower(index);
}

/// The Linux portal's child-tid write over the neutral guest COW fixtures:
/// the copy supplies an empty COW pool before writing (moved from
/// `carrick-el1`'s COW tests so that crate needs no Linux dev-dependency).
mod native_child_tid_cow {
    use crate::mm_portal::test_support::{Region, admit_kind, nodes};
    use carrick_el1::cow::test_support::*;
    use carrick_el1::cow::{CowCopyWindow, GuestCowVenue, resolve_guest_cow};
    use carrick_el1::fault::{CowResolver, NoopPreparedResolver};
    use carrick_el1_abi::{COW_GRANT_SIZE, CowDecline, CowGrantPool, FrameGrantResidencyTable};
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_sched_core::AddressSpaces;

    #[test]
    fn native_child_tid_copy_supplies_its_empty_cow_pool_before_writing() {
        use carrick_core::mm::transaction::{
            SelectionVenues, UserWriteError, UserWriteRequest, UserWriteVenue,
        };
        use carrick_core::mm::transfer::ValidatedChunk;
        use carrick_el1_abi::{Aarch64ParkedContext, PortalGrantWindow};

        struct TypedCow<'a> {
            arena: &'a Arena,
            memory: &'a Memory,
            pool: &'a CowGrantPool,
            residency: &'a FrameGrantResidencyTable,
            /// The next resolution is refused: the selection fails after
            /// its supply crossed.
            refuse: bool,
        }
        impl CowResolver for TypedCow<'_> {
            fn resolve_cow(&mut self, _: u64, _: u64, _: u64) -> bool {
                panic!("the owner must retain the typed supply outcome")
            }
            fn resolve_cow_outcome(
                &mut self,
                root: u64,
                mm: u64,
                far: u64,
            ) -> carrick_el1::fault::CowResolution {
                if self.refuse {
                    return carrick_el1::fault::handle_cow_outcome(
                        Err(carrick_el1::cow::CowError::Refused),
                        &mut None,
                    );
                }
                let words = self.arena.words();
                let outcome = resolve_guest_cow(
                    &GuestCowVenue {
                        publish_executable: None,
                        words: &words,
                        root: SubstrateGpa(root & PA),
                        pool: self.pool,
                        residency: self.residency,
                        copy_window: CowCopyWindow::target(&words, SubstrateGpa(root & PA)),
                    },
                    mm,
                    far,
                    |from, to| self.memory.copy_through(self.arena, from, to),
                    || {},
                );
                carrick_el1::fault::handle_cow_outcome(outcome, &mut None)
            }
        }
        struct CopyVenue<'a> {
            cow: TypedCow<'a>,
            prepared: NoopPreparedResolver,
            spaces: &'a AddressSpaces,
            refuse: bool,
            no_progress: bool,
            select_fails: bool,
            supplied: usize,
            copied: usize,
            settled: usize,
        }
        impl<'a> UserWriteVenue<Aarch64ParkedContext> for CopyVenue<'a> {
            type Prepared = NoopPreparedResolver;
            type Cow = TypedCow<'a>;
            type Error = ();
            fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
                let residency = self.cow.residency;
                SelectionVenues {
                    prepared: &mut self.prepared,
                    cow: &mut self.cow,
                    residency,
                    slot: 0,
                }
            }
            fn settle_completions(
                &mut self,
                request: &UserWriteRequest<'_>,
            ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
                assert_eq!(request.handle.mm().raw(), MM);
                self.settled += 1;
                Ok(())
            }
            fn supply_cow(
                &mut self,
                window: PortalGrantWindow,
            ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
                self.supplied += 1;
                assert_eq!(window.operation.mm.raw(), MM);
                assert_eq!(window.fault_page, VA);
                assert_eq!(window.range.len(), 4096);
                // Physical supply cannot run while the selection retains an editor.
                let index = self.spaces.find(MM).unwrap();
                let editor = self
                    .spaces
                    .try_begin_edit(
                        index,
                        MM,
                        carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                    )
                    .unwrap();
                drop(editor);
                if self.refuse {
                    return Err(().into());
                }
                if self.no_progress {
                    return if self.supplied <= 2 {
                        Ok(())
                    } else {
                        Err(().into())
                    };
                }
                self.cow.pool.publish(MM, GRANT, backing()).unwrap();
                self.cow.refuse = self.select_fails;
                Ok(())
            }
            fn copy(
                &mut self,
                fence: &ValidatedChunk<'_, Aarch64ParkedContext>,
                bytes: &[u8],
            ) -> bool {
                let selected = fence.selected();
                assert_eq!(selected.handle().mm().raw(), MM);
                assert_eq!(selected.va.raw(), VA);
                assert_eq!(selected.ipa, GRANT);
                assert_eq!(bytes.len(), 4);
                let index = self.spaces.find(MM).unwrap();
                assert!(
                    self.spaces
                        .try_begin_edit(
                            index,
                            MM,
                            carrick_sched_core::EditorHolder::from_worker(1).unwrap()
                        )
                        .is_none()
                );
                self.cow.memory.0.borrow_mut().get_mut(&GRANT).unwrap()[..bytes.len()]
                    .copy_from_slice(bytes);
                self.copied += 1;
                true
            }
        }
        for (refuse, no_progress, select_fails) in [
            (true, false, false),
            (false, true, false),
            (false, false, false),
            (false, false, true),
        ] {
            let (arena, memory) = forked(true);
            let parent = memory.page(OLD);
            let pool = CowGrantPool::new();
            // A parent grant cannot satisfy the selected child's demand.
            pool.publish(MM + 1, GRANT + COW_GRANT_SIZE, backing())
                .unwrap();
            let region = Region::new();
            let spaces = AddressSpaces::new();
            let mm = admit_kind(&region, &spaces, MM, ROOT | ASID, 4, 0, false);
            let view = nodes(&region);
            let portal = crate::mm_portal::MmPortal::new(nz(1), region.table(), &spaces, &view);
            let residency = residency_table();
            let mut venue = CopyVenue {
                cow: TypedCow {
                    arena: &arena,
                    memory: &memory,
                    pool: &pool,
                    residency: &residency,
                    refuse: false,
                },
                prepared: NoopPreparedResolver,
                spaces: &spaces,
                refuse,
                no_progress,
                select_fails,
                supplied: 0,
                copied: 0,
                settled: 0,
            };
            let tid = 2_u32.to_ne_bytes();
            let result = portal.write_user_bytes(
                UserWriteRequest {
                    handle: portal.admitted_handle(mm, 0).unwrap(),
                    address: carrick_guest_arch::UserVa::new(VA),
                    bytes: &tid,
                    slot: carrick_guest_arch::SlotId::new(0),
                },
                &arena.words(),
                &mut venue,
            );
            assert_eq!(
                result,
                if refuse {
                    Err(UserWriteError::Mechanics(()))
                } else if no_progress {
                    Err(UserWriteError::Busy)
                } else if select_fails {
                    Err(UserWriteError::Owner(
                        carrick_core::mm::transaction::MmError::Core,
                    ))
                } else {
                    Ok(())
                }
            );
            assert_eq!(venue.supplied, 1);
            assert_eq!(
                venue.copied,
                usize::from(!refuse && !no_progress && !select_fails)
            );
            // Every selection is followed by the venue's settlement, the one
            // that fails after its supply crossed included (#2716): the host
            // holds that supply's grant as pending until it is rung.
            assert_eq!(venue.settled, if refuse { 1 } else { 2 });
            assert_eq!(
                pool.declined()[CowDecline::PoolEmpty as usize],
                if no_progress { 2 } else { 1 }
            );
            assert_eq!(pool.ready(MM + 1).count(), 1);
            assert_eq!(memory.page(OLD), parent, "the parent bytes remain private");
            if !refuse && !no_progress && !select_fails {
                assert_eq!(&memory.page(GRANT)[..4], &tid);
            }
        }
    }
}

#[test]
fn untouched_copyout_selects_backing_supply_without_copying() {
    copy_preparation_selects_backing(false);
}

#[test]
fn readonly_copyin_preparation_selects_once_then_accepts_resident_input() {
    copy_preparation_selects_backing(true);
}

fn copy_preparation_selects_backing(read: bool) {
    use carrick_core::mm::transaction::{
        SelectionVenues, UserWriteError, UserWriteRequest, UserWriteTarget, UserWriteVenue,
    };
    struct SupplyVenue<'a> {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: &'a FrameGrantResidencyTable,
        window: Option<carrick_el1_abi::PortalGrantWindow>,
    }
    impl UserWriteVenue<carrick_el1_abi::Aarch64ParkedContext> for SupplyVenue<'_> {
        type Prepared = NoopPreparedResolver;
        type Cow = NoopCowResolver;
        type Error = ();
        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency: self.residency,
                slot: 0,
            }
        }
        fn settle_completions(
            &mut self,
            _: &UserWriteRequest<'_>,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            Ok(())
        }
        fn supply_cow(
            &mut self,
            _: carrick_el1_abi::PortalGrantWindow,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            panic!("not COW")
        }
        fn supply_backing(
            &mut self,
            window: carrick_el1_abi::PortalGrantWindow,
        ) -> Option<Result<(), carrick_core::mm::transaction::VenueRefusal<()>>> {
            assert!(
                self.window.replace(window).is_none(),
                "one selection, one physical request"
            );
            Some(Err(().into()))
        }
        fn copy(
            &mut self,
            _: &carrick_core::mm::transfer::ValidatedChunk<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
            _: &[u8],
        ) -> bool {
            panic!("preparation cannot publish guest output")
        }
    }
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view);
    let tables = Tables::new(ROOT, IPA, 0);
    let residency = residency();
    let mut venue = SupplyVenue {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: &residency,
        window: None,
    };
    let result = if read {
        portal.prepare_user_read(
            UserWriteTarget {
                handle: portal.admitted_handle(mm, 0).unwrap(),
                address: carrick_guest_arch::UserVa::new(VA),
                len: carrick_guest_arch::GuestLen::new(8),
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &tables.live(&CallerInvalidatesAsid),
            &mut venue,
        )
    } else {
        portal.prepare_user_write(
            UserWriteTarget {
                handle: portal.admitted_handle(mm, 0).unwrap(),
                address: carrick_guest_arch::UserVa::new(VA),
                len: carrick_guest_arch::GuestLen::new(8),
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &tables.live(&CallerInvalidatesAsid),
            &mut venue,
        )
    };
    assert_eq!(
        result,
        Err(UserWriteError::Mechanics(())),
        "untouched memory needs physical supply, never EFAULT"
    );
    let window = venue.window.unwrap();
    assert_eq!(window.operation.mm, mm);
    assert_eq!(window.fault_page, VA);
    if !read {
        return;
    }
    // Complete the one physical supply by publishing a readable, nonwritable
    // leaf through the fixture's retained primary-table storage. Preparation
    // must subsequently select it with UserRead, without COW or guest writes.
    let resident = Tables::new(ROOT, IPA, 1);
    tables.words[1536].store(
        resident.words[1536].load(Ordering::Relaxed) | (1 << 7),
        Ordering::Relaxed,
    );
    assert_eq!(
        portal.prepare_user_read(
            UserWriteTarget {
                handle: portal.admitted_handle(mm, 0).unwrap(),
                address: carrick_guest_arch::UserVa::new(VA),
                len: carrick_guest_arch::GuestLen::new(8),
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &tables.live(&CallerInvalidatesAsid),
            &mut venue,
        ),
        Ok(()),
    );
}

#[test]
fn owed_page_transfer_settles_before_supply() {
    use carrick_core::mm::transaction::{
        OwedSettlement, SelectionVenues, UserWriteError, UserWriteRequest, UserWriteTarget,
        UserWriteVenue, VenueRefusal,
    };
    use carrick_el1::memory::reservations::Decision;
    use carrick_el1_abi::{
        Aarch64ParkedContext, ChunkAcknowledgement, OwedReturnRetirement, PortalGrantWindow,
        PortalWaitCause, ReservationBackingReceipt, ReservationCompletion, ReturnJournal,
        ReturnSettlementRequest, SettlementBound,
    };

    struct NoBacking;
    impl OwedReturnRetirement for NoBacking {
        type Prepared = ();
        type Error = core::convert::Infallible;

        fn prepare(&mut self, _: &ReturnSettlementRequest) -> Result<(), Self::Error> {
            Ok(())
        }

        fn apply(&mut self, (): ()) {}
    }

    struct TransferVenue<'a, F> {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: &'a FrameGrantResidencyTable,
        settle: F,
        settlements: usize,
        selections: usize,
        window: Option<PortalGrantWindow>,
    }

    impl<F: FnMut() -> OwedSettlement> UserWriteVenue<Aarch64ParkedContext> for TransferVenue<'_, F> {
        type Prepared = NoopPreparedResolver;
        type Cow = NoopCowResolver;
        type Error = ();

        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            self.selections += 1;
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency: self.residency,
                slot: 0,
            }
        }

        fn settle_completions(&mut self, _: &UserWriteRequest<'_>) -> Result<(), VenueRefusal<()>> {
            Ok(())
        }

        fn settle_owed_returns(&mut self) -> OwedSettlement {
            self.settlements += 1;
            assert_eq!(self.settlements, 1, "one settlement attempt per page");
            (self.settle)()
        }

        fn supply_cow(&mut self, _: PortalGrantWindow) -> Result<(), VenueRefusal<()>> {
            panic!("discarded anonymous memory needs backing");
        }

        fn supply_backing(
            &mut self,
            window: PortalGrantWindow,
        ) -> Option<Result<(), VenueRefusal<()>>> {
            assert_eq!(
                self.settlements, 1,
                "settlement must precede backing supply"
            );
            assert_eq!(self.window.replace(window), None, "one backing request");
            Some(Err(().into()))
        }

        fn copy(
            &mut self,
            _: &carrick_core::mm::transfer::ValidatedChunk<'_, Aarch64ParkedContext>,
            _: &[u8],
        ) -> bool {
            panic!("preparation cannot publish guest output");
        }
    }

    for (answer, clear_journal) in [
        (OwedSettlement::Settled, true),
        (OwedSettlement::Settled, false),
        (OwedSettlement::NotNow(PortalWaitCause::Reservations), false),
        (OwedSettlement::Unavailable, false),
    ] {
        let region = Region::new();
        let zone = region.zone();
        let mm = admit_notified(&region, 77, ROOT, 1, 0);
        let view = nodes(&region);
        let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
            .with_zone(zone)
            .unwrap();
        let handle = portal.admitted_handle(mm, 0).unwrap();
        // The zero leaf models completed descriptor retirement.
        let tables = Tables::new(ROOT, IPA, 0);
        {
            let mut root = portal.root(mm, 0).unwrap();
            let range = ReservationRange::new(VA, VA + 4096).unwrap();
            let Decision::Work(request) = root.discard_range(range).unwrap() else {
                panic!("discard must propose a return");
            };
            let slot = root.reserve_return(request.range).unwrap();
            // SAFETY: the fixture already has the discarded leaf retired.
            let completion = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    ReservationBackingReceipt {
                        receipt: request.sequence.raw(),
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            root.complete_deferring_return(completion, slot).unwrap();
            assert!(root.owed_return_at(VA));
        }

        let observe_reservations = || {
            portal
                .observe_wait(handle, PortalWaitCause::Reservations)
                .unwrap()
                .unwrap()
        };
        let reservations_at_settlement = core::cell::Cell::new(None);
        let residency = residency();
        let mut venue = TransferVenue {
            prepared: NoopPreparedResolver,
            cow: NoopCowResolver,
            residency: &residency,
            settle: || {
                if let OwedSettlement::NotNow(_) = answer {
                    // Selection releases precede this crossing. The park must
                    // cite the revision current when the venue is called.
                    reservations_at_settlement.set(Some(observe_reservations()));
                }
                if clear_journal {
                    let mut root = portal.root(mm, 0).unwrap();
                    let request = root.owed_returns().unwrap();
                    // As in the fork settlement test, model physical retirement
                    // under a fixture exclusion, then acknowledge the real journal.
                    let fixture = Box::new(AddressSpaces::new());
                    let excluded = fixture.unpublished(mm.raw()).unwrap();
                    let settled = request
                        .retire_and_apply(&excluded, SettlementBound::WholeRequest, &mut NoBacking)
                        .unwrap()
                        .unwrap();
                    let [chunk] =
                        <[_; 1]>::try_from(settled.into_chunks().collect::<Vec<_>>()).unwrap();
                    assert_eq!(
                        root.acknowledge_chunk(chunk),
                        Ok(ChunkAcknowledgement::Freed)
                    );
                }
                answer
            },
            settlements: 0,
            selections: 0,
            window: None,
        };
        let result = portal.prepare_user_write(
            UserWriteTarget {
                handle,
                address: carrick_guest_arch::UserVa::new(VA),
                len: carrick_guest_arch::GuestLen::new(8),
                slot: carrick_guest_arch::SlotId::new(0),
            },
            &tables.live(&CallerInvalidatesAsid),
            &mut venue,
        );

        let expected = match answer {
            OwedSettlement::Settled if clear_journal => Err(UserWriteError::Mechanics(())),
            OwedSettlement::NotNow(cause) => {
                let observed = reservations_at_settlement.get().unwrap();
                assert_eq!(observed.cause(), cause);
                assert_eq!(
                    observe_reservations().revision(),
                    observed.revision(),
                    "settlement must not publish the release it parks on"
                );
                Err(UserWriteError::Owner(MmError::Wait(observed)))
            }
            OwedSettlement::Settled | OwedSettlement::Unavailable => Err(UserWriteError::Busy),
        };
        assert_eq!(
            result, expected,
            "{answer:?}, clear journal = {clear_journal}"
        );
        assert_eq!(venue.settlements, 1);
        assert_eq!(
            portal.root(mm, 0).unwrap().owed_return_at(VA),
            !clear_journal
        );
        assert_eq!(
            venue.selections,
            if answer == OwedSettlement::Settled {
                2
            } else {
                1
            }
        );
        assert_eq!(
            venue
                .window
                .map(|window| (window.operation.mm, window.fault_page)),
            clear_journal.then_some((mm, VA)),
        );
    }
}

/// #1478 (slice 1 of #1369), through the production in-ring entry: an
/// owner's `munmap` of resident EL1-private pages journals an owed return,
/// and the next `mmap(NULL)` (musl's stdout buffer in the signed
/// first-touch child) is served in ring outside the owed range instead of
/// being refused `Busy` and forwarded to a venue a ring-owned child lacks.
/// A peer MM's journal is its own: the peer still reuses its unmapped VA.
#[test]
fn owner_munmap_then_mmap_null_places_outside_owed_return_in_ring() {
    use carrick_el1::memory::{DelegatedAnonymous, serve_delegated_anonymous};
    use carrick_el1_abi::{Counters, CurrentTask, TrapFrame};
    use carrick_mmu_core::aarch64::GuestLeafPublication;
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        TableWindow, execute_descriptor_op,
    };
    use carrick_sched_core::spaces::notification::SpaceAccess;

    const PEER_ROOT: u64 = ROOT + 0x30_0000;
    let region = Region::new();
    let spaces = AddressSpaces::new();
    let owner = admit(&region, &spaces, 77, ROOT, 2, 0);
    let peer = admit(&region, &spaces, 78, PEER_ROOT, 2, 0);
    let view = nodes(&region);
    let owner_tables = Tables::new(ROOT, IPA, 0);
    let peer_tables = Tables::new(PEER_ROOT, 0, 0);
    let supply = Tables::new(ROOT + 0x20_0000, 0, 0);
    let nz = |v| NonZeroU64::new(v).unwrap();
    // Two resident EL1-private RW pages at VA in the owner only.
    let prepared = execute_descriptor_op(
        &owner_tables.live(&CallerInvalidatesAsid),
        SubstrateGpa(ROOT),
        DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: VA,
                ipa: IPA,
                len: 8192,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(VA, 8192),
            backing: BackingIdentity {
                frame_id: nz(1),
                mapping_id: nz(2),
                owner_generation: nz(3),
                inventory_revision: nz(4),
            },
        },
        &TableGrants::NONE,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(prepared, DescriptorOutcome::Applied(_)),
        "{prepared:?}"
    );
    let arenas = [&owner_tables, &peer_tables, &supply];
    let counters = Box::new(Counters::default());
    let syscall = |mm_key: u64, nr: u64, args: [u64; 6]| {
        let task = CurrentTask::new();
        task.execution.task.store(mm_key + 100, Ordering::Relaxed);
        task.mm.thread_generation.store(1, Ordering::Relaxed);
        task.mm.key.store(mm_key, Ordering::Relaxed);
        let mut frame = TrapFrame {
            slot: 0,
            elr: 0x40004,
            ..TrapFrame::default()
        };
        frame.x[..6].copy_from_slice(&args);
        frame.x[8] = nr;
        let mut editor = ForkAnonymousEditor {
            arenas: &arenas,
            pool: TableWindow {
                words: supply.words.as_ptr().cast_mut(),
                physical_base: supply.base,
                byte_len: supply.words.len() * 8,
            },
        };
        let route = serve_delegated_anonymous(
            &mut frame,
            &counters,
            &task,
            SpaceAccess::source_free(&spaces),
            region.table(),
            &mut editor,
            None,
        );
        (route, frame.x[0] as i64)
    };
    const MUNMAP: u64 = 215;
    const MMAP: u64 = 222;
    // PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, no fd.
    let mmap_null = |len: u64| [0, len, 3, 0x22, u64::MAX, 0];
    let owed = ReservationRange::new(VA, VA + 8192).unwrap();
    let owed_rows = |mm| {
        let index = spaces.find(mm).unwrap().index();
        let key = ReservationMm::new(mm).unwrap();
        let root = region
            .table()
            .lock_el1_resolved(index, key, &view, 0)
            .unwrap();
        let mut rows = Vec::new();
        root.observe_deferred_returns(&mut |row| rows.push(row.range));
        rows
    };

    // The owner's munmap retires resident leaves in ring: an owed return.
    assert_eq!(
        syscall(77, MUNMAP, [VA, 8192, 0, 0, 0, 0]),
        (DelegatedAnonymous::Served, 0)
    );
    assert_eq!(owed_rows(77), [owed]);
    // mmap(NULL) of the same size: served in ring, outside the owed range.
    let (route, placed) = syscall(77, MMAP, mmap_null(8192));
    assert_eq!(route, DelegatedAnonymous::Served, "placed={placed:#x}");
    let placed = placed as u64;
    assert!(
        placed + 8192 <= owed.start() || owed.end() <= placed,
        "{placed:#x} overlaps owed {owed:?}"
    );
    // A smaller request that fits the owed hole still routes around it.
    let (route, small) = syscall(77, MMAP, mmap_null(4096));
    assert_eq!(route, DelegatedAnonymous::Served, "placed={small:#x}");
    assert!(
        small as u64 >= owed.end(),
        "{small:#x} inside owed {owed:?}"
    );
    assert_eq!(
        owed_rows(77),
        [owed],
        "placement must not settle the return"
    );
    // The peer's lazy unmap owes nothing; it reuses its own VA.
    assert_eq!(
        syscall(78, MUNMAP, [VA, 8192, 0, 0, 0, 0]),
        (DelegatedAnonymous::Served, 0)
    );
    assert!(owed_rows(78).is_empty());
    assert_eq!(
        syscall(78, MMAP, mmap_null(8192)),
        (DelegatedAnonymous::Served, VA as i64)
    );
    let _ = (owner, peer);
}

#[test]
fn copyin_mapping_change_retains_selected_owner_retry_and_redispatches_once() {
    use carrick_core::mm::transaction::{
        SelectionVenues, UserWriteError, UserWriteRequest, UserWriteTarget, UserWriteVenue,
    };
    use carrick_el1_abi::{Aarch64ParkedContext, PortalGrantWindow, PortalWaitCause};
    use carrick_sched_core::object_wait::{OperationToken, OwnedObjectWakeEffects};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    use carrick_sched_core::{BoundedSpin, ThreadIdentity};

    struct ChangeVenue<'a> {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: &'a FrameGrantResidencyTable,
        change: &'a mut dyn FnMut(),
        observe: &'a dyn Fn() -> u64,
        sampled_revision: Option<u64>,
        selections: usize,
    }
    impl UserWriteVenue<Aarch64ParkedContext> for ChangeVenue<'_> {
        type Prepared = NoopPreparedResolver;
        type Cow = NoopCowResolver;
        type Error = ();
        fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
            self.sampled_revision = Some((self.observe)());
            self.selections += 1;
            SelectionVenues {
                prepared: &mut self.prepared,
                cow: &mut self.cow,
                residency: self.residency,
                slot: 0,
            }
        }
        fn settle_completions(
            &mut self,
            _: &UserWriteRequest<'_>,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            panic!("read preparation has no output completion")
        }
        fn settle_preparation(
            &mut self,
            _: &UserWriteTarget,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            if self.selections == 1 {
                (self.change)();
            }
            Ok(())
        }
        fn supply_cow(
            &mut self,
            _: PortalGrantWindow,
        ) -> Result<(), carrick_core::mm::transaction::VenueRefusal<()>> {
            panic!("resident readable input needs no supply")
        }
        fn copy(
            &mut self,
            _: &carrick_core::mm::transfer::ValidatedChunk<'_, Aarch64ParkedContext>,
            _: &[u8],
        ) -> bool {
            panic!("read preparation cannot copy output")
        }
    }
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
        .with_zone(zone)
        .unwrap();
    let handle = portal.admitted_handle(mm, 0).unwrap();
    let source = zone
        .space_entry(NonZeroU64::new(mm.raw()).unwrap())
        .unwrap()
        .notifications(handle.incarnation())
        .unwrap();
    let observe = || source.observe(SpaceWaitCause::Reservations).revision();
    let mut change = || {
        // A real reservation publication advances the mapping generation
        // between SELECT and REVALIDATE, while leaving the input readable.
        portal
            .root(mm, 1)
            .unwrap()
            .insert_opaque_backed(
                ReservationRange::new(VA + 8192, VA + 12288).unwrap(),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::PRIVATE,
                None,
            )
            .unwrap();
    };
    let residency = residency();
    let mut venue = ChangeVenue {
        prepared: NoopPreparedResolver,
        cow: NoopCowResolver,
        residency: &residency,
        change: &mut change,
        observe: &observe,
        sampled_revision: None,
        selections: 0,
    };
    let tables = Tables::new(ROOT, IPA, 1);
    let words = tables.live(&CallerInvalidatesAsid);
    let target = UserWriteTarget {
        handle,
        address: carrick_guest_arch::UserVa::new(VA),
        len: carrick_guest_arch::GuestLen::new(8),
        slot: carrick_guest_arch::SlotId::new(0),
    };
    let result = portal.prepare_user_read(target, &words, &mut venue);
    let Err(UserWriteError::Owner(MmError::Wait(wait))) = result else {
        panic!("mapping change must retain selected owner notification, got {result:?}");
    };
    assert_eq!(wait.handle(), handle);
    assert_eq!(wait.cause(), PortalWaitCause::Reservations);
    let revision = venue.sampled_revision.unwrap();
    assert_eq!(wait.revision(), revision);
    assert_eq!(venue.selections, 1, "no local retry loop");
    assert!(source.observe(SpaceWaitCause::Reservations).revision() > revision);
    let slots = region.portal_slots();
    assert!(slots.bind_carrier(handle.carrier()));
    let enrollment = slots.authenticate_wait(zone, wait).unwrap();
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 101,
            serial: 1001,
            mm: mm.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    let delivered = core::cell::RefCell::new(Vec::new());
    let complete = |owned: OwnedObjectWakeEffects<'_, Aarch64ParkedContext>| {
        let _ = owned.deliver_handbacks(&mut |r| delivered.borrow_mut().push(r));
    };
    // Delay queue admission, so the changed pre-selection observation must
    // retain its owned operation until admission releases and probes it once.
    let queue = zone
        .object_wait_with_completion(
            source.key(SpaceWaitCause::Reservations),
            &BoundedSpin(0),
            &complete,
        )
        .unwrap();
    enrollment
        .park_host(record, OperationToken::new(701, 11).unwrap(), &complete)
        .unwrap();
    assert!(delivered.borrow().is_empty());
    drop(queue);
    assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
    let operation = unsafe { zone.record(record).take_object_operation() }.unwrap();
    assert_eq!(operation.index(), 701);
    assert_eq!(portal.prepare_user_read(target, &words, &mut venue), Ok(()));
    assert_eq!(venue.selections, 2, "one wake and one redispatch");
    assert_eq!(delivered.borrow().len(), 1, "no duplicate wake");
    zone.free_record(record);

    // This time the real owner publication happens after queue enrollment.
    // The held reservation root is the producer, rather than queue admission.
    delivered.borrow_mut().clear();
    let mut held = portal.root(mm, 1).unwrap();
    let revision = source.observe(SpaceWaitCause::Reservations).revision();
    let result = portal.prepare_user_read(target, &words, &mut venue);
    let Err(UserWriteError::Owner(MmError::Wait(wait))) = result else {
        panic!("held reservation root must supply its real owner wait, got {result:?}");
    };
    assert_eq!(wait.handle(), handle);
    assert_eq!(wait.cause(), PortalWaitCause::Reservations);
    assert_eq!(wait.revision(), revision);
    assert_eq!(venue.selections, 2, "root refusal precedes selection");
    let record = zone
        .alloc_record(ThreadIdentity {
            tid: 102,
            serial: 1002,
            mm: mm.raw(),
            file_table: 1,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 0,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    slots
        .authenticate_wait(zone, wait)
        .unwrap()
        .park_host(record, OperationToken::new(702, 12).unwrap(), &complete)
        .unwrap();
    assert!(
        delivered.borrow().is_empty(),
        "a free queue cannot manufacture readiness"
    );
    held.insert_opaque_backed(
        ReservationRange::new(VA + 16384, VA + 20480).unwrap(),
        ReservationProtection::READ,
        ReservationNodeFlags::PRIVATE,
        None,
    )
    .unwrap();
    assert!(
        delivered.borrow().is_empty(),
        "publication retains exclusion until owner release"
    );
    drop(held);
    zone.take_completion_handbacks(&BoundedSpin(0), &mut |record| {
        delivered.borrow_mut().push(record)
    });
    assert_eq!(*delivered.borrow(), [zone.record_ref(record)]);
    assert_eq!(
        unsafe { zone.record(record).take_object_operation() }
            .unwrap()
            .index(),
        702,
    );
    assert_eq!(portal.prepare_user_read(target, &words, &mut venue), Ok(()));
    assert_eq!(
        venue.selections, 3,
        "release permits one successful redispatch"
    );
    assert_eq!(
        delivered.borrow().len(),
        1,
        "owner release wakes exactly once"
    );
    zone.take_completion_handbacks(&BoundedSpin(0), &mut |_| panic!("duplicate handback"));
    zone.free_record(record);
}

/// Witness 5 (#3633, ARM maintenance): `begin_backing_maintenance` enters as a
/// `Passing` editor under a raised host pause AND a set fork-intent marker,
/// preserves the marker across the borrow, and releases cleanly.
#[test]
fn arm_backing_maintenance_passes_under_host_pause_and_fork_intent() {
    use carrick_el1::memory::reservations::{Decision, RootReleaseVenue};
    use carrick_el1_abi::{
        PortalBackingMaintenance, ReservationBackingReceipt, ReservationCompletion,
    };
    let region = Region::new();
    let zone = region.zone();
    let mm = admit_notified(&region, 77, ROOT, 1, 0);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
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

    let forker = carrick_sched_core::RecordId::from_raw(3).unwrap();
    assert!(
        zone.spaces
            .plant_fork_intent_for_test(index, mm.raw(), forker, 5)
    );
    assert!(zone.spaces.has_fork_intent(index));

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

/// Witness 5 (#3633, ARM fork abort + loaned fork intent lifecycle):
/// - `prepare_and_publish_loaned_fork_with_intent` marks intent under its held
///   editor on `RebaseOutgrewLoan` and clears intent atomically under its
///   publish hold when the rerun succeeds.
/// - `UnpublishedEl1Child::abort` enters as a `Passing` editor under a foreign
///   fork-intent marker without quarantining, restoring the parent leaf and
///   preserving the foreign intent marker.
#[test]
fn arm_unpublished_child_abort_passes_under_foreign_fork_intent_and_loaned_fork_intent_lifecycle() {
    use carrick_sched_core::{AffinitySource, ForkIntentSlot, ThreadIdentity};

    let mut region = Region::new();
    region.add_bank();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let parent_index = zone.spaces.find(parent.raw()).unwrap();

    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let child_index = zone
        .spaces
        .publish_closed(78, child.base, child.base)
        .unwrap();
    let mut root = portal.root(parent, 0).unwrap();
    let request = carrick_el1_abi::PortalForkRequest {
        operation: carrick_el1_abi::PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm: carrick_el1_abi::ReservationMm::new(78).unwrap(),
        child_tables: carrick_el1_abi::PortalForkTableArena::new(
            child.base,
            child.words.len() as u64 * 8,
        )
        .unwrap(),
        parent_tables: carrick_el1_abi::PortalForkTableArena::new(
            supply.base,
            supply.words.len() as u64 * 8,
        )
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
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let original = parent_tables.words[1536].load(Ordering::Acquire);

    let forker = zone
        .alloc_record(ThreadIdentity {
            tid: 601,
            serial: 601,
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

    // Simulate a sibling edit during stock crossing.
    let _ = portal
        .root(parent, 0)
        .unwrap()
        .next_transfer_sequence()
        .unwrap();

    let err = portal
        .prepare_and_publish_loaned_fork_with_intent(
            request,
            ForkScratch::new(request, 0).unwrap(),
            &words,
            no_cow(),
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
    assert!(intent_slot.is_marked());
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
    // and clears active_editor wholly to zero under the publish hold.
    let scratch = ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap();
    let mut unpublished = portal
        .prepare_and_publish_loaned_fork_with_intent(
            request,
            scratch,
            &words,
            no_cow(),
            0,
            &mut intent_slot,
        )
        .expect("marked fork must win under its own intent and publish");
    assert!(!intent_slot.is_marked());
    assert!(zone.spaces.is_editor_word_clear(parent_index));

    // Plant a foreign fork intent on parent before aborting unpublished child.
    let foreign = carrick_sched_core::RecordId::from_raw(9).unwrap();
    assert!(
        zone.spaces
            .plant_fork_intent_for_test(parent_index, parent.raw(), foreign, 17)
    );
    unpublished
        .abort(&portal, &words, 0)
        .expect("passing unpublished child abort must succeed under foreign fork intent");
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
    assert!(zone.spaces.has_fork_intent(parent_index));
    assert_eq!(zone.spaces.active_editor(parent_index), None);
    zone.spaces.clear_fork_intent_for_test(parent_index);
    zone.free_record(forker);
}

/// Which side of a never-published child an owed abort meets held (#3708).
#[derive(Clone, Copy, Debug)]
enum ClosedChildHold {
    Editor,
    Root,
}

/// #3708, on the ARM owner MMU through the production
/// `UnpublishedEl1Child::abort` both native services call: an abort that
/// meets the never-published child's editor or root held answers
/// `MmError::Wait` on that child's own release source, observed before the
/// probe, never a bare `Busy` nothing could enrol on. The abort changes
/// nothing; the holder makes progress and its release moves the observed
/// revision (the enrolment's wake edge); the rerun then aborts: wait once,
/// then success.
#[test]
fn arm_owed_child_abort_names_the_held_childs_release() {
    for hold in [ClosedChildHold::Editor, ClosedChildHold::Root] {
        owed_child_abort_names_the_held_childs_release(hold);
    }
}

fn owed_child_abort_names_the_held_childs_release(hold: ClosedChildHold) {
    use carrick_el1_abi::PortalWaitCause;
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let mut region = Region::new();
    region.add_bank();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        &zone.spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let original = parent_tables.words[1536].load(Ordering::Acquire);
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    let forked = parent_tables.words[1536].load(Ordering::Acquire);
    assert!(carrick_mmu_core::aarch64::terminal_descriptor_is_fork_cow(
        forked
    ));
    let child_mm = request.child_mm;
    let child_index = zone.spaces.find(child_mm.raw()).unwrap();
    let source = zone
        .space_entry(NonZeroU64::new(child_mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .expect("the fork copy admits the closed child's release source");
    let holder = carrick_sched_core::EditorHolder::from_worker(2).unwrap();
    let (cause, held_editor, held_root) = match hold {
        ClosedChildHold::Editor => (
            PortalWaitCause::Editor,
            Some(
                portal
                    .space_access(2)
                    .unwrap()
                    .try_begin_closed_child_edit(child_index, child_mm.raw(), holder)
                    .expect("another lane holds the closed child's editor"),
            ),
            None,
        ),
        ClosedChildHold::Root => (
            PortalWaitCause::Reservations,
            None,
            Some(portal.child_root(child_mm, 2).unwrap()),
        ),
    };
    let wait = match unpublished.abort(&portal, &words, 0) {
        Err(MmError::Wait(wait)) => wait,
        other => panic!("{hold:?}: a held closed child must name its release, got {other:?}"),
    };
    assert_eq!(wait.cause(), cause, "{hold:?}");
    assert_eq!(
        wait.handle().mm(),
        child_mm,
        "{hold:?}: the child's own source"
    );
    let space_cause = match hold {
        ClosedChildHold::Editor => SpaceWaitCause::Editor,
        ClosedChildHold::Root => SpaceWaitCause::Reservations,
    };
    assert_eq!(
        source.observe(space_cause).revision(),
        wait.revision(),
        "{hold:?}: the abort observed the source before its probe"
    );
    // Not now: the refused abort changed nothing.
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), forked);
    assert!(zone.spaces.find(child_mm.raw()).is_some());
    // The holder makes progress and releases: its release is the edge the
    // enrolment wakes on.
    drop(held_editor);
    drop(held_root);
    assert!(
        source.observe(space_cause).revision() > wait.revision(),
        "{hold:?}: the holder's release moves the observed revision"
    );
    drop(source);
    unpublished
        .abort(&portal, &words, 0)
        .expect("the rerun after the release aborts");
    assert_eq!(parent_tables.words[1536].load(Ordering::Acquire), original);
}

/// #3708: an owed abort retires the never-published child under the child
/// editor it held since admission, so a peer lane cannot take that editor
/// after the parent rolled back. Two live threads on the ARM owner MMU,
/// through the production `UnpublishedEl1Child::abort`: the instant the
/// abort releases the child's editor word, a peer thread tries the
/// closed-child edit. Releasing before retirement (the pre-fix order) lets
/// the peer in, and retirement then answers a bare `Busy` with the parent
/// already restored, which the exec settle quarantines (fatal 186). Under
/// custody the release comes after the child's source is `CLOSING`: the
/// peer's admission is refused as stale and the abort succeeds once.
#[test]
fn arm_owed_child_abort_retires_under_its_held_child_editor() {
    let mut region = Region::new();
    region.add_bank();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 2, 128);
    let view = nodes(&region);
    let portal = MmPortal::new(
        NonZeroU64::new(1).unwrap(),
        region.table(),
        &zone.spaces,
        &view,
    )
    .with_zone(zone)
    .unwrap();
    let parent_tables = Tables::new(ROOT, IPA, 2);
    let child = Tables::new(ROOT + 0x100000, 0, 0);
    let supply = Tables::new(ROOT + 0x200000, 0, 0);
    let request = fork_request_with_root(
        &region,
        &zone.spaces,
        parent,
        portal.root(parent, 0).unwrap(),
        78,
        &child,
        &supply,
    );
    let arenas = [&parent_tables, &child, &supply];
    let words = ForkWords {
        arenas: &arenas,
        loads: core::cell::Cell::new(0),
    };
    let original = parent_tables.words[1536].load(Ordering::Acquire);
    let plan = portal
        .prepare_fork(
            request,
            ForkScratch::new(request, portal.fork_mapping_count(parent, 0).unwrap()).unwrap(),
            &words,
            no_cow(),
            0,
        )
        .unwrap();
    let mut unpublished = portal.publish_fork(plan, &words, 0).unwrap();
    let child_mm = request.child_mm;
    let child_index = zone.spaces.find(child_mm.raw()).unwrap();
    let verdict = owed_child_abort_meets_a_peer_at_the_child_editor_release(
        child_mm.raw(),
        |peer| {
            peer.recv().ok()?;
            let holder = carrick_sched_core::EditorHolder::from_worker(2).unwrap();
            // The peer lane's own access, through the production venue.
            Some(
                carrick_el1::substrate::sched::object_wait::space_access(
                    zone,
                    carrick_sched_core::SlotId::from_index(2).unwrap(),
                )
                .try_begin_closed_child_edit_cause(
                    child_index,
                    child_mm.raw(),
                    holder,
                ),
            )
        },
        || unpublished.abort(&portal, &words, 0),
    );
    assert_eq!(
        verdict.abort,
        Ok(()),
        "#3708: the abort retires under its own child editor, never a bare Busy after the rollback"
    );
    assert_eq!(
        verdict.peer,
        Some(Err(carrick_sched_core::spaces::EditAdmissionRefusal::Stale)),
        "#3708: a peer admitted at the child editor's release would retire a held child"
    );
    assert_eq!(
        parent_tables.words[1536].load(Ordering::Acquire),
        original,
        "the parent is restored"
    );
    assert!(zone.spaces.is_editor_word_clear(child_index));
}

/// What a peer lane saw at the instant an owed child abort released the
/// child's editor word, and what the abort answered (#3708).
pub(super) struct ChildEditorReleaseVerdict<E> {
    pub(super) peer: Option<Result<(), carrick_sched_core::spaces::EditAdmissionRefusal>>,
    pub(super) abort: Result<(), E>,
}

/// Run `abort` on this thread while a second live thread waits to run
/// `peer` at the exact instant the abort releases the editor of `child`.
/// The releasing thread blocks until the peer's admission answered; a peer
/// that was admitted holds its guard until the abort returned.
pub(super) fn owed_child_abort_meets_a_peer_at_the_child_editor_release<'p, G, E>(
    child: u64,
    peer: impl FnOnce(
        std::sync::mpsc::Receiver<()>,
    ) -> Option<Result<G, carrick_sched_core::spaces::EditAdmissionRefusal>>
    + Send
    + 'p,
    abort: impl FnOnce() -> Result<(), E>,
) -> ChildEditorReleaseVerdict<E> {
    use carrick_sched_core::spaces::editor_release_hook;
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let taken = peer(go_rx);
            let answer = taken
                .as_ref()
                .map(|taken| taken.as_ref().map(|_| ()).map_err(|e| *e));
            let _ = seen_tx.send(answer);
            let _ = release_rx.recv();
            drop(taken);
        });
        let stored = std::sync::Arc::clone(&seen);
        editor_release_hook::install_after_release(child, move || {
            go_tx.send(()).unwrap();
            *stored.lock().unwrap() = seen_rx.recv().unwrap();
        });
        let abort = abort();
        editor_release_hook::clear();
        drop(release_tx);
        let peer = seen.lock().unwrap().take();
        ChildEditorReleaseVerdict { peer, abort }
    })
}
