#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use carrick_el1_abi::{
    EL1_DYNAMIC_METADATA_BASE, El1MmHandle, EntryMmKey, EntryTaskKey, EntryThreadGeneration,
    ForkStockRequest, PortalForkCompletion, PortalOperation, ReservationGeneration,
    SnapshotGeneration,
};
use carrick_guest_arch::{ContextGeneration, FrameGpa, KernelVa, MmGeneration};
use std::cell::RefCell;

mod custody_sink;

/// A test release step: `true` is done, `false` is "not now".
fn done(finished: bool) -> ReleaseOutcome {
    ReleaseOutcome::done_or(finished, ReleaseWait::NextDrain)
}

#[test]
fn committed_child_retains_physical_custody_through_quarantine() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct PhysicalPin(Arc<AtomicUsize>, ForkHostBackingCustody);
    impl ReleasesOnDrop for PhysicalPin {}
    impl Drop for PhysicalPin {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    #[derive(Debug)]
    struct Executable;
    impl ExecutableIdentity for Executable {
        fn display_path(&self) -> String {
            "/fork-parent".into()
        }
    }
    let executable: Arc<dyn ExecutableIdentity> = Arc::new(Executable);
    let live_executable = Arc::downgrade(&executable);
    let mut sources = ForkHostBackingCustody::default();
    sources.bind_executable(executable);
    let mut stock: ForkStock<UntaggedRoots, PhysicalPin> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    let parent = parent();
    let mut exchange = ForkStockExchange::new(request(parent, 302, 2, 1)).unwrap();
    let loan = stock
        .loan(&mut NoTableLedger, parent, &mut exchange, |_| true)
        .unwrap();
    let completion = PortalForkCompletion {
        request: loan.request,
        // SAFETY: exact admitted child fixture.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, loan.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    stock
        .reserve_custody(
            parent,
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(PhysicalPin(Arc::clone(&dropped), sources.clone())),
            &mut sink(),
        )
        .unwrap();
    let mut settlement = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
    stock
        .settle(
            &mut NoTableLedger,
            parent,
            &mut settlement,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    assert_eq!(live_executable.strong_count(), 2);
    drop(sources);
    assert_eq!(live_executable.strong_count(), 1);
    assert_eq!(
        stock
            .child_physical_mut(loan.request.child_mm, child_of(loan, 43).context.root)
            .unwrap()
            .1
            .executable()
            .unwrap()
            .display_path(),
        "/fork-parent"
    );
    let child = child_of(loan, 43);
    let mut retire = NativeChildRetire::new(child.binding, child.context).unwrap();
    stock.retire_child(child, &mut retire).unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    assert_eq!(live_executable.strong_count(), 1);
    stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(live_executable.strong_count(), 0);
}

#[test]
fn exec_replacement_moves_child_owner_and_settles_predecessor_once() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct PhysicalPin {
        id: u8,
        drops: Arc<AtomicUsize>,
    }
    impl ReleasesOnDrop for PhysicalPin {}
    impl Drop for PhysicalPin {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    let drops = Arc::new(AtomicUsize::new(0));
    let mut stock: ForkStock<UntaggedRoots, PhysicalPin> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    let parent = parent();
    let mut exchange = ForkStockExchange::new(request(parent, 302, 2, 1)).unwrap();
    let loan = stock
        .loan(&mut NoTableLedger, parent, &mut exchange, |_| true)
        .unwrap();
    let completion = PortalForkCompletion {
        request: loan.request,
        // SAFETY: exact admitted child fixture.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, loan.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    stock
        .reserve_custody(
            parent,
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| {
                Ok(PhysicalPin {
                    id: 1,
                    drops: Arc::clone(&drops),
                })
            },
            &mut sink(),
        )
        .unwrap();
    let mut settlement = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
    stock
        .settle(
            &mut NoTableLedger,
            parent,
            &mut settlement,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();

    let child = child_of(loan, 43);
    let successor_mm = mm(303);
    // SAFETY: this fixture owns the closed successor root and incarnation.
    let successor = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, successor_mm, NonZeroU64::new(9).unwrap())
    };
    let receipt = stock
        .replace_child_for_exec(
            child,
            successor,
            page(0x90_0000),
            PhysicalPin {
                id: 2,
                drops: Arc::clone(&drops),
            },
        )
        .unwrap();
    assert_eq!(receipt.predecessor(), loan.request.child_mm);
    assert_eq!(receipt.successor(), successor_mm);
    assert_eq!(stock.live_children(), 1);
    assert_eq!(stock.child_root(successor_mm), Some(page(0x90_0000)));
    assert_eq!(stock.child_owner(successor_mm), Some(successor));
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    let wrong = absent(mm(304)).unwrap();
    let permitted = PermittedExecPredecessor::from_receipt_for_test(receipt);
    let (permitted, err) = stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            permitted,
            wrong,
            |_| true,
            |physical, absence| done(physical.id == 1 && absence.mm() == loan.request.child_mm),
            &mut sink(),
        )
        .unwrap_err();
    assert_eq!(err, ForkStockServiceError::StaleExecution);
    // A broken release ends the settle with its verdict, never a deferral,
    // and keeps the receipt owed: nothing of the predecessor moved.
    let broken = BrokenRelease::at("test: broken predecessor release");
    let (permitted, err) = stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            permitted,
            absent(loan.request.child_mm).unwrap(),
            |_| panic!("a broken release clears no table"),
            |_, _| ReleaseOutcome::Broken(broken),
            &mut sink(),
        )
        .unwrap_err();
    assert_eq!(err, ForkStockServiceError::BrokenRelease(broken));
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(stock.counters().reclaim_deferrals, 0);
    let predecessor_absent = absent(loan.request.child_mm).unwrap();
    // Settling consumes the linear `PermittedExecPredecessor` (a second settle
    // is rejected at compile time by the doctest on `settle_exec_predecessor`).
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            permitted,
            predecessor_absent,
            |_| true,
            |physical, absence| done(physical.id == 1 && absence.mm() == loan.request.child_mm),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);

    // The successor runs the incarnation its owner was admitted under.
    let successor_execution = incarnation_of(execution(43, 1, 303, 0x90_0000), 9);
    retire(&mut stock, successor_execution).unwrap();
    assert_eq!(reclaim(&mut stock, |_| true, &RefCell::new(Vec::new())), 1);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
}

#[test]
fn root_exec_enters_shared_stock_and_reclaims_without_child_capacity() {
    let mut stock = stock(UntaggedRoots, 4, 0);
    let predecessor_mm = mm(PARENT_MM);
    let predecessor = execution(1, 0, PARENT_MM, 0x80_0000);
    let successor_mm = mm(303);
    // SAFETY: this fixture owns the closed successor incarnation.
    let successor = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, successor_mm, NonZeroU64::new(9).unwrap())
    };
    let commit = stock
        .replace_root_for_exec_with_tag(
            predecessor,
            successor,
            page(0x90_0000),
            (),
            (),
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .unwrap();
    let ExecCommit::Replaced(receipt) = commit else {
        unreachable!("a root without a lifecycle lender must be replaced");
    };
    assert_eq!(stock.child_owner(successor_mm), Some(successor));
    assert_eq!(stock.child_root(successor_mm), Some(page(0x90_0000)));
    assert_eq!(stock.child_lifecycle(successor_mm), None);

    let mut child_releases = 0;
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            PermittedExecPredecessor::from_receipt_for_test(receipt),
            absent(predecessor_mm).unwrap(),
            |_| true,
            |_, _| {
                child_releases += 1;
                done(false)
            },
            &mut sink(),
        )
        .unwrap();
    assert_eq!(child_releases, 0, "root frames are not fork-stock custody");
    stock.retire_exited_root(successor_mm);
    assert_eq!(
        stock
            .reclaim(
                &mut NoTableLedger,
                predecessor_mm,
                absent,
                |_| true,
                |_| false,
                |_| done(true),
                &mut sink(),
            )
            .unwrap(),
        1
    );
    assert_eq!(stock.child_owner(successor_mm), None);
}

#[test]
fn exec_replacement_absorbs_pending_descriptor_tables_with_peer_live() {
    use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

    let mut stock = stock(UntaggedRoots, 40, 2);
    let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
    commit(&mut stock, parent(), second, 1, 0).unwrap();
    let first_child = child_of(first, 44);
    let second_child = child_of(second, 45);
    let owner = stock.child_owner(first.request.child_mm).unwrap();
    let peer_owner = stock.child_owner(second.request.child_mm).unwrap();
    let reservation = stock
        .reserve_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            first_child.context.root,
            MAX_TABLE_GRANTS,
        )
        .unwrap();
    let pending_pages = reservation.pages().to_vec();
    let txn = backing_txn(
        owner,
        first_child.context.root,
        1,
        reservation.descriptor_tables(),
    );
    stock
        .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
        .unwrap();
    let successor_mm = mm(304);
    // SAFETY: this fixture owns the closed successor root and incarnation.
    let successor = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, successor_mm, NonZeroU64::new(9).unwrap())
    };
    let receipt = stock
        .replace_child_for_exec(first_child, successor, page(0x90_0000), ())
        .unwrap();
    assert_eq!(stock.child_owner(second.request.child_mm), Some(peer_owner));
    assert_eq!(stock.live_children(), 2);
    let mut releases = 0;
    let mut cleared = Vec::new();
    let (permitted, err) = stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            PermittedExecPredecessor::from_receipt_for_test(receipt),
            absent(first.request.child_mm).unwrap(),
            |_| false,
            |_, _| {
                releases += 1;
                done(true)
            },
            &mut sink(),
        )
        .unwrap_err();
    assert_eq!(err, ForkStockServiceError::ExposedDirtyTable);
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            permitted,
            absent(first.request.child_mm).unwrap(),
            |pages| {
                cleared.extend_from_slice(pages);
                true
            },
            |_, _| {
                releases += 1;
                done(true)
            },
            &mut sink(),
        )
        .unwrap();
    assert_eq!(
        releases, 1,
        "failed clear must retain physical release progress"
    );
    assert!(
        pending_pages.iter().all(|page| cleared.contains(page)),
        "exec predecessor settlement must clear every possibly linked descriptor grant"
    );
    assert_eq!(
        stock.table_stock().len(),
        39,
        "only the live peer retains table stock"
    );
    assert!(
        stock.pending_descriptor_tables.is_empty(),
        "exec cannot strand predecessor transactions"
    );
    assert_eq!(
        stock.child_root(second.request.child_mm),
        Some(second_child.context.root)
    );
    let mut successor_execution = execution(44, 1, 304, 0x90_0000);
    successor_execution.context.generation = ContextGeneration::new(successor.incarnation());
    retire(&mut stock, successor_execution).unwrap();
    let clear = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &clear), 1);
    retire(&mut stock, second_child).unwrap();
    assert_eq!(reclaim(&mut stock, |_| true, &clear), 1);
    assert_eq!(stock.table_stock().len(), 40);
}

/// #2276: a live child's COW grant carries split tables from fork stock.
/// Settlement keeps exactly the prefix its repoint linked as child table
/// custody and returns the rest once; an unpublished grant returns all of
/// them; a child that retires with a published grant absorbs its tables as
/// possibly linked, and reclaim clears them before they are reused.
#[test]
fn native_cow_split_tables_settle_their_linked_prefix_exactly_once() {
    use carrick_el1_abi::{CowGrant, CowGrantCompletion, CowGrantPurpose, CowSplitTables};

    let mut stock = stock(UntaggedRoots, 40, 2);
    let first = loan(&mut stock, parent(), 312, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let child = child_of(first, 46);
    let owner = stock.child_owner(first.request.child_mm).unwrap();
    let before = stock.table_stock().len();
    let tables = stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, owner, child.context.root, 0x8_0000, 2)
        .unwrap();
    assert_eq!(tables.len(), 2);
    assert_eq!(stock.table_stock().len(), before - 2);
    assert_eq!(
        stock.reserve_native_cow_split_tables(
            &mut NoTableLedger,
            owner,
            child.context.root,
            0x8_0000,
            1
        ),
        Err(ForkStockServiceError::InvalidRecord),
        "one grant carries one reservation"
    );
    assert_eq!(stock.table_stock().len(), before - 2);
    let one = NonZeroU64::MIN;
    let completion = CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: CowGrant {
            slot: 0,
            epoch: 8,
            mm_key: first.request.child_mm.raw(),
            physical_ipa: 0x8_0000,
            backing: carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: one,
                mapping_id: one,
                owner_generation: one,
                inventory_revision: one,
            },
            tables,
        },
        span_va: 0x40_0000,
        span_len: 0x4000,
        old_ipa: 0x1_0000,
        new_ipa: 0x8_0000,
        tables_linked: 1,
    };
    stock
        .settle_native_cow_split_tables(&mut NoTableLedger, owner, &completion)
        .unwrap();
    assert_eq!(
        stock.table_stock().len(),
        before - 1,
        "the unlinked table returns"
    );
    assert_eq!(
        stock.settle_native_cow_split_tables(&mut NoTableLedger, owner, &completion),
        Err(ForkStockServiceError::InvalidRecord),
        "settled exactly once"
    );
    stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, owner, child.context.root, 0x9_0000, 1)
        .unwrap();
    stock
        .cancel_native_cow_split_tables(&mut NoTableLedger, owner, 0x9_0000)
        .unwrap();
    assert_eq!(
        stock.table_stock().len(),
        before - 1,
        "an unpublished grant returns all"
    );
    let published = stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, owner, child.context.root, 0xa_0000, 1)
        .unwrap();
    assert_eq!(
        published,
        CowSplitTables::new(published.as_slice()).unwrap()
    );
    retire(&mut stock, child).unwrap();
    assert!(stock.pending_cow_tables.is_empty());
    let clear = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &clear), 1);
    assert!(
        published
            .as_slice()
            .iter()
            .all(|table| clear.borrow().contains(&page(*table))),
        "a possibly linked split table is cleared before reuse"
    );
    assert_eq!(stock.table_stock().len(), 40);
}

#[test]
fn registered_root_cow_split_tables_reserve_settle_and_cancel_unused_on_release() {
    use carrick_el1_abi::{COW_GRANT_SIZE, CowGrantCompletion, CowGrantPool, CowGrantPurpose};
    use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;
    use carrick_sched_core::AddressSpaces;

    let mut stock = stock(UntaggedRoots, 10, 1);
    let root_mm = mm(77);
    let root_gpa = page(0x0000_0040_0100_0000);
    // SAFETY: fixture owns this root MM handle.
    let root_owner = unsafe { El1MmHandle::from_admitted_owner(CARRIER, root_mm, NonZeroU64::MIN) };
    // SAFETY: distinct stale incarnation for negative checks.
    let stale_owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, root_mm, NonZeroU64::new(2).unwrap()) };
    stock.register_root(root_owner, root_gpa).unwrap();
    assert!(stock.is_live_registered_root(root_owner, root_gpa));
    assert!(!stock.is_live_registered_root(stale_owner, root_gpa));

    // Negative: stale-incarnation NativePhysicalGrants is refused by both
    // `settle_registered_root_cow_grants` and `settle_excluded_root_cow_grants`.
    let pool_stale = CowGrantPool::new();
    let spaces_stale = AddressSpaces::new();
    let excluded_stale = spaces_stale.unpublished(root_mm.raw()).unwrap();
    let mut stale_grants =
        crate::physical_grants::NativePhysicalGrants::<()>::new(crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(root_mm.raw()).unwrap(),
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(stale_owner.incarnation()),
        });
    assert!(
        stock
            .settle_registered_root_cow_grants(
                &mut NoTableLedger,
                root_owner,
                root_gpa,
                &mut stale_grants,
                &pool_stale,
                &excluded_stale,
            )
            .is_err(),
        "stale-incarnation NativePhysicalGrants must be refused on root COW settlement"
    );
    assert!(
        stock
            .settle_excluded_root_cow_grants(
                &mut NoTableLedger,
                &mut stale_grants,
                &pool_stale,
                &excluded_stale,
            )
            .is_err(),
        "stale-incarnation NativePhysicalGrants must be refused on excluded root COW settlement"
    );
    let mut live_grants =
        crate::physical_grants::NativePhysicalGrants::<()>::new(crate::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(
                NonZeroU64::new(root_mm.raw()).unwrap(),
            ),
            root_generation: carrick_guest_arch::ContextGeneration::new(root_owner.incarnation()),
        });
    assert_eq!(
        stock
            .settle_excluded_root_cow_grants(
                &mut NoTableLedger,
                &mut live_grants,
                &pool_stale,
                &excluded_stale,
            )
            .unwrap(),
        Some(0),
        "live-incarnation NativePhysicalGrants settles cleanly on registered root"
    );

    let stock_before = stock.table_stock().len();
    // Negative: stale incarnation is refused before reserving tables.
    assert_eq!(
        stock.reserve_native_cow_split_tables(
            &mut NoTableLedger,
            stale_owner,
            root_gpa,
            0x10_0000,
            2
        ),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(stock.table_stock().len(), stock_before);

    // Positive 1: reserve 2 split tables for an L1 armed-block root COW grant,
    // settle linking 1, verifying 1 committed and 1 returned to stock.
    let grant1_ipa = 0x30_0010_0000u64;
    let tables1 = stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, root_owner, root_gpa, grant1_ipa, 2)
        .expect("reserve 2 split tables for registered root");
    assert_eq!(tables1.len(), 2);
    assert_eq!(stock.table_stock().len(), stock_before - 2);

    let pool = CowGrantPool::new();
    let backing = BackingIdentity {
        mapping_id: NonZeroU64::new(11).unwrap(),
        frame_id: NonZeroU64::new(22).unwrap(),
        owner_generation: NonZeroU64::new(33).unwrap(),
        inventory_revision: NonZeroU64::new(44).unwrap(),
    };
    assert!(
        pool.publish_with_tables(root_mm.raw(), grant1_ipa, backing, tables1)
            .is_some()
    );
    let claimed = pool.claim(root_mm.raw(), 2).expect("claim 2-table grant");
    let completion = CowGrantCompletion {
        purpose: CowGrantPurpose::UserWrite,
        grant: claimed,
        span_va: 0x4000_0000,
        span_len: COW_GRANT_SIZE,
        old_ipa: 0x4000_0000,
        new_ipa: grant1_ipa,
        tables_linked: 1,
    };
    stock
        .settle_native_cow_split_tables(&mut NoTableLedger, root_owner, &completion)
        .expect("settle registered root split tables");
    assert_eq!(
        stock.table_stock().len(),
        stock_before - 1,
        "1 linked table stays committed, 1 unused table returned to stock"
    );

    // Positive 2: unused READY split-table grant cancelled by release_excluded_cow_pool.
    let grant2_ipa = 0x30_0010_4000u64;
    let tables2 = stock
        .reserve_native_cow_split_tables(&mut NoTableLedger, root_owner, root_gpa, grant2_ipa, 1)
        .expect("reserve 1 split table for registered root");
    assert!(
        pool.publish_with_tables(root_mm.raw(), grant2_ipa, backing, tables2)
            .is_some()
    );
    assert_eq!(stock.table_stock().len(), stock_before - 2);
    let spaces = AddressSpaces::new();
    let excluded = spaces.unpublished(root_mm.raw()).unwrap();
    let cancelled = stock.release_excluded_cow_pool(&mut NoTableLedger, &pool, &excluded);
    assert_eq!(cancelled, 1);
    assert_eq!(pool.ready(root_mm.raw()).count(), 0);
    assert_eq!(
        stock.table_stock().len(),
        stock_before - 1,
        "unused READY split table returned to stock on release"
    );
}

#[test]
fn exec_replacement_rejects_stale_predecessor_incarnation() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    let child = child_of(granted, 44);
    let owner = stock.child_owner(granted.request.child_mm).unwrap();
    let before = stock.table_stock().to_vec();
    let mut stale = child;
    stale.context.generation = ContextGeneration::new(NonZeroU64::new(2).unwrap());
    // SAFETY: this fixture owns a closed, distinct successor incarnation.
    let successor =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(303), NonZeroU64::new(9).unwrap()) };
    assert!(
        matches!(
            stock.replace_child_for_exec(stale, successor, page(0x90_0000), ()),
            Err((ForkStockServiceError::StaleExecution, ()))
        ),
        "exec replacement must reject the predecessor's stale context incarnation"
    );
    assert_eq!(stock.child_owner(granted.request.child_mm), Some(owner));
    assert_eq!(
        stock.child_root(granted.request.child_mm),
        Some(child.context.root)
    );
    assert_eq!(stock.table_stock(), before);
    assert!(stock.exec_predecessors.is_empty());
}

#[test]
fn committed_child_weak_pin_venue_drops_carrier_without_reclaim_and_releases_on_drain() {
    use std::sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug)]
    struct CarrierFixture {
        pin_count: AtomicUsize,
        stock: Mutex<ForkStock<UntaggedRoots, WeakCarrierPin>>,
    }

    #[derive(Debug)]
    struct WeakCarrierPin(Weak<CarrierFixture>);
    impl ReleasesOnDrop for WeakCarrierPin {}

    impl Drop for WeakCarrierPin {
        fn drop(&mut self) {
            if let Some(carrier) = self.0.upgrade() {
                carrier.pin_count.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    let make_carrier = || {
        let carrier = Arc::new(CarrierFixture {
            pin_count: AtomicUsize::new(0),
            stock: Mutex::new(ForkStock::new(
                CARRIER,
                ForkControlCapacity::exclusive(0x1_0000_0000),
                UntaggedRoots,
            )),
        });
        {
            let mut stock = carrier.stock.lock().unwrap();
            stock
                .install(
                    (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
                    crate::fork_stock::TableReserve::EMPTY,
                    lifecycles(1),
                )
                .unwrap();
        }
        carrier.pin_count.fetch_add(1, Ordering::SeqCst);
        let pin = WeakCarrierPin(Arc::downgrade(&carrier));
        assert_eq!(carrier.pin_count.load(Ordering::SeqCst), 1);
        let parent = parent();
        let mut exchange = ForkStockExchange::new(request(parent, 302, 2, 1)).unwrap();
        let loan = carrier
            .stock
            .lock()
            .unwrap()
            .loan(&mut NoTableLedger, parent, &mut exchange, |_| true)
            .unwrap();
        let completion = PortalForkCompletion {
            request: loan.request,
            // SAFETY: exact admitted child fixture.
            child: unsafe {
                El1MmHandle::from_admitted_owner(CARRIER, loan.request.child_mm, NonZeroU64::MIN)
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: 4096,
            parent_tables_used: 0,
        };
        let mut reserve =
            ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
                .unwrap();
        carrier
            .stock
            .lock()
            .unwrap()
            .reserve_custody(
                parent,
                &mut reserve,
                |_| true,
                |_| true,
                |_, _, _| Ok(pin),
                &mut sink(),
            )
            .unwrap();
        let mut settlement = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
        carrier
            .stock
            .lock()
            .unwrap()
            .settle(
                &mut NoTableLedger,
                parent,
                &mut settlement,
                |_| true,
                |_| true,
                |_| true,
                &mut sink(),
            )
            .unwrap();
        assert_eq!(carrier.stock.lock().unwrap().live_children(), 1);
        carrier
    };

    // 1. Dropping the carrier with a committed child still in stock drops the carrier immediately.
    let carrier = make_carrier();
    let weak = Arc::downgrade(&carrier);
    drop(carrier);
    assert!(
        weak.upgrade().is_none(),
        "committed child retaining a Weak pin venue must not cycle the carrier"
    );

    // 2. Draining fork stock on VM destroy releases the committed child's stage-2 pin.
    let carrier = make_carrier();
    assert_eq!(carrier.pin_count.load(Ordering::SeqCst), 1);
    let drained = std::mem::replace(
        &mut *carrier.stock.lock().unwrap(),
        ForkStock::new(CARRIER, None, UntaggedRoots),
    );
    drop(drained);
    assert_eq!(carrier.stock.lock().unwrap().live_children(), 0);
    assert_eq!(
        carrier.pin_count.load(Ordering::SeqCst),
        0,
        "draining fork stock at teardown must release committed-child stage-2 pins"
    );
}

pub(super) const CARRIER: NonZeroU64 = NonZeroU64::new(7).unwrap();
const PARENT_MM: u64 = 301;

pub(super) fn page(addr: u64) -> RootGpa {
    RootGpa::page_aligned(FrameGpa::new(addr)).unwrap()
}

pub(super) fn mm(raw: u64) -> ReservationMm {
    ReservationMm::new(raw).unwrap()
}

pub(super) fn execution(task: u64, cpu: u32, mm: u64, root: u64) -> GrantExecution {
    GrantExecution::new(
        CpuId::new(cpu),
        ExecutionBinding {
            task: EntryTaskKey::from_raw(task),
            generation: SnapshotGeneration::from_raw(11),
            mm: EntryMmKey::from_raw(mm),
            thread_generation: EntryThreadGeneration::from_raw(101),
        },
        AddressContext {
            mm: MmGeneration::new(NonZeroU64::new(mm).unwrap()),
            root: page(root),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        },
    )
}

/// `exec` running the incarnation `generation` of its MM: a child retires,
/// lends and reads its custody only under the incarnation its owner was
/// admitted under.
pub(super) fn incarnation_of(exec: GrantExecution, generation: u64) -> GrantExecution {
    GrantExecution::new(
        exec.cpu,
        exec.binding,
        AddressContext {
            generation: ContextGeneration::new(NonZeroU64::new(generation).unwrap()),
            ..exec.context
        },
    )
}

pub(super) fn parent() -> GrantExecution {
    execution(41, 0, PARENT_MM, 0x1000)
}

/// `exec` with its binding's snapshot or thread generation replaced.
fn regenerated(exec: GrantExecution, snapshot: u64, thread: u64) -> GrantExecution {
    let mut binding = exec.binding;
    binding.generation = SnapshotGeneration::from_raw(snapshot);
    binding.thread_generation = EntryThreadGeneration::from_raw(thread);
    GrantExecution::new(exec.cpu, binding, exec.context)
}

fn request(exec: GrantExecution, child_mm: u64, child: u64, parent: u64) -> ForkStockRequest {
    ForkStockRequest {
        binding: exec.binding,
        context: exec.context,
        operation: PortalOperation {
            carrier: CARRIER,
            mm: mm(exec.context.mm.raw().get()),
            incarnation: NonZeroU64::MIN,
            sequence: NonZeroU64::new(2).unwrap(),
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_mm: mm(child_mm),
        child_bytes: child * 4096,
        parent_bytes: parent * 4096,
    }
}

fn lifecycles(count: u64) -> Vec<ForkLifecycleLoan> {
    (0..count)
        .map(|n| {
            let page = EL1_DYNAMIC_METADATA_BASE + 0x4000 + n * 0x4000;
            ForkLifecycleLoan::new_for_base(
                EL1_DYNAMIC_METADATA_BASE,
                KernelVa::new(page),
                KernelVa::new(page + 0x1000),
            )
            .unwrap()
        })
        .collect()
}

pub(super) fn stock<T: ChildAddressTags>(tags: T, pages: u64, records: u64) -> ForkStock<T> {
    stock_of(tags, pages, records)
}

/// [`stock`] over any child custody `C`.
pub(super) fn stock_of<T: ChildAddressTags, C>(
    tags: T,
    pages: u64,
    records: u64,
) -> ForkStock<T, C> {
    let mut stock = ForkStock::new(CARRIER, ForkControlCapacity::exclusive(0x1_0000_0000), tags);
    if records != 0 {
        stock
            .install_control_capacity(
                (0..records)
                    .map(|n| ForkControlCapacity::exclusive(0x1_0000_0000 + n * 0x20_0000).unwrap())
                    .collect(),
            )
            .unwrap();
    }
    stock
        .install(
            (0..pages).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(records),
        )
        .unwrap();
    stock
}

pub(super) fn loan<T: ChildAddressTags, C>(
    stock: &mut ForkStock<T, C>,
    exec: GrantExecution,
    child_mm: u64,
    child: u64,
    parent: u64,
) -> Result<ForkStockLoan, ForkStockRefusal> {
    let mut exchange = ForkStockExchange::new(request(exec, child_mm, child, parent)).unwrap();
    stock.loan(&mut NoTableLedger, exec, &mut exchange, |_| true)
}

pub(super) fn commit<T: ChildAddressTags>(
    stock: &mut ForkStock<T>,
    exec: GrantExecution,
    loan: ForkStockLoan,
    child_used: u64,
    parent_used: u64,
) -> Result<(), ForkStockServiceError> {
    let completion = PortalForkCompletion {
        request: loan.request,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, loan.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: child_used * 4096,
        parent_tables_used: parent_used * 4096,
    };
    let mut reserve =
        ForkStockSettlement::reserve(loan, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    stock
        .reserve_custody(
            exec,
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(()),
            &mut sink(),
        )
        .map_err(|_| ForkStockServiceError::InvalidRecord)?;
    let mut settlement = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
    stock.settle(
        &mut NoTableLedger,
        exec,
        &mut settlement,
        |_| true,
        |_| true,
        |_| true,
        &mut sink(),
    )
}

/// The child's own execution: its root is the loaned child table base.
pub(super) fn child_of(loan: ForkStockLoan, task: u64) -> GrantExecution {
    execution(
        task,
        1,
        loan.request.child_mm.raw(),
        loan.request.child_tables.base,
    )
}

pub(super) fn retire<T: ChildAddressTags, C>(
    stock: &mut ForkStock<T, C>,
    child: GrantExecution,
) -> Result<(), ForkStockServiceError> {
    let mut record = NativeChildRetire::new(child.binding, child.context).unwrap();
    let result = stock.retire_child(child, &mut record);
    // The typed reply in the record always agrees with the result.
    assert_eq!(
        record.take(child.binding, child.context),
        Some(if result.is_ok() {
            Ok(())
        } else {
            Err(carrick_el1_abi::ChildRetireRefusal::Stale)
        })
    );
    result
}

/// Occupancy proof for a test where no slot installs anything.
fn absent(mm: ReservationMm) -> Option<SlotAbsence> {
    SlotAbsence::scan(mm, [])
}

pub(super) fn reclaim<T: ChildAddressTags, C: ReleasesOnDrop>(
    stock: &mut ForkStock<T, C>,
    safe: impl Fn(ReservationMm) -> bool,
    cleared: &RefCell<Vec<RootGpa>>,
) -> usize {
    stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            |mm| {
                let installed = (!safe(mm)).then_some(mm.raw());
                SlotAbsence::scan(mm, installed)
            },
            |pages| {
                cleared.borrow_mut().extend_from_slice(pages);
                true
            },
            |_| true,
            |_| done(true),
            &mut sink(),
        )
        .unwrap()
}

fn sequential_cycles_beyond_stock<T: ChildAddressTags>(tags: T) -> ForkStock<T> {
    let mut stock = stock(tags, 4, 1);
    let pages = stock.table_stock().len();
    let cleared = RefCell::new(Vec::new());
    let cycles = 2 * pages as u64 + 1;
    for cycle in 0..cycles {
        let child_mm = 302 + cycle;
        let granted = loan(&mut stock, parent(), child_mm, 1, 1)
            .unwrap_or_else(|refusal| panic!("cycle {cycle}: {refusal:?}"));
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        assert!(!stock.lifecycle_available(), "one record, one live child");
        retire(&mut stock, child_of(granted, 900 + cycle)).unwrap();
        assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
        assert_eq!(stock.table_stock().len(), pages);
        assert!(stock.lifecycle_available());
        assert_eq!(stock.live_children(), 0);
    }
    let counters = stock.counters();
    assert_eq!(counters.loans, cycles);
    assert_eq!(counters.quarantined_children, cycles);
    assert_eq!(counters.returned_children, cycles);
    assert_eq!(counters.capacity_refusals, 0);
    assert_eq!(cleared.borrow().len(), cycles as usize);
    stock
}

#[test]
fn arm_fork_children_receive_distinct_control_capacity() {
    let mut stock = stock(AsidAllocator::with_limit_for_tests(2), 8, 2);
    let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
    assert_ne!(
        first.request.child_tables.base,
        second.request.child_tables.base
    );
    assert_ne!(
        first.request.kernel_control_ipa, second.request.kernel_control_ipa,
        "two live children must not copy their identity pages into one physical control window"
    );
}

#[test]
fn arm_control_windows_scale_past_eight_live_children() {
    let mut stock = ForkStock::new(CARRIER, None, AsidAllocator::new());
    stock
        .install(
            (0..64).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(12),
        )
        .unwrap();
    let mut controls = std::collections::BTreeSet::new();
    for child in 0..12 {
        assert!(stock.needs_control_capacity());
        stock
            .provide_arm_control_capacity(0x1_0000_0000 + child * CONTROL_WINDOW_BYTES)
            .unwrap();
        let granted = loan(&mut stock, parent(), 302 + child, 1, 1).unwrap();
        assert!(controls.insert(granted.request.kernel_control_ipa));
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
    }
    assert_eq!(stock.live_children(), 12);
    assert_eq!(stock.counters().capacity_refusals, 0);
}

#[test]
fn untagged_sequential_fork_retire_cycles_exceed_stock() {
    sequential_cycles_beyond_stock(UntaggedRoots);
}

#[test]
fn asid_tagged_sequential_fork_retire_cycles_exceed_stock_and_tags() {
    let asids = AsidAllocator::with_limit_for_tests(2);
    let stock = sequential_cycles_beyond_stock(asids.clone());
    // Every child ASID was retired and acknowledged: two are reusable.
    let a = asids.allocate().unwrap();
    let b = asids.allocate().unwrap();
    assert_ne!(a.asid(), b.asid());
    assert_eq!(stock.tags().allocate(), Err(AsidError::Exhausted));
}

#[test]
fn quarantined_stock_is_never_reissued_while_its_mm_is_live() {
    let mut stock = stock(UntaggedRoots, 4, 2);
    let first = loan(&mut stock, parent(), 302, 3, 1).unwrap();
    commit(&mut stock, parent(), first, 3, 0).unwrap();
    let child = child_of(first, 900);
    retire(&mut stock, child).unwrap();
    let held = stock.quarantined_tables();
    assert_eq!(held.len(), 3);
    assert!(stock.is_quarantined(mm(302)));

    // A slot still has the child installed: nothing returns.
    let cleared = RefCell::new(Vec::new());
    assert_eq!(
        reclaim(&mut stock, |candidate| candidate != mm(302), &cleared),
        0
    );
    // The child itself is the servicing CPU's MM: nothing returns.
    assert_eq!(
        stock
            .reclaim(
                &mut NoTableLedger,
                mm(302),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink()
            )
            .unwrap(),
        0
    );
    assert!(cleared.borrow().is_empty());
    assert!(held.iter().all(|page| !stock.table_stock().contains(page)));

    // The next fork cannot borrow quarantined pages: counted EAGAIN.
    assert_eq!(
        loan(&mut stock, parent(), 303, 3, 1),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Tables))
    );
    assert_eq!(stock.counters().capacity_refusals, 1);

    // Absent from every slot: cleared, then reusable.
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert_eq!(*cleared.borrow(), held);
    let second = loan(&mut stock, parent(), 303, 3, 1).unwrap();
    let reissued = stock.pending(parent()).unwrap().child_tables.clone();
    assert!(reissued.iter().all(|page| held.contains(page)));
    assert_eq!(second.request.child_mm, mm(303));
}

#[test]
fn exhaustion_with_live_children_is_a_counted_capacity_refusal() {
    let mut stock = stock(UntaggedRoots, 16, 2);
    for child_mm in [302, 303] {
        let granted = loan(&mut stock, parent(), child_mm, 1, 1).unwrap();
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
    }
    assert!(!stock.lifecycle_available());
    for attempt in 1..=3 {
        assert_eq!(
            loan(&mut stock, parent(), 304, 1, 1),
            Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
        );
        assert_eq!(stock.counters().capacity_refusals, attempt);
    }
    assert!(stock.pending(parent()).is_none());
    assert_eq!(stock.table_stock().len(), 14);
}

#[test]
fn retire_requires_the_exact_committed_child_once() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    // Not yet committed.
    assert_eq!(
        retire(&mut stock, child_of(granted, 900)),
        Err(ForkStockServiceError::StaleExecution)
    );
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    // Foreign root for the right MM.
    let mut foreign = child_of(granted, 900);
    foreign.context.root = page(0x9000);
    assert_eq!(
        retire(&mut stock, foreign),
        Err(ForkStockServiceError::StaleExecution)
    );
    // A record naming another binding.
    let child = child_of(granted, 900);
    let mut other = NativeChildRetire::new(child_of(granted, 901).binding, child.context).unwrap();
    assert_eq!(
        stock.retire_child(child, &mut other),
        Err(ForkStockServiceError::StaleExecution)
    );
    retire(&mut stock, child).unwrap();
    assert_eq!(
        retire(&mut stock, child),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert_eq!(stock.counters().quarantined_children, 1);
    assert_eq!(stock.counters().retire_refusals, 4);
}

#[test]
fn abort_returns_cleared_lifecycle_and_untouched_tables() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let mut abort = ForkStockSettlement::abort(granted);
    // An unclearable lifecycle record keeps the loan outstanding.
    assert_eq!(
        stock.settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            |_| false,
            &mut sink()
        ),
        Err(ForkStockServiceError::MemoryAccessFailed)
    );
    assert!(stock.pending(parent()).is_some());
    let cleared = RefCell::new(None);
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            |life| {
                *cleared.borrow_mut() = Some(life);
                true
            },
            &mut sink(),
        )
        .unwrap();
    assert_eq!(*cleared.borrow(), Some(granted.lifecycle));
    assert_eq!(stock.table_stock().len(), 4);
    assert!(stock.lifecycle_available());
}

/// #3250: a fork's loan belongs to the parent's execution, not to the CPU
/// that borrowed it. A fork whose abort met contention parks, and its owed
/// abort reruns wherever the parent next runs, so the same execution on
/// another CPU returns the loan; another task on the borrowing CPU cannot.
#[test]
fn a_loan_returns_by_its_execution_on_another_cpu() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let mut abort = ForkStockSettlement::abort(granted);
    let elsewhere = execution(41, 1, PARENT_MM, 0x1000);
    let returned = stock.settle(
        &mut NoTableLedger,
        elsewhere,
        &mut abort,
        |_| true,
        |_| true,
        |_| true,
        &mut sink(),
    );
    assert_eq!(returned, Ok(()), "the parent's execution returns its loan");
    assert_eq!(stock.table_stock().len(), 4);
    assert!(stock.lifecycle_available());
}

/// #3250, the converse: another task on the borrowing CPU can't return the
/// parent's loan, the loan stays pending, and the parent's own execution
/// still returns it there.
#[test]
fn another_task_on_the_borrowing_cpu_cannot_return_the_loan() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let mut abort = ForkStockSettlement::abort(granted);
    let other = execution(42, 0, PARENT_MM, 0x1000);
    assert_eq!(
        stock.settlement_loan(other),
        Err(ForkStockServiceError::NoPendingLoan)
    );
    let refused = stock.settle(
        &mut NoTableLedger,
        other,
        &mut abort,
        |_| true,
        |_| true,
        |_| true,
        &mut sink(),
    );
    assert_eq!(refused, Err(ForkStockServiceError::NoPendingLoan));
    assert_eq!(
        stock.pending(parent()).map(|pending| pending.loan),
        Some(granted),
        "the loan is still the parent's"
    );
    assert_eq!(stock.table_stock().len(), 1);
    let returned = stock.settle(
        &mut NoTableLedger,
        parent(),
        &mut abort,
        |_| true,
        |_| true,
        |_| true,
        &mut sink(),
    );
    assert_eq!(returned, Ok(()));
    assert_eq!(stock.table_stock().len(), 4);
    assert!(stock.pending(parent()).is_none());
}

/// #3250: loans are keyed by execution, so two executions that ran on one
/// CPU each hold their own (an owed abort keeps its loan while the CPU runs
/// another task's fork), and each returns only its own. The same execution
/// still holds at most one loan: a second is a broken invariant, `Stale`
/// (#3250), since a fork settles or owes its loan before it asks again.
#[test]
fn two_executions_on_one_cpu_each_hold_their_own_loan() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    let first = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let sibling = execution(42, 0, PARENT_MM, 0x1000);
    let second = loan(&mut stock, sibling, 303, 2, 1).unwrap();
    assert_eq!(stock.pending(parent()).map(|p| p.loan), Some(first));
    assert_eq!(stock.pending(sibling).map(|p| p.loan), Some(second));
    assert_eq!(
        loan(&mut stock, sibling, 304, 1, 1),
        Err(ForkStockRefusal::Stale)
    );
    let mut abort = ForkStockSettlement::abort(second);
    assert_eq!(
        stock.settle(
            &mut NoTableLedger,
            sibling,
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        ),
        Ok(())
    );
    assert!(stock.pending(sibling).is_none());
    assert_eq!(stock.pending(parent()).map(|p| p.loan), Some(first));
}

/// #3250: the loan is keyed by the whole binding, not the task. Task 41 at
/// a new thread generation, and at a new snapshot generation, is another
/// execution: it finds no loan of task 41's earlier execution (exact
/// `NoPendingLoan`), can't return it, and can take its own.
#[test]
fn a_new_generation_of_the_borrowing_task_is_another_execution() {
    let mut stock = stock(UntaggedRoots, 12, 3);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    for (n, later) in [
        regenerated(parent(), 11, 102),
        regenerated(parent(), 12, 101),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            stock.settlement_loan(later),
            Err(ForkStockServiceError::NoPendingLoan)
        );
        let mut abort = ForkStockSettlement::abort(granted);
        assert_eq!(
            stock.settle(
                &mut NoTableLedger,
                later,
                &mut abort,
                |_| true,
                |_| true,
                |_| true,
                &mut sink(),
            ),
            Err(ForkStockServiceError::NoPendingLoan)
        );
        let own = loan(&mut stock, later, 303 + n as u64, 2, 1).unwrap();
        assert_eq!(stock.pending(later).map(|p| p.loan), Some(own));
        assert_eq!(stock.pending(parent()).map(|p| p.loan), Some(granted));
    }
}

/// #3250, witness 3 on the borrowing CPU itself: the moved context is
/// stale there too, so the context check doesn't depend on the CPU.
#[test]
fn a_loan_refuses_its_binding_under_another_context_on_the_borrowing_cpu() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let _granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let moved = execution(41, 0, PARENT_MM, 0x9000);
    assert_eq!(
        stock.settlement_loan(moved),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert!(
        stock.pending(moved).is_none(),
        "a moved context reads no loan"
    );
    assert!(stock.pending(parent()).is_some());
}

/// #3250: the same binding with a moved address context (another root) is
/// a stale execution, not the borrower, on any CPU.
#[test]
fn a_loan_refuses_its_binding_under_another_context() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let _granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let moved = execution(41, 1, PARENT_MM, 0x9000);
    assert_eq!(
        stock.settlement_loan(moved),
        Err(ForkStockServiceError::StaleExecution)
    );
    assert!(stock.pending(parent()).is_some());
}

#[test]
fn abort_settle_is_atomic_on_tag_release_failure() {
    struct FailingReleaseTags;
    impl ChildAddressTags for FailingReleaseTags {
        type Tag = ();
        fn allocate(&mut self) -> Option<()> {
            Some(())
        }
        fn wire((): ()) -> Option<carrick_guest_arch::Asid> {
            None
        }
        fn release_unpublished(&mut self, (): ()) -> Result<(), ForkStockServiceError> {
            Err(ForkStockServiceError::InvalidRecord)
        }
        fn retire(
            &mut self,
            _tag: ChildTag<()>,
            _absence: SlotAbsence,
        ) -> Result<(), ForkStockServiceError> {
            Ok(())
        }
    }

    let mut stock = stock(FailingReleaseTags, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert_eq!(stock.table_stock().len(), 1);
    assert!(!stock.lifecycle_available());

    let mut abort = ForkStockSettlement::abort(granted);
    let result = stock.settle(
        &mut NoTableLedger,
        parent(),
        &mut abort,
        |_| true,
        |_| true,
        |_| true,
        &mut sink(),
    );
    assert_eq!(result, Err(ForkStockServiceError::InvalidRecord));
    assert_eq!(stock.table_stock().len(), 1);
    assert!(!stock.lifecycle_available());
    assert!(stock.pending(parent()).is_some());
}

#[test]
fn an_answered_abort_record_keeps_the_loan_and_clears_nothing() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert_eq!(stock.table_stock().len(), 1);
    assert!(!stock.lifecycle_available());

    // The record already carries an answer: settling it again is invalid,
    // and must refuse before the loan's pages, lifecycle or tag move.
    let mut abort = ForkStockSettlement::abort(granted);
    assert!(abort.refuse(ForkStockRefusal::Stale));
    let answered = abort.raw_words();
    let cleared = std::cell::Cell::new(false);
    let result = stock.settle(
        &mut NoTableLedger,
        parent(),
        &mut abort,
        |_| true,
        |_| true,
        |_| {
            cleared.set(true);
            true
        },
        &mut sink(),
    );
    assert_eq!(result, Err(ForkStockServiceError::InvalidRecord));
    assert!(!cleared.get(), "the lifecycle record was cleared");
    assert_eq!(stock.table_stock().len(), 1);
    assert!(!stock.lifecycle_available());
    assert!(stock.pending(parent()).is_some());
    assert_eq!(abort.raw_words(), answered);

    // The loan is still the parent's: a fresh abort returns all of it.
    let mut fresh = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut fresh,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert_eq!(stock.table_stock().len(), 4);
    assert!(stock.lifecycle_available());
}

#[test]
fn abort_refuses_dirty_tables_and_subsequent_loan_refuses_until_scrubbed_and_aborted() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let exec = parent();
    let granted = loan(&mut stock, exec, 302, 2, 1).unwrap();
    let mut abort = ForkStockSettlement::abort(granted);
    let is_clean = std::cell::Cell::new(false);

    let result = stock.settle(
        &mut NoTableLedger,
        exec,
        &mut abort,
        |_| true,
        |_| is_clean.get(),
        |_| true,
        &mut sink(),
    );
    assert_eq!(result, Err(ForkStockServiceError::ExposedDirtyTable));
    assert!(stock.pending(parent()).is_some());

    let mut exchange = ForkStockExchange::new(request(exec, 302, 1, 1)).unwrap();
    assert_eq!(
        stock.loan(&mut NoTableLedger, exec, &mut exchange, |_| true),
        Err(ForkStockRefusal::Stale)
    );

    is_clean.set(true);
    let result = stock.settle(
        &mut NoTableLedger,
        exec,
        &mut abort,
        |_| true,
        |_| is_clean.get(),
        |_| true,
        &mut sink(),
    );
    assert_eq!(result, Ok(()));
    assert!(stock.pending(parent()).is_none());

    let mut second_exchange = ForkStockExchange::new(request(exec, 302, 1, 1)).unwrap();
    assert!(
        stock
            .loan(&mut NoTableLedger, exec, &mut second_exchange, |_| true)
            .is_ok()
    );
}

#[test]
fn commit_refuses_dirty_unused_tables() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    assert_eq!(
        stock
            .reserve_custody(
                parent(),
                &mut reserve,
                |_| true,
                |_| false,
                |_, _, _| Ok(()),
                &mut sink()
            )
            .unwrap_err(),
        ForkStockRefusal::Invalid
    );
    let mut settlement = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
    assert_eq!(
        stock.settle(
            &mut NoTableLedger,
            parent(),
            &mut settlement,
            |_| true,
            |_| true,
            |_| true,
            &mut sink()
        ),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert!(stock.pending(parent()).is_some());
}

#[test]
fn stale_lifecycle_record_is_withdrawn_and_refused_on_every_carrier() {
    // One hygiene policy for every carrier: a dirty record is refused with
    // a typed Inventory refusal and withdrawn, never reissued, never fatal.
    let mut stock = stock(UntaggedRoots, 4, 2);
    let exec = parent();
    let mut exchange = ForkStockExchange::new(request(exec, 302, 1, 1)).unwrap();
    assert_eq!(
        stock.loan(&mut NoTableLedger, exec, &mut exchange, |_| false),
        Err(ForkStockRefusal::Inventory)
    );
    assert_eq!(stock.table_stock().len(), 4);
    assert_eq!(stock.lifecycle_stock().len(), 1, "dirty record withdrawn");
    assert_eq!(stock.counters().withdrawn_lifecycles, 1);
    assert!(stock.pending(parent()).is_none());
    // The next clean record serves the next fork.
    loan(&mut stock, exec, 302, 1, 1).unwrap();
}

/// Host bytes of an x86 CPL0 metadata window, aligned like the retained
/// carrier mapping.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct AlignedMetadataChunk([u64; 8]);

pub(super) struct MetadataBytes {
    chunks: Vec<AlignedMetadataChunk>,
}

const X86_METADATA_LEN: u64 = 0x10_0000;
const X86_FORK_LIFECYCLE_OFFSET: u64 = 0x8_8000;

impl MetadataBytes {
    pub(super) fn new() -> Self {
        Self {
            chunks: vec![AlignedMetadataChunk([0; 8]); (X86_METADATA_LEN / 64) as usize],
        }
    }

    pub(super) fn window(&mut self) -> LifecycleWindow {
        self.window_at(carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE)
    }

    /// These bytes as the window backing kernel VAs from `va`.
    pub(super) fn window_at(&mut self, va: u64) -> LifecycleWindow {
        let host = core::ptr::NonNull::new(self.chunks.as_mut_ptr().cast::<u8>()).unwrap();
        // SAFETY: the vector outlives every use of the window in the test.
        unsafe { LifecycleWindow::new(host, va, X86_METADATA_LEN) }
    }
}

pub(super) fn x86_lifecycles(count: u64) -> Vec<ForkLifecycleLoan> {
    let base = carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE;
    lifecycle_slots(base, base + X86_FORK_LIFECYCLE_OFFSET, count).unwrap()
}

/// The guest initializes its census in the loaned record before any task, and
/// releases its control custody before the MM's lifecycle window is reclaimed.
fn guest_initializes(window: LifecycleWindow, lifecycle: ForkLifecycleLoan) {
    let ranges = window.ranges(lifecycle).unwrap();
    // SAFETY: in-window test bytes.
    unsafe { core::ptr::write_bytes(ranges[0].0, 0xa5, ranges[0].1) };
    let control = unsafe { &*ranges[1].0.cast::<carrick_el1_abi::ThreadControlSlot>() };
    assert!(control.publish_visible_tid(42));
    let custody = carrick_el1_abi::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    drop(custody);
    assert!(!control.graph_referenced());
    assert!(!window.is_zero(lifecycle));
}

fn x86_loan(
    stock: &mut ForkStock<UntaggedRoots>,
    window: LifecycleWindow,
    child_mm: u64,
) -> Result<ForkStockLoan, ForkStockRefusal> {
    let exec = parent();
    let mut exchange = ForkStockExchange::new(request(exec, child_mm, 1, 1)).unwrap();
    stock.loan(&mut NoTableLedger, exec, &mut exchange, |life| {
        window.is_zero(life)
    })
}

#[test]
fn kvm_lifecycle_window_cycles_exceed_stock_with_cleared_records() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(2),
        )
        .unwrap();
    let cleared = RefCell::new(Vec::new());
    for cycle in 0..9 {
        let child_mm = 302 + cycle;
        let granted = x86_loan(&mut stock, window, child_mm)
            .unwrap_or_else(|refusal| panic!("cycle {cycle}: {refusal:?}"));
        guest_initializes(window, granted.lifecycle);
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        retire(&mut stock, child_of(granted, 900 + cycle)).unwrap();
        let returned = stock
            .reclaim(
                &mut NoTableLedger,
                mm(PARENT_MM),
                absent,
                |pages| {
                    cleared.borrow_mut().extend_from_slice(pages);
                    true
                },
                |life| window.clear(life).is_cleared(),
                |_| done(true),
                &mut sink(),
            )
            .unwrap();
        assert_eq!(returned, 1);
        assert!(window.is_zero(granted.lifecycle));
    }
    assert_eq!(stock.counters().returned_children, 9);
    assert_eq!(stock.counters().capacity_refusals, 0);
}

#[test]
fn lifecycle_window_clear_refuses_graph_referenced_control_and_defers_reclaim() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let granted = x86_loan(&mut stock, window, 302).unwrap();
    let ranges = window.ranges(granted.lifecycle).unwrap();
    // SAFETY: in-window test bytes aligned to 64 bytes.
    let control = unsafe { &*ranges[1].0.cast::<carrick_el1_abi::ThreadControlSlot>() };
    assert!(control.publish_visible_tid(42));
    let custody = carrick_el1_abi::MemberControlCustody::retain(control).unwrap();
    custody.commit_registration();
    assert!(control.graph_referenced());
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();

    // While the process graph still holds `MemberControlCustody` on the child's
    // loaned control slot, `window.clear` refuses to zero it and `reclaim`
    // defers the child rather than clobbering a referenced control slot.
    assert_eq!(window.clear(granted.lifecycle), LifecycleClear::Referenced);
    let deferred = stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |life| window.clear(life).is_cleared(),
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(deferred, 0);
    assert_eq!(stock.counters().reclaim_deferrals, 1);
    assert!(stock.is_quarantined(mm(302)));
    assert!(control.graph_referenced());

    // Once the graph drops its custody before reclaim, `window.clear` zeroes
    // the record and `reclaim` returns the child's stock.
    drop(custody);
    assert!(!control.graph_referenced());
    let returned = stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |life| window.clear(life).is_cleared(),
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(returned, 1);
    assert!(window.is_zero(granted.lifecycle));
}

#[test]
fn kvm_unclearable_lifecycle_record_is_never_reissued_dirty() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let granted = x86_loan(&mut stock, window, 302).unwrap();
    guest_initializes(window, granted.lifecycle);
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    // A reclaim that skips clearing returns a dirty record: the next loan
    // must refuse it as stale inventory rather than hand it to a child.
    stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(
        x86_loan(&mut stock, window, 303),
        Err(ForkStockRefusal::Inventory)
    );
    // Withdrawn, so even a later clear cannot bring the record back.
    assert!(!stock.lifecycle_available());
    assert!(window.clear(granted.lifecycle).is_cleared());
    assert_eq!(
        x86_loan(&mut stock, window, 303),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
}

#[test]
fn kvm_live_children_beyond_lifecycle_records_are_counted_refusals() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..32).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(8),
        )
        .unwrap();
    let mut granted = Vec::new();
    for child_mm in 302..310 {
        let loan = x86_loan(&mut stock, window, child_mm).unwrap();
        guest_initializes(window, loan.lifecycle);
        commit(&mut stock, parent(), loan, 1, 0).unwrap();
        granted.push(loan);
    }
    assert_eq!(
        x86_loan(&mut stock, window, 310),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
    assert_eq!(stock.counters().capacity_refusals, 1);
    assert_eq!(stock.live_children(), 8);
    // The limit counts live children, not forks: once one child is retired
    // and reclaimed, the refused fork is admitted.
    retire(&mut stock, child_of(granted[0], 900)).unwrap();
    let returned = stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |life| window.clear(life).is_cleared(),
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(returned, 1);
    assert!(x86_loan(&mut stock, window, 310).is_ok());
    assert_eq!(stock.counters().capacity_refusals, 1);
    assert!(
        stock
            .counters()
            .families()
            .contains(&("capacity_refusal", 1))
    );
}

/// #3012: a stock with a lifecycle reserve keeps forking live children past
/// its boot records, drawing one never-issued record per fork that finds none
/// to reuse; only a spent reserve refuses, as a counted EAGAIN capacity
/// refusal naming the lifecycle resource. A returned record is reused before
/// any draw.
#[test]
fn kvm_live_children_beyond_boot_records_draw_the_lifecycle_reserve() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..32).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(2),
        )
        .unwrap();
    let base = carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE;
    let reserve = crate::fork_stock::LifecycleReserve::new(
        base,
        base + X86_FORK_LIFECYCLE_OFFSET + 2 * carrick_el1_abi::LIFECYCLE_SLOT_STRIDE,
        3,
    )
    .unwrap();
    // A reserve may not overlap the installed records.
    assert_eq!(
        stock.install_lifecycle_reserve(
            crate::fork_stock::LifecycleReserve::new(base, base + X86_FORK_LIFECYCLE_OFFSET, 1)
                .unwrap()
        ),
        Err(ForkStockServiceError::InvalidRecord)
    );
    stock.install_lifecycle_reserve(reserve).unwrap();
    let mut granted = Vec::new();
    let fork = |stock: &mut ForkStock<UntaggedRoots>, child_mm| {
        let loan = x86_loan(stock, window, child_mm).unwrap();
        guest_initializes(window, loan.lifecycle);
        commit(stock, parent(), loan, 1, 0).unwrap();
        loan
    };
    let reclaim_one = |stock: &mut ForkStock<UntaggedRoots>| {
        stock
            .reclaim(
                &mut NoTableLedger,
                mm(PARENT_MM),
                absent,
                |_| true,
                |life| window.clear(life).is_cleared(),
                |_| done(true),
                &mut sink(),
            )
            .unwrap()
    };
    // The boot records are issued first: no draw while one is free.
    granted.push(fork(&mut stock, 302));
    granted.push(fork(&mut stock, 303));
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 0);
    // Only a fork that finds no free record draws one.
    granted.push(fork(&mut stock, 304));
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 1);
    // A returned record is reused before a draw, while the reserve still
    // holds slots.
    let boot = granted[0].lifecycle;
    retire(&mut stock, child_of(granted[0], 901)).unwrap();
    assert_eq!(reclaim_one(&mut stock), 1);
    granted.push(fork(&mut stock, 305));
    assert_eq!(granted[3].lifecycle, boot);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 1);
    granted.push(fork(&mut stock, 306));
    granted.push(fork(&mut stock, 307));
    assert_eq!(stock.live_children(), 5);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 3);
    assert!(!stock.lifecycle_available());
    assert_eq!(
        x86_loan(&mut stock, window, 308),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
    assert_eq!(stock.counters().capacity_refusals, 1);
    assert_eq!(
        stock
            .counters()
            .capacity_by_resource
            .get(ForkCapacityResource::Lifecycle),
        1
    );
    let refusal = stock.admission_refusal().unwrap();
    assert_eq!(refusal.resource, ForkCapacityResource::Lifecycle);
    assert_eq!(refusal.available_lifecycles, 0);
    // A reclaimed reserve record is reused; the reserve is never drawn again.
    let drawn = granted[5].lifecycle;
    retire(&mut stock, child_of(granted[5], 900)).unwrap();
    assert_eq!(reclaim_one(&mut stock), 1);
    let again = x86_loan(&mut stock, window, 308).unwrap();
    assert_eq!(again.lifecycle, drawn);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 3);
}

/// #3012: the x86 carrier keeps its reserve in a second metadata window
/// (`LifecycleWindows<2>`). A drawn reserve record is proven cold in that
/// window before it is issued: a dirty one is withdrawn as Inventory and the
/// next fork draws the following slot. A returned reserve record is cleared
/// in its own window and reused before any further draw.
#[test]
fn lifecycle_windows_prove_reserve_records_cold_and_clear_them_for_reuse() {
    let base = carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE;
    let reserve_va = base + 0x3e0_0000;
    let mut boot_bytes = MetadataBytes::new();
    let mut reserve_bytes = MetadataBytes::new();
    let boot = boot_bytes.window();
    let reserve_window = reserve_bytes.window_at(reserve_va);
    let windows = LifecycleWindows([boot, reserve_window]);
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..32).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let slots = lifecycle_slots(base, reserve_va, 3).unwrap();
    stock
        .install_lifecycle_reserve(
            crate::fork_stock::LifecycleReserve::new(base, reserve_va, 3).unwrap(),
        )
        .unwrap();
    let loan = |stock: &mut ForkStock<UntaggedRoots>, child_mm| {
        let exec = parent();
        let mut exchange = ForkStockExchange::new(request(exec, child_mm, 1, 1)).unwrap();
        stock.loan(&mut NoTableLedger, exec, &mut exchange, |life| {
            windows.is_zero(life)
        })
    };
    let fork = |stock: &mut ForkStock<UntaggedRoots>, window: LifecycleWindow, child_mm| {
        let granted = loan(stock, child_mm).unwrap();
        guest_initializes(window, granted.lifecycle);
        commit(stock, parent(), granted, 1, 0).unwrap();
        granted
    };
    // The boot record lives in the first window.
    fork(&mut stock, boot, 302);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 0);
    // A dirty never-issued slot is withdrawn, never issued.
    let dirty = reserve_window.ranges(slots[0]).unwrap();
    // SAFETY: in-window test bytes.
    unsafe { dirty[0].0.write(1) };
    assert_eq!(loan(&mut stock, 303), Err(ForkStockRefusal::Inventory));
    assert_eq!(stock.counters().withdrawn_lifecycles, 1);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 1);
    // The next fork draws the following slot, proven cold in the second
    // window.
    let drawn = fork(&mut stock, reserve_window, 303);
    assert_eq!(drawn.lifecycle, slots[1]);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 2);
    // Returned, it is cleared in its own window and reused before a draw,
    // while the reserve still holds a slot.
    retire(&mut stock, child_of(drawn, 900)).unwrap();
    let returned = stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |life| windows.clear(life).is_cleared(),
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(returned, 1);
    assert!(windows.is_zero(slots[1]));
    let again = loan(&mut stock, 304).unwrap();
    assert_eq!(again.lifecycle, slots[1]);
    assert_eq!(stock.counters().reserve_lifecycles_drawn, 2);
    assert!(stock.lifecycle_available());
}

#[test]
fn lifecycle_window_refuses_records_outside_the_window() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let outside = lifecycle_slots(
        carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE,
        carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE + X86_METADATA_LEN,
        1,
    )
    .unwrap()[0];
    assert!(!window.is_zero(outside));
    assert_eq!(window.clear(outside), LifecycleClear::Foreign);
}

/// Fork the next child while the previous one is quarantined but still
/// installed on a slot: the new loan may never contain its pages. Then the
/// previous child leaves its slot and only it is reclaimed.
fn interleaved_cycles<T: ChildAddressTags>(tags: T, cycles: u64) -> ForkStock<T> {
    let mut stock = stock(tags, 6, 2);
    let mut installed: Option<ReservationMm> = None;
    let cleared = RefCell::new(Vec::new());
    for cycle in 0..cycles {
        let child_mm = 302 + cycle;
        let held = stock.quarantined_tables();
        let granted = loan(&mut stock, parent(), child_mm, 1, 1)
            .unwrap_or_else(|refusal| panic!("cycle {cycle}: {refusal:?}"));
        let issued = stock.pending(parent()).unwrap().child_tables.clone();
        assert!(
            issued.iter().all(|page| !held.contains(page)),
            "cycle {cycle}: reissued a page of an installed quarantined MM"
        );
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        retire(&mut stock, child_of(granted, 900 + cycle)).unwrap();
        // The new child is still installed; the previous one has left.
        let previous = installed.replace(mm(child_mm));
        let still = installed;
        let returned = reclaim(&mut stock, |candidate| Some(candidate) != still, &cleared);
        assert_eq!(returned, usize::from(previous.is_some()), "cycle {cycle}");
        assert!(stock.is_quarantined(mm(child_mm)));
        if let Some(previous) = previous {
            assert!(!stock.is_quarantined(previous));
        }
    }
    assert_eq!(stock.counters().returned_children, cycles - 1);
    assert_eq!(stock.counters().capacity_refusals, 0);
    stock
}

#[test]
fn interleaved_untagged_cycles_never_reissue_installed_quarantine() {
    interleaved_cycles(UntaggedRoots, 20);
}

#[test]
fn interleaved_asid_cycles_never_reissue_installed_quarantine() {
    // Two live children at a time: one installed in quarantine, one forking.
    interleaved_cycles(AsidAllocator::with_limit_for_tests(2), 20);
}

#[test]
fn refused_release_keeps_the_child_quarantined_and_its_stock_held() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    let released = RefCell::new(Vec::new());
    assert_eq!(
        stock.reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |absence| {
                released.borrow_mut().push(absence.mm());
                done(false)
            },
            &mut sink(),
        ),
        Ok(0)
    );
    assert_eq!(*released.borrow(), vec![mm(302)]);
    assert!(stock.is_quarantined(mm(302)));
    assert_eq!(stock.table_stock().len(), 3);
    assert!(!stock.lifecycle_available());
    // A refused release is a counted deferral, never a carrier fault; the
    // next drain retries it and returns the stock.
    assert_eq!(stock.counters().reclaim_deferrals, 1);
    assert!(
        stock
            .counters()
            .families()
            .contains(&("reclaim_deferral", 1))
    );
    assert_eq!(reclaim(&mut stock, |_| true, &RefCell::new(Vec::new())), 1);
    assert!(!stock.is_quarantined(mm(302)));
    assert!(stock.lifecycle_available());
}

/// A child whose release is refused does not hold back the children
/// behind it: each candidate is reclaimed or deferred on its own.
#[test]
fn deferred_candidate_does_not_block_later_candidates() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    for child_mm in [302, 303] {
        let granted = loan(&mut stock, parent(), child_mm, 1, 1).unwrap();
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        retire(&mut stock, child_of(granted, 600 + child_mm)).unwrap();
    }
    let result = stock.reclaim(
        &mut NoTableLedger,
        mm(PARENT_MM),
        absent,
        |_| true,
        |_| true,
        |absence| done(absence.mm() != mm(302)),
        &mut sink(),
    );
    assert_eq!(result, Ok(1));
    assert!(stock.is_quarantined(mm(302)));
    assert!(!stock.is_quarantined(mm(303)));
    assert_eq!(stock.counters().reclaim_deferrals, 1);
    assert_eq!(stock.counters().returned_children, 1);
}

/// A clear that fails after a successful release is retried without
/// releasing again.
#[test]
fn failed_clear_after_release_is_retried_without_a_second_release() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    let releases = core::cell::Cell::new(0);
    let clear_ok = core::cell::Cell::new(false);
    let attempt = |stock: &mut ForkStock<UntaggedRoots>| {
        stock.reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| clear_ok.get(),
            |_| true,
            |_| {
                releases.set(releases.get() + 1);
                done(true)
            },
            &mut sink(),
        )
    };
    assert_eq!(attempt(&mut stock), Ok(0));
    assert!(stock.is_quarantined(mm(302)));
    clear_ok.set(true);
    assert_eq!(attempt(&mut stock), Ok(1));
    assert_eq!(releases.get(), 1);
    assert_eq!(stock.counters().reclaim_deferrals, 1);
}

#[test]
fn slot_absence_is_minted_only_when_no_slot_installs_the_mm() {
    assert!(SlotAbsence::scan(mm(302), [0, 303, 301]).is_some());
    assert!(SlotAbsence::scan(mm(302), [0, 302]).is_none());
    // A proof for another MM never licenses this one's reclaim.
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    let foreign = stock.reclaim(
        &mut NoTableLedger,
        mm(PARENT_MM),
        |_| SlotAbsence::scan(mm(999), []),
        |_| true,
        |_| true,
        |_| done(true),
        &mut sink(),
    );
    assert_eq!(foreign, Ok(0));
    assert!(stock.is_quarantined(mm(302)));
}

/// Tags whose release/retire can be made to fail once.
#[derive(Default)]
struct FlakyTags {
    fail_release: bool,
    fail_retire_once: core::cell::Cell<bool>,
}

impl ChildAddressTags for FlakyTags {
    type Tag = ();
    fn allocate(&mut self) -> Option<()> {
        Some(())
    }
    fn wire((): ()) -> Option<Asid> {
        None
    }
    fn release_unpublished(&mut self, (): ()) -> Result<(), ForkStockServiceError> {
        if self.fail_release {
            Err(ForkStockServiceError::InvalidRecord)
        } else {
            Ok(())
        }
    }
    fn retire(&mut self, _: ChildTag<()>, _: SlotAbsence) -> Result<(), ForkStockServiceError> {
        if self.fail_retire_once.replace(false) {
            Err(ForkStockServiceError::InvalidRecord)
        } else {
            Ok(())
        }
    }
}

#[test]
fn loan_refuses_the_exchange_even_when_restore_fails() {
    let mut stock = stock(
        FlakyTags {
            fail_release: true,
            ..FlakyTags::default()
        },
        4,
        1,
    );
    let exec = parent();
    let request = request(exec, 302, 1, 1);
    let mut exchange = ForkStockExchange::new(request).unwrap();
    assert!(
        stock
            .loan(&mut NoTableLedger, exec, &mut exchange, |_| false)
            .is_err()
    );
    // The guest always receives a typed refusal, never a silent record.
    assert!(matches!(exchange.take(request), Some(Err(_))));
}

#[test]
fn reclaim_releases_each_child_once_across_a_retire_failure() {
    let mut stock = stock(FlakyTags::default(), 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    stock.tags_mut_for_tests().fail_retire_once.set(true);
    let releases = core::cell::Cell::new(0);
    let attempt = |stock: &mut ForkStock<FlakyTags>| {
        stock.reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |_| {
                releases.set(releases.get() + 1);
                done(true)
            },
            &mut sink(),
        )
    };
    assert_eq!(attempt(&mut stock), Ok(0));
    assert!(stock.is_quarantined(mm(302)));
    assert_eq!(attempt(&mut stock), Ok(1));
    assert_eq!(releases.get(), 1, "release ran exactly once");
}

/// A broken release ends the drain with its verdict: it is not counted as a
/// deferral, the child stays quarantined with its stock held, and its tables
/// are never cleared (#3061).
#[test]
fn reclaim_ends_on_a_broken_release_without_a_deferral() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    let pages = stock.table_stock().len();
    let broken = BrokenRelease::at("test: broken child release");
    assert_eq!(
        stock.reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| panic!("a broken release clears no table"),
            |_| panic!("a broken release clears no lifecycle"),
            |_| ReleaseOutcome::Broken(broken),
            &mut sink(),
        ),
        Err(ForkStockServiceError::BrokenRelease(broken))
    );
    assert_eq!(stock.counters().reclaim_deferrals, 0);
    assert_eq!(stock.counters().returned_children, 0);
    assert!(stock.is_quarantined(mm(302)));
    assert_eq!(stock.table_stock().len(), pages);
}

/// The shared release reads a frame-inventory refusal as `Broken`, never
/// "not now": no drain can repair one (`MmRetireBroken`, #3061). Before
/// the fix every refusal, `NotEmpty` included, deferred to the next drain.
#[test]
fn release_child_mm_reads_an_inventory_refusal_as_broken() {
    use carrick_core_abi::{MmReleaseReceipt, Refusal, RetiredReturns};
    struct Refusing;
    #[allow(clippy::unimplemented)]
    impl crate::PhysicalFrameInventory for Refusing {
        fn bind(
            &self,
            _owner: crate::GuestFrameOwner,
        ) -> std::sync::Arc<dyn crate::FrameCowAuthority> {
            unimplemented!()
        }
        fn allocate_backing_ids(
            &self,
        ) -> Result<(crate::FrameId, crate::MappingId), Box<dyn std::error::Error + Send + Sync>>
        {
            Err("unused in test".into())
        }
        fn retire_mm(&self, _mm: MmGeneration) -> Result<usize, crate::MmRetireBroken> {
            Err(crate::MmRetireBroken::new(
                "MM retirement left mappings live in the MM",
            ))
        }
        fn frame_is_mapped(&self, _frame: crate::FrameId) -> bool {
            false
        }
    }
    struct NoReturns;
    impl RetiredReturns for NoReturns {
        fn settle_whole_mm(&self, _: MmReleaseReceipt) -> Result<usize, Refusal> {
            panic!("a refused inventory mints no release receipt")
        }
    }
    let region = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: aligned zero-valid residency ABI record in retained owned storage.
    let residency = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
            .cast::<carrick_el1_abi::FrameGrantResidencyTable>()
    };
    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let absence = absent(mm(302)).unwrap();
    assert_eq!(
        release_unpublished_child_mm(&spaces, &Refusing, residency, &NoReturns, &absence),
        ReleaseOutcome::Broken(BrokenRelease::at(
            "MM retirement left mappings live in the MM"
        ))
    );
    // The same MM with a willing inventory and nothing owed is done.
    struct Empty;
    impl RetiredReturns for Empty {
        fn settle_whole_mm(&self, _: MmReleaseReceipt) -> Result<usize, Refusal> {
            Ok(0)
        }
    }
    assert_eq!(
        release_unpublished_child_mm(&spaces, &DummyInventory, residency, &Empty, &absence),
        ReleaseOutcome::Done
    );
}

/// Release happens inside reclaim, per candidate, before that candidate's
/// stock is reissued: a later candidate's refusal neither skips nor undoes
/// an earlier candidate's completed release and return.
#[test]
fn second_candidate_refusal_keeps_first_candidate_released_and_returned() {
    let mut stock = stock(UntaggedRoots, 8, 2);
    for child_mm in [302, 303] {
        let granted = loan(&mut stock, parent(), child_mm, 1, 1).unwrap();
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        retire(&mut stock, child_of(granted, 600 + child_mm)).unwrap();
    }
    let order = RefCell::new(Vec::new());
    let result = stock.reclaim(
        &mut NoTableLedger,
        mm(PARENT_MM),
        absent,
        |_| {
            order.borrow_mut().push("clear");
            true
        },
        |_| true,
        |absence| {
            order.borrow_mut().push(if absence.mm() == mm(302) {
                "release 302"
            } else {
                "refuse 303"
            });
            done(absence.mm() == mm(302))
        },
        &mut sink(),
    );
    assert_eq!(result, Ok(1));
    // 302 was released before its tables were cleared and returned.
    assert_eq!(*order.borrow(), vec!["release 302", "clear", "refuse 303"]);
    assert!(!stock.is_quarantined(mm(302)));
    assert!(stock.is_quarantined(mm(303)));
    assert_eq!(stock.counters().returned_children, 1);
}

#[test]
fn unreserved_commit_cannot_bypass_physical_custody_admission() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::new(2).unwrap(),
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut commit = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
    assert_eq!(
        stock.settle(
            &mut NoTableLedger,
            parent(),
            &mut commit,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        ),
        Err(ForkStockServiceError::InvalidRecord),
        "every Commit must consume pre-publication physical custody admission"
    );
    assert_eq!(stock.live_children(), 0);
    assert!(stock.pending(parent()).is_some());
}

/// Reservation validates the whole completion before retaining physical custody,
/// and committing without an admitted reservation is refused.
#[test]
fn reserve_custody_refuses_invalid_completion_before_retaining_physical_custody() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve_dirty =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    assert_eq!(
        stock
            .reserve_custody(
                parent(),
                &mut reserve_dirty,
                |_| true,
                |_| false,
                |_, _, _| panic!("retain_physical must not run when unused tables are dirty"),
                &mut sink()
            )
            .unwrap_err(),
        ForkStockRefusal::Invalid
    );
    let mut reserve_unresolvable =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    assert_eq!(
        stock
            .reserve_custody(
                parent(),
                &mut reserve_unresolvable,
                |_| false,
                |_| true,
                |_, _, _| panic!("retain_physical must not run when tables are unresolvable"),
                &mut sink()
            )
            .unwrap_err(),
        ForkStockRefusal::Inventory
    );
    assert!(stock.pending(parent()).is_some(), "nothing consumed");
    let mut unreserved_commit = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
    assert_eq!(
        stock.commit_admitted(&mut NoTableLedger, parent(), &mut unreserved_commit),
        Err(ForkStockServiceError::InvalidRecord)
    );
    let mut reserve_ok =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    assert!(
        stock
            .reserve_custody(
                parent(),
                &mut reserve_ok,
                |_| true,
                |_| true,
                |_, _, _| Ok(()),
                &mut sink()
            )
            .is_ok()
    );
}

/// #3079 (B): the host fork stock settles a rebased request by identity:
/// `reserve_custody` decodes the rebased snapshot, passes the rebased request
/// to `retain_physical`, and `commit_admitted` accepts only the matching
/// rebased completion while refusing stale or mismatched snapshots.
#[test]
fn host_fork_stock_settles_rebased_completion_and_refuses_stale_or_mismatched_snapshot() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let rebased_snapshot = carrick_el1_abi::PortalForkSnapshot {
        generation: ReservationGeneration::new(0x8000_0000_0000_0009).unwrap(),
        sequence: NonZeroU64::new(0xc000_0000_0000_0042).unwrap(),
    };
    let rebased_request = granted.request.rebased(rebased_snapshot);
    assert_eq!(rebased_request.identity(), granted.request.identity());
    assert_ne!(rebased_request, granted.request);
    let completion = |req: carrick_el1_abi::PortalForkRequest| PortalForkCompletion {
        request: req,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe { El1MmHandle::from_admitted_owner(CARRIER, req.child_mm, NonZeroU64::MIN) },
        parent_generation: ReservationGeneration::new(0x8000_0000_0000_000a).unwrap(),
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let rebased_done = completion(rebased_request);

    // Cleared snapshot word is refused before `retain_physical` runs.
    let mut cleared = ForkStockSettlement::reserve(
        granted,
        rebased_done,
        KernelVa::new(0xffff_8000_0001_0000),
        0,
    )
    .unwrap();
    let mut words = cleared.raw_words();
    words[14] = 0;
    cleared = ForkStockSettlement::from_raw_words(words);
    assert_eq!(
        stock
            .reserve_custody(
                parent(),
                &mut cleared,
                |_| true,
                |_| true,
                |_, _, _| panic!("retain_physical must not run on a cleared snapshot"),
                &mut sink()
            )
            .unwrap_err(),
        ForkStockRefusal::Invalid
    );

    // A valid rebased reservation is accepted and hands `retain_physical` the
    // rebased request rather than the stale loan snapshot.
    let mut reserve = ForkStockSettlement::reserve(
        granted,
        rebased_done,
        KernelVa::new(0xffff_8000_0001_0000),
        0,
    )
    .unwrap();
    let mut retained_request = None;
    let admitted = stock
        .reserve_custody(
            parent(),
            &mut reserve,
            |_| true,
            |_| true,
            |req, _, _| {
                retained_request = Some(req);
                Ok(())
            },
            &mut sink(),
        )
        .expect("rebased reservation settles on the host stock");
    assert_eq!(retained_request, Some(rebased_request));
    assert_eq!(admitted.completion, rebased_done);

    // A commit naming the pre-rebase (stale) snapshot disagrees with the
    // reserved completion and is refused without consuming the loan.
    let mut stale_commit =
        ForkStockSettlement::commit_reserved(granted, completion(granted.request)).unwrap();
    assert_eq!(
        stock.commit_admitted(&mut NoTableLedger, parent(), &mut stale_commit),
        Err(ForkStockServiceError::InvalidRecord)
    );
    assert!(stock.pending(parent()).is_some());

    // The matching rebased commit succeeds and retires the pending loan.
    let mut commit = ForkStockSettlement::commit_reserved(granted, rebased_done).unwrap();
    stock
        .commit_admitted(&mut NoTableLedger, parent(), &mut commit)
        .expect("matching rebased commit settles");
    assert!(stock.pending(parent()).is_none());
    assert_eq!(stock.live_children(), 1);
}

/// #3079: `ROOT_FORK_SEED` runs after `prepare_mm` (`reserve_custody`) so
/// contended reruns never pay it. Binding the root's executable identity onto
/// the authenticated execution's pending admitted custody before
/// `commit_admitted` delivers it into the committed child; a foreign or
/// unreserved execution receives `None`.
#[test]
fn pending_admitted_physical_mut_binds_root_seed_executable_into_committed_child() {
    let mut stock: ForkStock<UntaggedRoots, Option<u64>> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    let mut exchange = ForkStockExchange::new(request(parent(), 302, 2, 1)).unwrap();
    let granted = stock
        .loan(&mut NoTableLedger, parent(), &mut exchange, |_| true)
        .unwrap();
    assert!(
        stock.pending_admitted_physical_mut(parent()).is_none(),
        "unreserved loan has no admitted custody yet"
    );
    let completion = PortalForkCompletion {
        request: granted.request,
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 0)
            .unwrap();
    stock
        .reserve_custody(
            parent(),
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(None),
            &mut sink(),
        )
        .unwrap();

    // A foreign execution binding cannot mutate the reserved custody.
    let mut foreign = parent();
    foreign.binding.task = EntryTaskKey::from_raw(999);
    assert!(stock.pending_admitted_physical_mut(foreign).is_none());

    // The authenticated execution binds its root executable seed before commit.
    *stock
        .pending_admitted_physical_mut(parent())
        .expect("authenticated execution sees its reserved custody") = Some(0xdead_beef);

    let mut commit = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
    stock
        .commit_admitted(&mut NoTableLedger, parent(), &mut commit)
        .unwrap();
    let child_op = carrick_el1_abi::PortalOperation {
        carrier: CARRIER,
        mm: granted.request.child_mm,
        incarnation: NonZeroU64::MIN,
        sequence: NonZeroU64::MIN,
    };
    let child_root =
        RootGpa::page_aligned(FrameGpa::new(granted.request.child_tables.base)).unwrap();
    assert_eq!(
        stock.child_custody(child_op, child_root),
        Some(&Some(0xdead_beef))
    );
}

/// Every loan refusal is counted by its typed reason and named, so a run
/// report says why a fork failed.
#[test]
fn every_refusal_reason_is_counted_and_named() {
    let mut stock = stock(UntaggedRoots, 4, 2);
    let exec = parent();
    // Stale: a request naming another binding.
    let mut foreign = exec;
    foreign.binding.task = EntryTaskKey::from_raw(999);
    let mut exchange = ForkStockExchange::new(request(foreign, 302, 1, 1)).unwrap();
    assert_eq!(
        stock.loan(&mut NoTableLedger, exec, &mut exchange, |_| true),
        Err(ForkStockRefusal::Stale)
    );
    // Inventory: a dirty lifecycle record (withdrawn).
    let mut exchange = ForkStockExchange::new(request(exec, 302, 1, 1)).unwrap();
    assert_eq!(
        stock.loan(&mut NoTableLedger, exec, &mut exchange, |_| false),
        Err(ForkStockRefusal::Inventory)
    );
    // Capacity: more table pages than the stock holds.
    assert_eq!(
        loan(&mut stock, exec, 302, 8, 1),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Tables))
    );
    let counters = stock.counters();
    assert_eq!(counters.stale_refusals, 1);
    assert_eq!(counters.inventory_refusals, 1);
    assert_eq!(counters.capacity_refusals, 1);
    assert_eq!(counters.withdrawn_lifecycles, 1);
    let families = counters.families();
    for (family, count) in [
        ("stale_refusal", 1),
        ("inventory_refusal", 1),
        ("capacity_refusal", 1),
        ("withdrawn_lifecycle", 1),
    ] {
        assert!(
            families.contains(&(family, count)),
            "{family} in {families:?}"
        );
    }
    assert!(families.iter().all(|(_, count)| *count != 0));
}

#[test]
fn refusal_reports_installed_quarantine_and_exact_lifecycle_resource() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    retire(&mut stock, child_of(granted, 900)).unwrap();
    let cleared = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| false, &cleared), 0);
    assert_eq!(
        loan(&mut stock, parent(), 303, 1, 1),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle))
    );
    let refusal = stock.admission_refusal().unwrap();
    assert_eq!(refusal.resource, ForkCapacityResource::Lifecycle);
    assert_eq!(refusal.available_lifecycles, 0);
    assert_eq!(
        refusal.quarantine,
        vec![ForkQuarantineState {
            mm: 302,
            absent: false,
            carrier_released: false,
        }]
    );
    assert!(cleared.borrow().is_empty());
    assert_eq!(stock.counters().capacity_refusals, 1);
}

#[test]
fn reserve_custody_refuses_retired_munmap_backing_and_rolls_back_earlier_pins() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct PhysicalPin(Arc<AtomicUsize>);
    impl ReleasesOnDrop for PhysicalPin {}
    impl Drop for PhysicalPin {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped_first = Arc::new(AtomicUsize::new(0));
    let mut stock: ForkStock<UntaggedRoots, Vec<PhysicalPin>> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    let exec = parent();
    let mut exchange = ForkStockExchange::new(request(exec, 302, 2, 1)).unwrap();
    let granted = stock
        .loan(&mut NoTableLedger, exec, &mut exchange, |_| true)
        .unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        // SAFETY: exact admitted child fixture.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 2)
            .unwrap();
    let result = stock.reserve_custody(
        exec,
        &mut reserve,
        |_| true,
        |_| true,
        |_req, _addr, count| {
            assert_eq!(count, 2);
            let _pin = PhysicalPin(Arc::clone(&dropped_first));
            // Second mapping's stage-2 record entered RetirementRequested from concurrent munmap.
            Err(ForkStockRefusal::Inventory)
        },
        &mut sink(),
    );
    assert_eq!(result.unwrap_err(), ForkStockRefusal::Inventory);
    assert_eq!(
        reserve.take(granted),
        Some(Err(ForkStockRefusal::Inventory))
    );
    assert_eq!(
        dropped_first.load(Ordering::SeqCst),
        1,
        "earlier pin in the batch must be dropped immediately when reservation refuses"
    );
    assert_eq!(stock.counters().inventory_refusals, 1);
    assert!(stock.pending(exec).unwrap().admitted_custody().is_none());
    assert_eq!(stock.live_children(), 0);

    // The guest scrubs and aborts the loan back to stock.
    let mut abort = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            exec,
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert!(stock.pending(parent()).is_none());
    assert_eq!(stock.table_stock().len(), 4);
    assert!(stock.lifecycle_available());
}

#[test]
fn admitted_custody_token_drops_reserved_pins_on_abort_and_consumes_infallibly_on_commit() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct PhysicalPin(Arc<AtomicUsize>);
    impl ReleasesOnDrop for PhysicalPin {}
    impl Drop for PhysicalPin {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let mut stock: ForkStock<UntaggedRoots, Vec<PhysicalPin>> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    let exec = parent();

    // 1. Reserve custody, then abort before commit: reserved pins drop on abort.
    let mut exchange = ForkStockExchange::new(request(exec, 302, 2, 1)).unwrap();
    let granted = stock
        .loan(&mut NoTableLedger, exec, &mut exchange, |_| true)
        .unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        // SAFETY: exact admitted child fixture.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 1)
            .unwrap();
    stock
        .reserve_custody(
            exec,
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(vec![PhysicalPin(Arc::clone(&dropped))]),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(reserve.take(granted), Some(Ok(())));
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    let mut abort = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            exec,
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "aborting a loan with reserved custody must drop its physical pins"
    );

    // 2. Reserve custody, then commit_admitted: consumes the admitted custody into CommittedChild.
    let mut exchange = ForkStockExchange::new(request(exec, 303, 2, 1)).unwrap();
    let granted = stock
        .loan(&mut NoTableLedger, exec, &mut exchange, |_| true)
        .unwrap();
    let completion = PortalForkCompletion {
        request: granted.request,
        // SAFETY: exact admitted child fixture.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 0,
    };
    let mut reserve =
        ForkStockSettlement::reserve(granted, completion, KernelVa::new(0xffff_8000_0001_0000), 1)
            .unwrap();
    stock
        .reserve_custody(
            exec,
            &mut reserve,
            |_| true,
            |_| true,
            |_, _, _| Ok(vec![PhysicalPin(Arc::clone(&dropped))]),
            &mut sink(),
        )
        .unwrap();
    let mut commit = ForkStockSettlement::commit_reserved(granted, completion).unwrap();
    stock
        .commit_admitted(&mut NoTableLedger, exec, &mut commit)
        .unwrap();
    assert_eq!(commit.take(granted), Some(Ok(())));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    let child = child_of(granted, 44);
    let mut retire = NativeChildRetire::new(child.binding, child.context).unwrap();
    stock.retire_child(child, &mut retire).unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    stock
        .reclaim(
            &mut NoTableLedger,
            mm(PARENT_MM),
            absent,
            |_| true,
            |_| true,
            |_| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
}

#[derive(Default)]
struct RecordingLedger {
    live: std::collections::BTreeSet<(RootGpa, u64)>,
}

impl ForkTableLedger for RecordingLedger {
    fn grant(&mut self, page: RootGpa, mm: ReservationMm) -> bool {
        self.live.insert((page, mm.raw()))
    }

    fn give_back(&mut self, page: RootGpa, mm: ReservationMm) {
        assert!(
            self.live.remove(&(page, mm.raw())),
            "unexpected give_back {page:?} {mm:?}"
        );
    }
}

fn backing_txn(
    owner: El1MmHandle,
    root: RootGpa,
    generation: u64,
    tables: carrick_mmu_core::aarch64::descriptor_txn::TableGrants,
) -> carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};

    DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: NonZeroU64::new(owner.mm().raw()).unwrap(),
            generation: NonZeroU64::new(generation).unwrap(),
        },
        root: SubstrateGpa(root.address().raw()),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: 0x6000_0000 + generation * 0x1_0000,
                ipa: 0x8000_0000 + generation * 0x1_0000,
                len: 0x1_0000,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(0x6000_0000 + generation * 0x1_0000, 4096),
            backing: BackingIdentity {
                frame_id: NonZeroU64::new(generation).unwrap(),
                mapping_id: NonZeroU64::new(generation).unwrap(),
                owner_generation: NonZeroU64::MIN,
                inventory_revision: NonZeroU64::MIN,
            },
        },
        tables,
    }
}

fn applied_backing_receipt(
    txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    tables_linked: u8,
) -> carrick_mmu_core::aarch64::descriptor_txn::DescriptorReceipt {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorApplied, DescriptorOutcome, DescriptorReceipt, ReclaimedTables,
    };
    let carrick_mmu_core::aarch64::descriptor_txn::DescriptorOp::Prepare {
        publication,
        resident,
        ..
    } = txn.op
    else {
        unreachable!()
    };
    DescriptorReceipt {
        id: txn.id,
        digest: txn.digest(),
        outcome: DescriptorOutcome::Applied(DescriptorApplied {
            pages: publication.len / 4096,
            resident,
            tables_linked,
            reclaimed: ReclaimedTables::NONE,
            live_stores: 1,
            flush_required: false,
        }),
    }
}

fn refused_backing_receipt(
    txn: &carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
) -> carrick_mmu_core::aarch64::descriptor_txn::DescriptorReceipt {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOutcome, DescriptorReceipt, DescriptorRefusal,
    };
    DescriptorReceipt {
        id: txn.id,
        digest: txn.digest(),
        outcome: DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot),
    }
}

#[test]
fn empty_native_descriptor_demand_does_not_touch_unrelated_stock() {
    for population in [16, 256, 4096] {
        let mut stock = stock(UntaggedRoots, population, 1);
        let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
        commit(&mut stock, parent(), granted, 1, 0).unwrap();
        let child = child_of(granted, 44);
        let owner = stock.child_owner(granted.request.child_mm).unwrap();
        // Returned spare pages need not be sorted. An empty demand has no
        // authority or work reason to visit/reorder this unrelated population.
        stock.tables.taking().reverse();
        let before = stock.table_stock().to_vec();
        let reservation = stock
            .reserve_native_descriptor_tables(&mut NoTableLedger, owner, child.context.root, 0)
            .unwrap();
        assert!(reservation.descriptor_tables().as_slice().is_empty());
        assert_eq!(
            stock.table_stock(),
            before,
            "empty demand touched spare population={population}"
        );
        stock.cancel_native_descriptor_tables(&mut NoTableLedger, reservation);
        assert_eq!(stock.table_stock(), before);
    }
}

#[test]
fn registered_root_draws_shared_tables_and_retires_once() {
    let mut stock = stock(UntaggedRoots, 24, 1);
    let root = parent();
    // SAFETY: this fixture owns the admitted root incarnation.
    let owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN) };
    stock.register_root(owner, root.context.root).unwrap();
    // SAFETY: a distinct admitted generation is used to check retirement auth.
    let stale = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::new(2).unwrap())
    };
    assert!(matches!(
        stock.retire_exited_execution(stale, root.context.root),
        Err(ForkStockServiceError::StaleExecution)
    ));
    let before = stock.table_stock().len();
    let reservation = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root.context.root, 7)
        .unwrap();
    let second = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root.context.root, 7)
        .unwrap();
    assert_eq!(stock.table_stock().len(), before - 14);
    for (generation, reservation) in [(1, reservation), (2, second)] {
        let txn = backing_txn(
            owner,
            root.context.root,
            generation,
            reservation.descriptor_tables(),
        );
        stock
            .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
            .unwrap();
        stock
            .settle_native_descriptor_tables(
                &mut NoTableLedger,
                owner,
                root.context.root,
                &applied_backing_receipt(&txn, 7),
            )
            .unwrap();
    }
    assert_eq!(stock.table_stock().len(), before - 14);
    stock.retire_exited_root(owner.mm());
    stock.retire_exited_root(owner.mm());
    assert!(stock.register_root(owner, root.context.root).is_err());
    assert_eq!(
        stock
            .reclaim(
                &mut NoTableLedger,
                mm(999),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink()
            )
            .unwrap(),
        1
    );
    assert_eq!(stock.table_stock().len(), before);
    assert_eq!(
        stock
            .reclaim(
                &mut NoTableLedger,
                mm(999),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink()
            )
            .unwrap(),
        0
    );
    stock.register_root(owner, root.context.root).unwrap();
}

/// A registered root withdraws an unanswered submission exactly like a
/// child: x86's settle-before-park withdraws the root MM's selected window.
#[test]
fn registered_root_withdraws_a_submitted_reservation() {
    let mut stock = stock(UntaggedRoots, 24, 1);
    let root = parent();
    // SAFETY: this fixture owns the admitted root incarnation.
    let owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN) };
    stock.register_root(owner, root.context.root).unwrap();
    let before = stock.table_stock().len();
    let reservation = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root.context.root, 3)
        .unwrap();
    let txn = backing_txn(owner, root.context.root, 1, reservation.descriptor_tables());
    stock
        .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
        .unwrap();
    // SAFETY: a distinct admitted generation must not withdraw it.
    let stale = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::new(2).unwrap())
    };
    assert!(matches!(
        stock.cancel_submitted_native_descriptor_tables(
            &mut NoTableLedger,
            stale,
            root.context.root,
            txn.id.generation,
        ),
        Err(ForkStockServiceError::StaleExecution)
    ));
    stock
        .cancel_submitted_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            root.context.root,
            txn.id.generation,
        )
        .unwrap();
    assert_eq!(stock.table_stock().len(), before);
}

#[test]
fn registered_root_and_child_reserve_disjoint_shared_tables() {
    let mut stock = stock(UntaggedRoots, 40, 1);
    let root = parent();
    // SAFETY: this fixture owns the admitted initial MM.
    let owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN) };
    stock.register_root(owner, root.context.root).unwrap();
    let granted = loan(&mut stock, root, 302, 1, 1).unwrap();
    commit(&mut stock, root, granted, 1, 0).unwrap();
    let child = child_of(granted, 44);
    let child_owner = stock.child_owner(granted.request.child_mm).unwrap();
    let root_tables = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root.context.root, 7)
        .unwrap();
    let child_tables = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, child_owner, child.context.root, 7)
        .unwrap();
    assert!(
        root_tables
            .pages()
            .iter()
            .all(|page| !child_tables.pages().contains(page))
    );
    stock.cancel_native_descriptor_tables(&mut NoTableLedger, root_tables);
    stock.cancel_native_descriptor_tables(&mut NoTableLedger, child_tables);
}

#[test]
fn many_native_backing_supplies_return_unused_tables_across_two_children() {
    use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

    let mut stock = stock(UntaggedRoots, 40, 2);
    let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
    commit(&mut stock, parent(), second, 1, 0).unwrap();
    let children = [child_of(first, 44), child_of(second, 45)];
    let before = stock.table_stock().len();
    let mut linked = 0;

    for generation in 1..=512 {
        let child = children[generation as usize % children.len()];
        let owner = stock.child_owner(mm(child.binding.mm.raw())).unwrap();
        let reservation = stock
            .reserve_native_descriptor_tables(
                &mut NoTableLedger,
                owner,
                child.context.root,
                MAX_TABLE_GRANTS,
            )
            .unwrap();
        let txn = backing_txn(
            owner,
            child.context.root,
            generation,
            reservation.descriptor_tables(),
        );
        stock
            .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
            .unwrap();
        let refused = generation % 63 == 0;
        let tables_linked = u8::from(!refused && generation % 64 == 0);
        linked += usize::from(tables_linked);
        let receipt = if refused {
            refused_backing_receipt(&txn)
        } else {
            applied_backing_receipt(&txn, tables_linked)
        };
        stock
            .settle_native_descriptor_tables(
                &mut NoTableLedger,
                owner,
                child.context.root,
                &receipt,
            )
            .unwrap();
        assert_eq!(stock.table_stock().len(), before - linked);
    }

    assert_eq!(linked, 8);
    assert_eq!(stock.table_stock().len(), before - linked);

    let child = children[0];
    let owner = stock.child_owner(mm(child.binding.mm.raw())).unwrap();
    let reservation = stock
        .reserve_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            child.context.root,
            MAX_TABLE_GRANTS,
        )
        .unwrap();
    let txn = backing_txn(
        owner,
        child.context.root,
        513,
        reservation.descriptor_tables(),
    );
    stock
        .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
        .unwrap();
    stock
        .cancel_submitted_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            child.context.root,
            txn.id.generation,
        )
        .unwrap();
    assert_eq!(stock.table_stock().len(), before - linked);

    for child in children {
        retire(&mut stock, child).unwrap();
    }
    let cleared = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 2);
    assert_eq!(cleared.borrow().len(), linked + children.len());
    assert_eq!(stock.table_stock().len(), 40);
}

#[test]
fn native_backing_table_exhaustion_is_counted_without_losing_stock() {
    use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

    let mut stock = stock(UntaggedRoots, 8, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    let child = child_of(granted, 44);
    let owner = stock.child_owner(granted.request.child_mm).unwrap();
    let before = stock.table_stock().to_vec();

    assert!(matches!(
        stock.reserve_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            child.context.root,
            MAX_TABLE_GRANTS,
        ),
        Err(ForkStockServiceError::DescriptorTableCapacity)
    ));
    assert_eq!(stock.table_stock(), before);
    assert_eq!(stock.counters().descriptor_capacity_refusals, 1);
}

#[test]
fn child_exit_racing_native_supply_quarantines_pending_pages_with_peer_live() {
    use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

    let mut stock = stock(UntaggedRoots, 40, 2);
    let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
    commit(&mut stock, parent(), second, 1, 0).unwrap();
    let first_child = child_of(first, 44);
    let second_child = child_of(second, 45);
    let owner = stock.child_owner(first.request.child_mm).unwrap();
    let before = stock.table_stock().len();
    let reservation = stock
        .reserve_native_descriptor_tables(
            &mut NoTableLedger,
            owner,
            first_child.context.root,
            MAX_TABLE_GRANTS,
        )
        .unwrap();
    let pending_pages = reservation.pages().to_vec();
    let txn = backing_txn(
        owner,
        first_child.context.root,
        1,
        reservation.descriptor_tables(),
    );
    stock
        .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
        .unwrap();

    // The exit checkpoint can win after the host submitted the supply but
    // before the child applies its reply. Retirement owns that unfinished
    // transaction; it must not turn the child's exit into a carrier failure.
    retire(&mut stock, first_child).unwrap();
    assert_eq!(stock.live_children(), 2, "the peer remains live");
    assert_eq!(stock.table_stock().len(), before - MAX_TABLE_GRANTS);
    let cleared = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert!(
        pending_pages
            .iter()
            .all(|page| cleared.borrow().contains(page)),
        "possibly linked grants clear only through quarantine"
    );
    assert_eq!(stock.live_children(), 1);

    retire(&mut stock, second_child).unwrap();
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert_eq!(stock.table_stock().len(), 40);
}

#[test]
fn early_fault_reply_return_quarantines_every_pending_supply_with_peer_live() {
    use carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS;

    let mut stock = stock(UntaggedRoots, 40, 2);
    let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), first, 1, 0).unwrap();
    let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
    commit(&mut stock, parent(), second, 1, 0).unwrap();
    let first_child = child_of(first, 44);
    let second_child = child_of(second, 45);
    let owner = stock.child_owner(first.request.child_mm).unwrap();
    let before = stock.table_stock().len();
    let mut pending_pages = Vec::new();
    for generation in 1..=2 {
        let reservation = stock
            .reserve_native_descriptor_tables(
                &mut NoTableLedger,
                owner,
                first_child.context.root,
                MAX_TABLE_GRANTS,
            )
            .unwrap();
        pending_pages.extend_from_slice(reservation.pages());
        let txn = backing_txn(
            owner,
            first_child.context.root,
            generation,
            reservation.descriptor_tables(),
        );
        stock
            .track_native_descriptor_tables(&mut NoTableLedger, reservation, txn)
            .unwrap();
    }

    // Stale target/current-word checks can return before the guest settlement
    // crossing. Every pending supply for the exiting child must move into the
    // same terminal quarantine while the unrelated child remains live.
    retire(&mut stock, first_child).unwrap();
    assert_eq!(stock.live_children(), 2, "the peer remains live");
    assert_eq!(stock.table_stock().len(), before - 2 * MAX_TABLE_GRANTS);
    let cleared = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert!(
        pending_pages
            .iter()
            .all(|page| cleared.borrow().contains(page)),
        "all possibly linked grants clear before reuse"
    );
    assert_eq!(stock.live_children(), 1);

    retire(&mut stock, second_child).unwrap();
    assert_eq!(reclaim(&mut stock, |_| true, &cleared), 1);
    assert_eq!(stock.table_stock().len(), 40);
}

#[derive(Debug)]
struct TestTableReservation(Vec<RootGpa>);

impl NativeForkTableReservation for TestTableReservation {
    fn arenas(&self) -> &[RootGpa] {
        &self.0
    }
}

struct DummyInventory;

#[allow(clippy::unimplemented)]
impl crate::PhysicalFrameInventory for DummyInventory {
    fn bind(&self, _owner: crate::GuestFrameOwner) -> std::sync::Arc<dyn crate::FrameCowAuthority> {
        unimplemented!()
    }

    fn allocate_backing_ids(
        &self,
    ) -> Result<(crate::FrameId, crate::MappingId), Box<dyn std::error::Error + Send + Sync>> {
        Err("unused in test".into())
    }

    fn retire_mm(
        &self,
        _mm: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, crate::MmRetireBroken> {
        Ok(0)
    }

    fn frame_is_mapped(&self, _frame: crate::FrameId) -> bool {
        false
    }
}

#[test]
fn second_root_reuses_carrier_fork_stock_after_first_root_exits() {
    let tables = std::sync::Arc::new(TestTableReservation(vec![page(0x9a00_0000_0000)]));
    let inventory: std::sync::Arc<dyn crate::PhysicalFrameInventory> =
        std::sync::Arc::new(DummyInventory);
    let first_resources = NativeForkStockResources {
        tables: tables.clone(),
        inventory: std::sync::Arc::clone(&inventory),
    };
    let second_resources = NativeForkStockResources {
        tables,
        inventory: std::sync::Arc::clone(&inventory),
    };
    let foreign_tables = NativeForkStockResources {
        tables: std::sync::Arc::new(TestTableReservation(vec![page(0x9a00_0040_0000)])),
        inventory: std::sync::Arc::clone(&inventory),
    };
    let foreign_inventory = NativeForkStockResources {
        tables: std::sync::Arc::new(TestTableReservation(vec![page(0x9a00_0000_0000)])),
        inventory: std::sync::Arc::new(DummyInventory),
    };
    assert!(first_resources.matches(&second_resources));
    assert!(!first_resources.matches(&foreign_tables));
    assert!(!first_resources.matches(&foreign_inventory));

    let mut stock = stock(UntaggedRoots, 2, 1);
    let mut ledger = RecordingLedger::default();
    let root1 = execution(41, 0, PARENT_MM, 0x1000);
    let mut exchange1 = ForkStockExchange::new(request(root1, 302, 1, 1)).unwrap();
    let granted1 = stock
        .loan(&mut ledger, root1, &mut exchange1, |_| true)
        .unwrap();
    let completion1 = PortalForkCompletion {
        request: granted1.request,
        // SAFETY: test receipt for the exact admitted loan.
        child: unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, granted1.request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4096,
        parent_tables_used: 4096,
    };
    let mut reserve1 = ForkStockSettlement::reserve(
        granted1,
        completion1,
        KernelVa::new(0xffff_8000_0001_0000),
        0,
    )
    .unwrap();
    stock
        .reserve_custody(
            root1,
            &mut reserve1,
            |_| true,
            |_| true,
            |_, _, _| Ok(()),
            &mut sink(),
        )
        .unwrap();
    let mut settlement1 = ForkStockSettlement::commit_reserved(granted1, completion1).unwrap();
    stock
        .settle(
            &mut ledger,
            root1,
            &mut settlement1,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert!(stock.table_stock().is_empty());

    retire(&mut stock, child_of(granted1, 900)).unwrap();
    stock.retire_exited_root(mm(PARENT_MM));
    assert!(stock.is_quarantined(mm(302)));
    assert!(stock.is_quarantined(mm(PARENT_MM)));

    let root2_mm = 401;
    let root2 = execution(51, 0, root2_mm, 0x2000);
    let released = RefCell::new(Vec::new());
    let reclaimed = stock
        .reclaim(
            &mut ledger,
            mm(root2_mm),
            absent,
            |_| true,
            |_| true,
            |absence| {
                released.borrow_mut().push(absence.mm());
                done(true)
            },
            &mut sink(),
        )
        .unwrap();
    assert_eq!(reclaimed, 2);
    assert_eq!(*released.borrow(), vec![mm(302)]);
    assert!(ledger.live.is_empty());
    assert_eq!(stock.table_stock().len(), 2);
    assert!(stock.lifecycle_available());

    let mut exchange2 = ForkStockExchange::new(request(root2, 402, 1, 1)).unwrap();
    let granted2 = stock
        .loan(&mut ledger, root2, &mut exchange2, |_| true)
        .unwrap();
    assert_eq!(granted2.request.child_mm, mm(402));
}

#[test]
fn accepted_cold_lifecycle_publishes_all_affinity_aliases_and_abort_scrubs_them() {
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let mut stock = ForkStock::<UntaggedRoots>::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            x86_lifecycles(1),
        )
        .unwrap();
    let mut exchange = ForkStockExchange::new(request(parent(), 302, 1, 1)).unwrap();
    let mut aliases = None;
    let granted = stock
        .loan(&mut NoTableLedger, parent(), &mut exchange, |life| {
            aliases = window.prepare_affinity_aliases(life);
            aliases.is_some()
        })
        .unwrap();
    assert!(
        window.is_zero(granted.lifecycle),
        "preparation must not dirty unaccepted stock"
    );
    aliases.unwrap().publish();
    let ranges = window.ranges(granted.lifecycle).unwrap();
    let controls = unsafe {
        core::slice::from_raw_parts(
            ranges[1].0.cast::<carrick_el1_abi::ThreadControlSlot>(),
            carrick_el1_abi::THREAD_POOL_ENTRIES + 1,
        )
    };
    for (index, control) in controls.iter().enumerate() {
        let source = control.affinity_source();
        let authority = core::ptr::from_ref(control.affinity_authority()).addr() as u64;
        let offset = authority - core::ptr::from_ref(control).addr() as u64;
        assert_eq!(source.raw_host(), authority);
        assert_eq!(
            source.raw_guest(),
            granted.lifecycle.controls.raw()
                + (index * core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>()) as u64
                + offset
        );
        assert!(source.is_guest_mapped());
        assert!(
            control
                .affinity_authority()
                .initialize_quiescent(if index % 2 == 0 { 1 } else { 2 })
        );
        assert_eq!(source.load(), Some(if index % 2 == 0 { 1 } else { 2 }));
    }
    assert!(!window.is_zero(granted.lifecycle));
    let mut abort = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            window,
            &mut sink(),
        )
        .unwrap();
    assert!(window.is_zero(granted.lifecycle));
    assert!(stock.pending(parent()).is_none());
}

#[test]
fn lifecycle_alias_preparation_never_dirties_a_refused_loan() {
    struct Denied;
    impl ForkTableLedger for Denied {
        fn grant(&mut self, _: RootGpa, _: ReservationMm) -> bool {
            false
        }
        fn give_back(&mut self, _: RootGpa, _: ReservationMm) {}
    }
    let mut bytes = MetadataBytes::new();
    let window = bytes.window();
    let lifecycle = x86_lifecycles(1)[0];
    let mut stock = ForkStock::<UntaggedRoots>::new(
        CARRIER,
        ForkControlCapacity::unused(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..4).map(|n| page(0x20_0000 + n * 4096)).collect(),
            crate::fork_stock::TableReserve::EMPTY,
            vec![lifecycle],
        )
        .unwrap();
    let mut exchange = ForkStockExchange::new(request(parent(), 302, 1, 1)).unwrap();
    let mut aliases = None;
    assert_eq!(
        stock.loan(&mut Denied, parent(), &mut exchange, |life| {
            aliases = window.prepare_affinity_aliases(life);
            aliases.is_some()
        }),
        Err(ForkStockRefusal::Capacity(ForkCapacityResource::Ledger))
    );
    assert!(aliases.is_some());
    assert!(window.is_zero(lifecycle));
    assert!(stock.pending(parent()).is_none());
    let control = unsafe {
        &*window.ranges(lifecycle).unwrap()[1]
            .0
            .cast::<carrick_el1_abi::ThreadControlSlot>()
    };
    assert!(control.publish_visible_tid(42));
    assert!(
        window.prepare_affinity_aliases(lifecycle).is_none(),
        "dirty stock cannot license alias publication"
    );
    assert!(!control.affinity_source().is_guest_mapped());
}

#[test]
fn maintenance_reclaim_requires_the_exact_nonzero_hardware_root() {
    assert!(ReclaimExecution::maintenance_root(page(0x1000), page(0x2000)).is_none());
    assert!(ReclaimExecution::maintenance_root(page(0), page(0)).is_none());
    assert!(ReclaimExecution::maintenance_root(page(0x2000), page(0x2000)).is_some());
}

#[test]
fn private_map_releases_keep_native_source_custody_steady() {
    use carrick_core_abi::host_file::{self, HostFileHeader, HostFileOp, MapSourceReply};
    use core::num::NonZeroU64;
    struct Source(carrick_el1_abi::HostBackingIdentity);
    impl HostBackingRetention for Source {
        fn identity(&self) -> carrick_el1_abi::HostBackingIdentity {
            self.0
        }
        fn read(&self, _: HostBackingRead) -> Result<Vec<u8>, HostBackingReadError> {
            Ok(Vec::new())
        }
    }
    let identity = |token: u64| {
        carrick_el1_abi::HostBackingIdentity::new(
            NonZeroU64::new(token).unwrap(),
            NonZeroU64::MIN,
            0,
        )
    };
    let request = |op, released: &[u64]| {
        let input: Vec<u8> = released
            .iter()
            .flat_map(|token| {
                MapSourceReply {
                    handle: NonZeroU64::new(*token).unwrap(),
                    generation: NonZeroU64::MIN,
                }
                .encode()
            })
            .collect();
        let mut record =
            vec![0u8; host_file::record_len(input.len(), MapSourceReply::BYTES).unwrap()];
        host_file::encode(
            &mut record,
            HostFileHeader {
                op,
                table: [1, 1, 1],
                fd: 3,
                flags: 0,
                args: [0; 4],
            },
            &input,
            MapSourceReply::BYTES,
        )
        .unwrap();
        record
    };
    let mut sources = ForkHostBackingCustody::default();
    for cycle in 1..=1000u64 {
        let mut record = request(HostFileOp::MapPrivate, &[cycle - 1].map(|t| t.max(1)));
        assert!(sources.prepare_private_mapping(&mut record).unwrap());
        sources.inherit(std::sync::Arc::new(Source(identity(cycle))));
        assert_eq!(
            sources.len(),
            1,
            "cycle {cycle}: only the live source is held"
        );
    }
    let mut write = request(HostFileOp::Write, &[]);
    assert!(sources.prepare_private_mapping(&mut write).unwrap());
    let mut too_many = request(HostFileOp::MapPrivate, &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert!(sources.prepare_private_mapping(&mut too_many).is_err());
    // Fill the real source owner to its bound without requiring a guest
    // reservation tree to have the same independent capacity.
    for token in 1001..=2023 {
        sources.inherit(std::sync::Arc::new(Source(identity(token))));
    }
    assert_eq!(sources.len(), 1024);
    let mut denied = request(HostFileOp::MapPrivate, &[]);
    assert!(!sources.prepare_private_mapping(&mut denied).unwrap());
    assert_eq!(host_file::reply(&denied).unwrap().result, -12);
    assert_eq!(sources.len(), 1024);
    let mut recovered = request(HostFileOp::MapPrivate, &[1000]);
    assert!(sources.prepare_private_mapping(&mut recovered).unwrap());
    assert!(host_file::reply(&recovered).is_none());
    assert_eq!(sources.len(), 1023);
}

fn pages(runs: &[(u64, u64)]) -> Vec<RootGpa> {
    runs.iter()
        .flat_map(|&(base, count)| (0..count).map(move |n| page(base + n * 4096)))
        .collect()
}

#[test]
fn successor_tables_larger_than_any_run_are_granted_across_runs() {
    // Runs of 3, 5 and 2 pages; no single run holds 7.
    let mut stock = pages(&[(0x40_0000, 3), (0x10_0000, 5), (0x80_0000, 2)]);
    let taken = take_successor_table_runs(&mut stock, 7).unwrap();
    assert_eq!(
        taken,
        pages(&[(0x10_0000, 5), (0x40_0000, 2)]),
        "the longest runs first, the last one only as far as needed"
    );
    assert_eq!(stock, pages(&[(0x40_2000, 1), (0x80_0000, 2)]));
    let frames: Vec<_> = taken.iter().map(|page| page.address()).collect();
    assert_eq!(
        carrick_core_abi::successor_image::frame_runs(&frames, 4096)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn successor_tables_that_fit_one_run_take_the_shortest_such_run() {
    let mut stock = pages(&[(0x10_0000, 5), (0x40_0000, 3), (0x80_0000, 2)]);
    let taken = take_successor_table_runs(&mut stock, 3).unwrap();
    assert_eq!(
        taken,
        pages(&[(0x40_0000, 3)]),
        "the 5-page run stays whole"
    );
    assert_eq!(stock, pages(&[(0x10_0000, 5), (0x80_0000, 2)]));
}

#[test]
fn successor_tables_refuse_without_touching_the_stock() {
    let original = pages(&[(0x10_0000, 2), (0x40_0000, 2)]);
    let mut stock = original.clone();
    assert_eq!(take_successor_table_runs(&mut stock, 5), None);
    assert_eq!(take_successor_table_runs(&mut stock, 0), None);
    assert_eq!(stock, original);
    let mut repeated = pages(&[(0x10_0000, 2)]);
    repeated.push(page(0x10_0000));
    assert_eq!(take_successor_table_runs(&mut repeated, 1), None);
}

#[test]
fn successor_table_reservation_is_busy_on_exhaustion_and_returns_whole() {
    let mut stock: ForkStock<UntaggedRoots> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            pages(&[(0x20_0000, 4), (0x60_0000, 4)]),
            crate::fork_stock::TableReserve::EMPTY,
            lifecycles(1),
        )
        .unwrap();
    assert_eq!(
        stock.reserve_successor_tables(9),
        Err(ForkStockServiceError::SuccessorTableCapacity)
    );
    assert_eq!(stock.counters().successor_table_refusals, 1);
    assert_eq!(stock.table_stock().len(), 8);

    let tables = stock.reserve_successor_tables(6).unwrap();
    assert_eq!(tables.pages().len(), 6);
    assert_eq!(stock.table_stock().len(), 2);
    // Busy once, then success after the stock returns.
    assert_eq!(
        stock.reserve_successor_tables(6),
        Err(ForkStockServiceError::SuccessorTableCapacity)
    );
    stock.return_successor_tables(tables);
    assert_eq!(stock.table_stock().len(), 8);
    let again = stock.reserve_successor_tables(6).unwrap();
    assert_eq!(again.pages().len(), 6);
    stock.return_successor_tables(again);
}

/// #1093 S4c slice c: a pending fork loan holds the stock an exec successor
/// needs. The reservation is refused for capacity (not now), nothing moves,
/// and the stock's release revision is the holder's release notification:
/// the loan's abort advances it, the exec probes once and is granted.
#[test]
fn a_pending_fork_holds_the_stock_until_its_abort_releases_the_successor() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    assert_eq!(stock.table_stock().len(), 1);
    let observed = stock.table_release();
    assert_eq!(
        stock.reserve_successor_tables(3),
        Err(ForkStockServiceError::SuccessorTableCapacity)
    );
    assert!(
        !stock.released_since(observed),
        "a refusal releases nothing"
    );
    assert_eq!(stock.table_stock().len(), 1);

    let mut abort = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert!(
        stock.released_since(observed),
        "the abort returned the loan"
    );
    let tables = stock.reserve_successor_tables(3).unwrap();
    assert_eq!(tables.pages().len(), 3);
    stock.return_successor_tables(tables);
}

/// Taking pages (a loan, a successor reservation) never advances the
/// release; every return does, once per return.
#[test]
fn only_returned_tables_advance_the_stock_release() {
    let mut stock = stock(UntaggedRoots, 4, 1);
    let start = stock.table_release();
    let tables = stock.reserve_successor_tables(2).unwrap();
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    assert_eq!(stock.table_release(), start);
    stock.return_successor_tables(tables);
    let returned = stock.table_release();
    assert!(returned > start);
    // A partly used loan returns its unused table at commit.
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    assert!(stock.released_since(returned));
}

/// #1093 S4c slice c: a waiter enrolled on the release a refused
/// reservation observed hears of the holder's return exactly once, and
/// taking pages never wakes it; one enrolled after a return already landed
/// is woken by its enrolment probe, never left waiting for the next.
#[test]
fn an_enrolled_waiter_is_woken_once_by_the_holder_return() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let waiter = |wakes: &Arc<AtomicUsize>| {
        let wakes = Arc::clone(wakes);
        StockReleaseWake::new(move || {
            wakes.fetch_add(1, Ordering::AcqRel);
        })
    };
    let mut stock = stock(UntaggedRoots, 4, 1);
    let granted = loan(&mut stock, parent(), 302, 2, 1).unwrap();
    let observed = stock.table_release();
    assert_eq!(
        stock.reserve_successor_tables(3),
        Err(ForkStockServiceError::SuccessorTableCapacity)
    );
    let wakes = Arc::new(AtomicUsize::new(0));
    assert!(!stock.enrol_release(observed, waiter(&wakes)));
    assert_eq!(stock.release_waiters(), 1);
    let taken = stock.reserve_successor_tables(1).unwrap();
    assert_eq!(wakes.load(Ordering::Acquire), 0, "taking wakes nobody");

    let mut abort = ForkStockSettlement::abort(granted);
    stock
        .settle(
            &mut NoTableLedger,
            parent(),
            &mut abort,
            |_| true,
            |_| true,
            |_| true,
            &mut sink(),
        )
        .unwrap();
    assert_eq!(wakes.load(Ordering::Acquire), 1, "the abort woke it");
    assert_eq!(stock.release_waiters(), 0);
    stock.return_successor_tables(taken);
    assert_eq!(wakes.load(Ordering::Acquire), 1, "woken once");

    let late = Arc::new(AtomicUsize::new(0));
    assert!(stock.enrol_release(observed, waiter(&late)));
    assert_eq!(late.load(Ordering::Acquire), 1);
    assert_eq!(stock.release_waiters(), 0);
}

/// Both carriers compose this exact sequence and ForkStock release protocol.
/// The table models retired journals; only real whole-MM release receipts
/// free its 64 slots. The additive HVF fixture uses real reservation journals.
#[test]
fn settlement_exclusion_reclaims_all_64_slots_held_by_exited_fork_children() {
    use crate::return_settlement::{CowSettled, ExclusionSettlement, settle_cow_then_returns};
    use carrick_core_abi::{MmReleaseReceipt, Refusal, RetiredReturns};
    struct Table(RefCell<std::collections::BTreeMap<u64, usize>>);
    impl Table {
        fn occupied(&self) -> usize {
            self.0.borrow().values().sum()
        }
    }
    impl RetiredReturns for Table {
        fn settle_whole_mm(&self, receipt: MmReleaseReceipt) -> Result<usize, Refusal> {
            Ok(self.0.borrow_mut().remove(&receipt.mm().raw()).unwrap_or(0))
        }
    }
    struct Venue<'a> {
        stock: &'a mut ForkStock<UntaggedRoots>,
        table: &'a Table,
        spaces: &'a carrick_sched_core::AddressSpaces,
        residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
    }
    impl ExclusionSettlement for Venue<'_> {
        type Error = ForkStockServiceError;
        type Returns = usize;
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), Self::Error> {
            self.stock
                .reclaim(
                    &mut NoTableLedger,
                    mm(excluded.key()),
                    |mm| self.spaces.unpublished(mm.raw()).and_then(|_| absent(mm)),
                    |_| true,
                    |_| true,
                    |absence| {
                        release_unpublished_child_mm(
                            self.spaces,
                            &DummyInventory,
                            self.residency,
                            self.table,
                            absence,
                        )
                    },
                    &mut sink(),
                )
                .map(|_| ())
        }
        fn settle_owed_returns(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
            _: &CowSettled<'_>,
        ) -> Result<usize, Self::Error> {
            Ok(self.table.occupied())
        }
    }
    let mut stock = stock(UntaggedRoots, 16, 8);
    let table = Table(RefCell::new(std::collections::BTreeMap::new()));
    for index in 0..8 {
        let child_mm = 302 + index;
        let loan = loan(&mut stock, parent(), child_mm, 1, 1).unwrap();
        commit(&mut stock, parent(), loan, 1, 0).unwrap();
        table.0.borrow_mut().insert(child_mm, 8);
        retire(&mut stock, child_of(loan, 42 + index)).unwrap();
    }
    assert_eq!(table.occupied(), 64);
    assert!(stock.has_quarantine());
    let region = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: aligned zero-valid residency ABI record in retained owned storage.
    let residency = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
            .cast::<carrick_el1_abi::FrameGrantResidencyTable>()
    };
    let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
    let excluded = spaces.unpublished(PARENT_MM).unwrap();
    let occupied = settle_cow_then_returns(
        &mut Venue {
            stock: &mut stock,
            table: &table,
            spaces: &spaces,
            residency,
        },
        &excluded,
    )
    .unwrap();
    assert_eq!(
        occupied, 0,
        "retired holders are reclaimed before the caller's returns"
    );
    assert!(!stock.has_quarantine());
    assert_eq!(stock.counters().returned_children, 8);
}

/// #2142: the x86 run root's exec takes its boot-built predecessor through
/// the root form with the successor's built tables, which become the
/// successor's committed tables; the root form refuses a predecessor the
/// stock already holds, which leaves like a child's: the root's second exec
/// returns the first successor's tables.
#[test]
fn a_root_exec_with_built_tables_moves_into_the_stock_and_execs_again_as_a_child() {
    let mut stock = stock(UntaggedRoots, 12, 0);
    let predecessor_mm = mm(PARENT_MM);
    let predecessor = execution(1, 0, PARENT_MM, 0x80_0000);
    let reserved = stock.reserve_successor_tables(3).unwrap();
    let pages = reserved.pages().to_vec();
    let used = stock.take_built_successor_tables(reserved, 2).unwrap();
    let first_mm = mm(303);
    let admitted = |mm| {
        // SAFETY: this fixture owns the closed successor incarnations.
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm, NonZeroU64::MIN) }
    };
    let receipt = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Root,
            predecessor,
            admitted(first_mm),
            pages[0],
            (),
            used.clone(),
        )
        .unwrap()
        .owed_settlement()
        .expect("a child or root exec owes its predecessor");
    assert_eq!(stock.child_owner(first_mm), Some(admitted(first_mm)));
    assert_eq!(stock.child_lifecycle(first_mm), None);
    let cleared = RefCell::new(Vec::new());
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            PermittedExecPredecessor::from_receipt_for_test(receipt),
            absent(predecessor_mm).unwrap(),
            |tables| {
                cleared.borrow_mut().extend_from_slice(tables);
                true
            },
            |_, _| done(false),
            &mut sink(),
        )
        .unwrap();
    assert!(
        cleared.borrow().is_empty(),
        "the boot-built root left no stock tables"
    );

    let first = execution(1, 0, 303, pages[0].address().raw());
    let second_mm = mm(304);
    assert!(
        stock
            .replace_for_exec_with_tables(
                ExecPredecessorForm::Root,
                first,
                admitted(second_mm),
                page(0xa0_0000),
                (),
                Vec::new(),
            )
            .is_err(),
        "a predecessor the stock holds is no boot-built root"
    );
    let receipt = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Child,
            first,
            admitted(second_mm),
            page(0xa0_0000),
            (),
            Vec::new(),
        )
        .unwrap()
        .owed_settlement()
        .expect("a child or root exec owes its predecessor");
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            PermittedExecPredecessor::from_receipt_for_test(receipt),
            absent(first_mm).unwrap(),
            |tables| {
                cleared.borrow_mut().extend_from_slice(tables);
                true
            },
            |_, _| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(
        *cleared.borrow(),
        used,
        "the first successor's built tables return at the second exec"
    );
}

/// #2235: an x86 exec successor's tables come from this stock. Adoption
/// keeps the pages its build linked as the successor's committed tables,
/// returns the untouched rest at once, and the successor's reclaim returns
/// the linked pages once more, as a fork child's arena returns.
#[test]
fn a_built_exec_successor_commits_its_linked_tables_and_returns_the_rest() {
    let mut stock = stock(UntaggedRoots, 12, 1);
    let granted = loan(&mut stock, parent(), 302, 1, 1).unwrap();
    commit(&mut stock, parent(), granted, 1, 0).unwrap();
    let before = stock.table_stock().len();
    let reserved = stock.reserve_successor_tables(5).unwrap();
    let pages = reserved.pages().to_vec();
    assert_eq!(stock.table_stock().len(), before - 5);
    let reserved = match stock.take_built_successor_tables(reserved, 6) {
        Err(whole) => whole,
        Ok(_) => panic!("a build cannot use more than its reservation"),
    };
    let used = stock.take_built_successor_tables(reserved, 3).unwrap();
    assert_eq!(used, pages[..3]);
    assert_eq!(
        stock.table_stock().len(),
        before - 3,
        "the unused two return"
    );

    let successor_mm = mm(303);
    // SAFETY: this fixture owns the closed successor incarnation.
    let successor = unsafe {
        El1MmHandle::from_admitted_owner(CARRIER, successor_mm, NonZeroU64::new(9).unwrap())
    };
    let child = child_of(granted, 43);
    let receipt = stock
        .replace_for_exec_with_tables(
            ExecPredecessorForm::Child,
            child,
            successor,
            pages[0],
            (),
            used.clone(),
        )
        .unwrap()
        .owed_settlement()
        .expect("a child or root exec owes its predecessor");
    assert_eq!(stock.child_root(successor_mm), Some(pages[0]));
    let cleared = RefCell::new(Vec::new());
    stock
        .settle_exec_predecessor(
            &mut NoTableLedger,
            PermittedExecPredecessor::from_receipt_for_test(receipt),
            absent(granted.request.child_mm).unwrap(),
            |tables| {
                cleared.borrow_mut().extend_from_slice(tables);
                true
            },
            |_, _| done(true),
            &mut sink(),
        )
        .unwrap();
    assert_eq!(cleared.borrow().len(), 1, "the predecessor's one table");
    retire(
        &mut stock,
        incarnation_of(execution(43, 1, 303, pages[0].address().raw()), 9),
    )
    .unwrap();
    let reclaimed = RefCell::new(Vec::new());
    assert_eq!(reclaim(&mut stock, |_| true, &reclaimed), 1);
    assert_eq!(
        *reclaimed.borrow(),
        used,
        "the successor's linked tables return"
    );
    assert_eq!(stock.table_stock().len(), before + 1);
}

/// Base of the never-issued reserve in the #3017 fixtures, clear of the
/// stock pages at 0x20_0000.
const RESERVE_BASE: u64 = 0x80_0000;

/// `pages` scattered stock pages (one in every other page, so no two are
/// contiguous) and a reserve of `reserve` pages behind them.
fn reserved_stock(pages: u64, reserve: u64) -> ForkStock<UntaggedRoots> {
    let mut stock = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..pages).map(|n| page(0x20_0000 + n * 0x2000)).collect(),
            TableReserve::new(
                FrameGpa::new(RESERVE_BASE),
                FrameGpa::new(RESERVE_BASE + reserve * 4096),
            )
            .unwrap(),
            lifecycles(1),
        )
        .unwrap();
    stock
}

fn registered_root(stock: &mut ForkStock<UntaggedRoots>) -> (El1MmHandle, RootGpa) {
    let root = parent();
    // SAFETY: this fixture owns the admitted root incarnation.
    let owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN) };
    stock.register_root(owner, root.context.root).unwrap();
    (owner, root.context.root)
}

/// #3017: a stock seeded from a small image runs dry while the guest's
/// address spaces still need tables. The demand draws a 2 MiB run from the
/// reserve instead of refusing, counted, and capacity is conserved.
#[test]
fn descriptor_tables_draw_the_reserve_when_the_stock_runs_dry() {
    let mut stock = reserved_stock(2, 1024);
    let (owner, root) = registered_root(&mut stock);
    assert_eq!(stock.table_capacity(), 1026);
    let reservation = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 7)
        .expect("the reserve serves what the stock cannot");
    assert_eq!(reservation.pages().len(), 7);
    let counters = stock.counters();
    assert_eq!(
        counters.reserve_tables_drawn,
        TABLE_RESERVE_DRAW_PAGES as u64
    );
    assert_eq!(
        counters.fork_loan_tables_drawn, 0,
        "a descriptor draw is never a fork loan's"
    );
    assert_eq!(counters.descriptor_capacity_refusals, 0);
    assert_eq!(stock.table_capacity(), 1026 - 7);
    assert_eq!(stock.table_stock().len(), 2 + TABLE_RESERVE_DRAW_PAGES - 7);
    stock.cancel_native_descriptor_tables(&mut NoTableLedger, reservation);
    assert_eq!(
        stock.table_capacity(),
        1026,
        "drawn pages return to the stock"
    );
}

/// The read-only plan's candidates draw too, so a plan never refuses
/// `TablesExhausted` while the reserve holds pages.
#[test]
fn descriptor_candidates_draw_the_reserve() {
    let mut stock = reserved_stock(1, 3);
    let candidates = stock.descriptor_table_candidates();
    assert_eq!(candidates.len(), 4, "the whole stock and reserve");
    assert_eq!(stock.table_capacity(), 4, "candidates stay in the stock");
    let mut stock = reserved_stock(1, 1024);
    assert_eq!(
        stock.descriptor_table_candidates().len(),
        carrick_mmu_core::aarch64::descriptor_txn::MAX_TABLE_GRANTS
    );
}

/// Real exhaustion (the stock and its reserve together short of the demand)
/// is a counted capacity refusal that leaves both untouched; a demand they
/// can meet still succeeds afterwards.
#[test]
fn an_exhausted_reserve_refuses_counted_and_keeps_the_stock() {
    let mut stock = reserved_stock(2, 3);
    let (owner, root) = registered_root(&mut stock);
    assert!(matches!(
        stock.reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 7),
        Err(ForkStockServiceError::DescriptorTableCapacity)
    ));
    assert_eq!(stock.counters().descriptor_capacity_refusals, 1);
    assert_eq!(stock.counters().reserve_tables_drawn, 0);
    assert_eq!(stock.table_capacity(), 5);
    let reservation = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 5)
        .expect("exactly what is left");
    assert_eq!(reservation.pages().len(), 5);
    assert_eq!(stock.table_capacity(), 0);
}

/// A fork's child and parent arenas are contiguous runs: scattered stock
/// pages cannot hold them, so the loan draws one fresh run holding both.
#[test]
fn a_fork_loan_takes_its_arenas_from_a_fresh_run() {
    let mut stock = reserved_stock(40, 2048);
    let loan = loan(&mut stock, parent(), 302, 300, 260).expect("the reserve holds both arenas");
    let arenas = [loan.request.child_tables, loan.request.parent_tables];
    assert_eq!(arenas.map(|arena| arena.len), [300 * 4096, 260 * 4096]);
    for arena in arenas {
        assert!(
            arena.base >= RESERVE_BASE,
            "{arena:?} is drawn, not scattered stock"
        );
    }
    assert_eq!(stock.counters().reserve_tables_drawn, 560);
    assert_eq!(
        stock.counters().fork_loan_tables_drawn,
        560,
        "the loan's own draw is attributed to it"
    );
    assert_eq!(stock.table_capacity(), 40 + 2048 - 560);
}

/// rev3022c P0-3: a loan refuses only when drawing the whole reserve could
/// not serve it. A reusable contiguous run holds the child's 300-page arena
/// and the reserve's last 199 pages hold the parent's: the loan draws only
/// those 199, never the 499 the whole demand would need.
#[test]
fn a_fork_loan_draws_only_the_run_the_stock_lacks() {
    let mut stock: ForkStock<UntaggedRoots> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    stock
        .install(
            (0..300).map(|n| page(0x20_0000 + n * 0x1000)).collect(),
            TableReserve::new(
                FrameGpa::new(RESERVE_BASE),
                FrameGpa::new(RESERVE_BASE + 199 * 4096),
            )
            .unwrap(),
            lifecycles(1),
        )
        .unwrap();
    let loan = loan(&mut stock, parent(), 302, 300, 199)
        .expect("the stock's run and the reserve's pages hold both arenas");
    assert_eq!(
        [loan.request.child_tables, loan.request.parent_tables]
            .map(|arena| (arena.base, arena.len)),
        [(0x20_0000, 300 * 4096), (RESERVE_BASE, 199 * 4096)]
    );
    let counters = stock.counters();
    assert_eq!(
        (
            counters.reserve_tables_drawn,
            counters.fork_loan_tables_drawn,
            counters.capacity_refusals
        ),
        (199, 199, 0),
        "{counters:?}"
    );
    assert_eq!(stock.table_capacity(), 0);
}

/// A loan the stock and the whole reserve cannot hold refuses, counted,
/// and draws nothing.
#[test]
fn a_fork_loan_beyond_stock_and_reserve_refuses_without_drawing() {
    let mut stock = reserved_stock(40, 300);
    assert!(loan(&mut stock, parent(), 302, 300, 2).is_err());
    let counters = stock.counters();
    assert_eq!(
        (counters.reserve_tables_drawn, counters.capacity_refusals),
        (0, 1),
        "{counters:?}"
    );
    assert_eq!(stock.table_capacity(), 340);
}

/// rev3022b P0-2: `fork_loan_tables_drawn` counts only what a fork loan
/// itself drew: descriptor and successor draws grow the total, never the
/// loan's share.
#[test]
fn only_a_fork_loans_own_draw_counts_as_the_loans() {
    let mut stock = reserved_stock(2, 2048);
    let _first = loan(&mut stock, parent(), 302, 8, 4).expect("the first loan draws a run");
    let drawn = TABLE_RESERVE_DRAW_PAGES as u64;
    assert_eq!(
        (
            stock.counters().reserve_tables_drawn,
            stock.counters().fork_loan_tables_drawn
        ),
        (drawn, drawn),
        "the first loan drew one run"
    );
    let (owner, root) = registered_root(&mut stock);
    let held = stock
        .reserve_successor_tables(stock.table_stock().len())
        .expect("hold the reusable stock");
    let descriptors = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, owner, root, 7)
        .expect("descriptor draw");
    let successor = stock.reserve_successor_tables(600).expect("successor draw");
    let counters = stock.counters();
    assert!(counters.reserve_tables_drawn >= drawn + 600, "{counters:?}");
    assert_eq!(counters.fork_loan_tables_drawn, drawn, "{counters:?}");
    stock.return_successor_tables(successor);
    stock.return_successor_tables(held);
    stock.cancel_native_descriptor_tables(&mut NoTableLedger, descriptors);
}

/// An exec successor's tables need not be contiguous: it draws only its
/// shortfall, so a reserve smaller than the whole demand still serves it.
#[test]
fn a_successor_draws_only_its_shortfall() {
    let mut stock = reserved_stock(10, 4);
    let tables = stock
        .reserve_successor_tables(12)
        .expect("ten stock pages and two drawn");
    assert_eq!(tables.pages().len(), 12);
    assert_eq!(
        stock.counters().reserve_tables_drawn,
        4,
        "the reserve's rest"
    );
    assert_eq!(stock.table_capacity(), 2);
    assert!(matches!(
        stock.reserve_successor_tables(3),
        Err(ForkStockServiceError::SuccessorTableCapacity)
    ));
    stock.return_successor_tables(tables);
    assert_eq!(stock.table_capacity(), 14);
}

/// Pages the stock was seeded with may not also lie in its reserve.
#[test]
fn install_refuses_a_page_inside_the_reserve() {
    let mut stock: ForkStock<UntaggedRoots> = ForkStock::new(
        CARRIER,
        ForkControlCapacity::exclusive(0x1_0000_0000),
        UntaggedRoots,
    );
    assert!(
        stock
            .install(
                vec![page(RESERVE_BASE + 4096)],
                TableReserve::new(
                    FrameGpa::new(RESERVE_BASE),
                    FrameGpa::new(RESERVE_BASE + 0x10000)
                )
                .unwrap(),
                lifecycles(1),
            )
            .is_err()
    );
    assert!(TableReserve::new(FrameGpa::new(0x1001), FrameGpa::new(0x3000)).is_none());
    assert!(TableReserve::new(FrameGpa::new(0x3000), FrameGpa::new(0x1000)).is_none());
}

/// #3017 review P0-1: returnable custody distinguishes temporary table
/// contention from terminal exhaustion, and when the last returnable holder
/// commits 100% of its tables (or becomes indeterminate) with zero unused
/// pages returned, enrolled waiters still wake once to observe terminal
/// exhaustion instead of waiting forever.
#[test]
fn returnable_tables_distinguishes_temporary_custody_and_wakes_when_exhausted() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let mut stock = stock(UntaggedRoots, 6, 2);
    let root = parent();
    // SAFETY: this fixture owns the admitted initial MM.
    let root_owner =
        unsafe { El1MmHandle::from_admitted_owner(CARRIER, mm(PARENT_MM), NonZeroU64::MIN) };
    stock.register_root(root_owner, root.context.root).unwrap();
    assert_eq!(stock.returnable_tables(), 0);
    let before = stock.table_release();
    assert_eq!(stock.table_shortage(before), TableShortage::Spent);

    // 1. Exec successor reservation: returnable while held, wakes even when 100% used.
    let reserved = stock.reserve_successor_tables(2).unwrap();
    assert_eq!(stock.returnable_tables(), 2);
    assert_eq!(stock.table_shortage(before), TableShortage::Returnable);
    let wakes = Arc::new(AtomicUsize::new(0));
    let observed = stock.table_release();
    let count = Arc::clone(&wakes);
    assert!(!stock.enrol_release(
        observed,
        StockReleaseWake::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    let _used = stock.take_built_successor_tables(reserved, 2).unwrap();
    assert_eq!(stock.returnable_tables(), 0);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        1,
        "100%-used successor reservation wakes waiter as returnable_tables reaches 0"
    );
    // Nothing returnable is left, yet the epoch moved since `before`: a
    // probe that observed `before` reruns once; a fresh one sees the window
    // spent.
    assert_eq!(stock.table_shortage(before), TableShortage::Returnable);
    assert_eq!(
        stock.table_shortage(stock.table_release()),
        TableShortage::Spent
    );

    // 2. Pending fork loan: returnable while pending, wakes even when 100% committed.
    let granted = loan(&mut stock, root, 302, 2, 1).unwrap();
    assert_eq!(stock.returnable_tables(), 3);
    let observed = stock.table_release();
    let count = Arc::clone(&wakes);
    assert!(!stock.enrol_release(
        observed,
        StockReleaseWake::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    commit(&mut stock, root, granted, 2, 1).unwrap();
    assert_eq!(stock.returnable_tables(), 0);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        2,
        "100%-committed fork loan wakes waiter as returnable_tables reaches 0"
    );

    // 3. Pending descriptor tables: returnable while tracked, wakes when 100% linked.
    let child = child_of(granted, 44);
    let child_owner = stock.child_owner(granted.request.child_mm).unwrap();
    let desc = stock
        .reserve_native_descriptor_tables(&mut NoTableLedger, child_owner, child.context.root, 1)
        .unwrap();
    let txn = backing_txn(child_owner, child.context.root, 1, desc.descriptor_tables());
    stock
        .track_native_descriptor_tables(&mut NoTableLedger, desc, txn)
        .unwrap();
    assert_eq!(stock.returnable_tables(), 1);
    let observed = stock.table_release();
    let count = Arc::clone(&wakes);
    assert!(!stock.enrol_release(
        observed,
        StockReleaseWake::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    let receipt = applied_backing_receipt(&txn, 1);
    stock
        .settle_native_descriptor_tables(
            &mut NoTableLedger,
            child_owner,
            child.context.root,
            &receipt,
        )
        .unwrap();
    assert_eq!(stock.returnable_tables(), 0);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        3,
        "100%-linked descriptor receipt wakes waiter as returnable_tables reaches 0"
    );

    // 4. Determinate quarantine is returnable (3 child pages); indeterminate is not.
    let mut retire = NativeChildRetire::new(child.binding, child.context).unwrap();
    stock.retire_child(child, &mut retire).unwrap();
    assert_eq!(stock.returnable_tables(), 3);
    let observed = stock.table_release();
    let count = Arc::clone(&wakes);
    assert!(!stock.enrol_release(
        observed,
        StockReleaseWake::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    stock
        .quarantine_native_supply(child_owner, child.context.root)
        .unwrap();
    assert_eq!(stock.returnable_tables(), 0);
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        4,
        "indeterminate quarantine wakes waiter as returnable_tables reaches 0"
    );
}

/// rev3022d P1: the search for the fewest reserve pages a take needs is
/// bounded by the demand, never by the reserve. A 512 MiB reserve
/// (131,072 pages) behind an empty stock: a small take is served by the
/// 512-page floor and probes nothing larger; a take just past the floor
/// probes at most twice its answer; only a take the whole reserve cannot
/// serve probes the whole reserve.
#[test]
fn the_reserve_search_probes_in_proportion_to_the_demand() {
    const RESERVE_PAGES: u64 = 131_072;
    let stock = TableStock {
        reserve: TableReserve::new(
            FrameGpa::new(RESERVE_BASE),
            FrameGpa::new(RESERVE_BASE + RESERVE_PAGES * 4096),
        )
        .unwrap(),
        ..TableStock::default()
    };
    // (demand, answer, largest probe allowed)
    for (demand, answer, bound) in [
        (1, Some(TABLE_RESERVE_DRAW_PAGES), TABLE_RESERVE_DRAW_PAGES),
        (7, Some(TABLE_RESERVE_DRAW_PAGES), TABLE_RESERVE_DRAW_PAGES),
        (TABLE_RESERVE_DRAW_PAGES + 1, Some(513), 2 * 513),
        (1_000, Some(1_000), 2 * 1_000),
        (
            RESERVE_PAGES as usize,
            Some(RESERVE_PAGES as usize),
            RESERVE_PAGES as usize,
        ),
        (RESERVE_PAGES as usize + 1, None, RESERVE_PAGES as usize),
    ] {
        let (mut largest, mut probed) = (0usize, 0usize);
        let found = stock.smallest_serving_draw(|pages| {
            largest = largest.max(pages.len());
            probed += pages.len();
            pages.len() >= demand
        });
        assert_eq!(found, answer, "demand {demand}");
        assert!(
            largest <= bound,
            "demand {demand}: probed {largest} pages, bound {bound}"
        );
        assert!(
            probed <= 2 * bound * (usize::BITS as usize),
            "demand {demand}: {probed} pages materialized in all"
        );
    }
}

/// #3231: a residency admission check keeps the last check's values and the
/// largest rows and occupancy any check saw.
#[test]
fn residency_admissions_keep_the_last_check_and_the_largest() {
    let mut admission = ForkResidencyAdmission::default();
    admission.record(4_800, 2_400, 8_192, 1);
    admission.record(100, 3_000, 16_384, 3);
    assert_eq!(
        admission,
        ForkResidencyAdmission {
            checks: 2,
            rows: 100,
            slots_used: 3_000,
            slot_capacity: 16_384,
            extensions: 3,
            max_rows: 4_800,
            max_slots_used: 3_000,
        }
    );
}

/// The fork loan's table allocator before #3079: a clone of the stock,
/// sorted, then the first contiguous run of each arena, larger first. The
/// in-place allocator must answer exactly as it did.
fn reference_fork_table_stock(
    stock: &mut Vec<RootGpa>,
    child_bytes: u64,
    parent_bytes: u64,
) -> Option<(Vec<RootGpa>, Vec<RootGpa>)> {
    let child = (child_bytes / TABLE_PAGE_BYTES) as usize;
    let parent = (parent_bytes / TABLE_PAGE_BYTES) as usize;
    if child == 0 || parent == 0 || stock.len() < child + parent {
        return None;
    }
    let mut available = stock.clone();
    available.sort_unstable_by_key(|page| page.address().raw());
    if available.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    fn take_run(pages: &mut Vec<RootGpa>, count: usize) -> Option<Vec<RootGpa>> {
        let start = pages.windows(count).position(|run| {
            run.windows(2)
                .all(|pair| pair[0].address().raw() + TABLE_PAGE_BYTES == pair[1].address().raw())
        })?;
        Some(pages.drain(start..start + count).collect())
    }
    let (child_tables, parent_tables) = if child >= parent {
        let child_tables = take_run(&mut available, child)?;
        (child_tables, take_run(&mut available, parent)?)
    } else {
        let parent_tables = take_run(&mut available, parent)?;
        (take_run(&mut available, child)?, parent_tables)
    };
    *stock = available;
    Some((child_tables, parent_tables))
}

fn sorted(pages: &[RootGpa]) -> Vec<RootGpa> {
    let mut pages = pages.to_vec();
    pages.sort_by_key(|page| page.address().raw());
    pages
}

/// #3079 cheap cut: a loan sorts the stock in place instead of cloning and
/// sorting it, and finds both arenas in linear passes. Over many stocks
/// (sorted, with a returned tail, shuffled, with holes) and many demands,
/// it grants exactly the arenas the clone-and-sort allocator granted and
/// leaves the same stock; a refusal takes nothing.
#[test]
fn fork_table_stock_in_place_matches_the_clone_and_sort_allocator() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut granted = 0;
    for _ in 0..4000 {
        let len = (next() % 48) as usize;
        let mut stock: Vec<RootGpa> = Vec::new();
        let mut address = 0x10_0000u64;
        while stock.len() < len {
            // Runs of 1..8 pages separated by holes of 0..3 pages.
            address += (next() % 4) * TABLE_PAGE_BYTES;
            for _ in 0..1 + next() % 8 {
                stock.push(page(address));
                address += TABLE_PAGE_BYTES;
            }
        }
        match next() % 3 {
            0 => {}
            1 => {
                // A returned tail: a few pages moved to the end.
                for _ in 0..(next() % 4).min(stock.len() as u64) {
                    let index = (next() as usize) % stock.len();
                    let page = stock.remove(index);
                    stock.push(page);
                }
            }
            _ => {
                for index in (1..stock.len()).rev() {
                    stock.swap(index, (next() as usize) % (index + 1));
                }
            }
        }
        let child = (1 + next() % 6) * TABLE_PAGE_BYTES;
        let parent = (1 + next() % 6) * TABLE_PAGE_BYTES;
        let mut expected_stock = stock.clone();
        let expected = reference_fork_table_stock(&mut expected_stock, child, parent);
        let mut actual_stock = stock.clone();
        let actual = take_fork_table_stock(&mut actual_stock, child, parent);
        assert_eq!(
            actual, expected,
            "stock {stock:?} child {child} parent {parent}"
        );
        if expected.is_some() {
            granted += 1;
            assert_eq!(actual_stock, expected_stock);
        } else {
            assert_eq!(
                sorted(&actual_stock),
                sorted(&stock),
                "a refusal takes nothing"
            );
        }
    }
    assert!(granted > 1000, "the cases exercise grants: {granted}");
}

/// The exec successor's runs keep their answer, and a refusal takes
/// nothing, with the stock sorted in place (#3079).
#[test]
fn successor_tables_in_place_keep_their_answer_on_a_returned_tail() {
    let mut stock = pages(&[(0x10_0000, 5), (0x80_0000, 2)]);
    stock.push(page(0x40_0000));
    stock.push(page(0x40_1000));
    stock.push(page(0x40_2000));
    let taken = take_successor_table_runs(&mut stock, 3).unwrap();
    assert_eq!(taken, pages(&[(0x40_0000, 3)]));
    assert_eq!(stock, pages(&[(0x10_0000, 5), (0x80_0000, 2)]));
    let mut short = vec![page(0x40_0000), page(0x10_0000)];
    assert_eq!(take_successor_table_runs(&mut short, 3), None);
    assert_eq!(sorted(&short), vec![page(0x10_0000), page(0x40_0000)]);
    let mut gapped = vec![page(0x40_0000), page(0x10_0000), page(0x20_0000)];
    assert_eq!(
        take_successor_table_runs(&mut gapped, 2).map(|t| t.len()),
        Some(2)
    );
}

#[derive(Debug)]
struct SeededExecutable;
impl ExecutableIdentity for SeededExecutable {
    fn display_path(&self) -> String {
        "/root-image".into()
    }
}

/// A root's executable seed (#4102 L6a-1, moved from `carrick-vmm-hvf`)
/// is found only by its own binding and address context, on any CPU; a
/// reseed replaces it; taking it leaves every other root's; and retiring
/// an MM releases only that MM's seeds, dropping their identities.
#[test]
fn root_executable_seeds_bind_execution_and_retire_only_the_matching_mm() {
    let mut seeds = RootExecutableSeeds::default();
    let retired = execution(41, 0, 301, 0x1000);
    let other = execution(42, 1, 302, 0x2000);
    let first: std::sync::Arc<dyn ExecutableIdentity> = std::sync::Arc::new(SeededExecutable);
    let second: std::sync::Arc<dyn ExecutableIdentity> = std::sync::Arc::new(SeededExecutable);
    let other_seed: std::sync::Arc<dyn ExecutableIdentity> = std::sync::Arc::new(SeededExecutable);
    let (first_live, second_live, other_live) = (
        std::sync::Arc::downgrade(&first),
        std::sync::Arc::downgrade(&second),
        std::sync::Arc::downgrade(&other_seed),
    );
    seeds.seed(retired, Some(first));
    seeds.seed(other, Some(other_seed));
    // A reseed of the same binding replaces the earlier identity.
    seeds.seed(retired, Some(second));
    assert_eq!(first_live.strong_count(), 0);
    let found = |seeds: &RootExecutableSeeds, exec| {
        seeds
            .of(exec)
            .map(|seed| std::sync::Arc::as_ptr(seed).cast::<()>())
    };
    assert_eq!(
        found(&seeds, retired),
        Some(second_live.as_ptr().cast::<()>())
    );
    // The same binding and context on another CPU finds it.
    let mut moved = retired;
    moved.cpu = CpuId::new(3);
    assert_eq!(
        found(&seeds, moved),
        Some(second_live.as_ptr().cast::<()>())
    );
    // Another address context of the same binding does not.
    let mut rerooted = retired;
    rerooted.context.root = page(0x3000);
    assert_eq!(found(&seeds, rerooted), None);
    // Taking one root's seed leaves the other's.
    seeds.take(moved);
    assert_eq!(second_live.strong_count(), 0);
    assert_eq!(found(&seeds, retired), None);
    assert_eq!(other_live.strong_count(), 1);
    // Retiring an MM releases only that MM's seeds.
    seeds.seed(retired, Some(std::sync::Arc::new(SeededExecutable)));
    seeds.retire_mm(mm(301));
    assert_eq!(found(&seeds, retired), None);
    assert_eq!(other_live.strong_count(), 1);
    assert!(!seeds.is_empty());
    seeds.retire_mm(mm(302));
    assert_eq!(other_live.strong_count(), 0);
    assert!(seeds.is_empty());
    // A `None` seed only clears.
    seeds.seed(other, None);
    assert!(seeds.is_empty());
}

/// The one native fork-stock install every ARM carrier drives (#4102
/// L6a-2): HVF backs its arenas at stage 2, soft A64 in its windows.
#[test]
fn native_fork_stock_installs_once_backs_every_arena_and_refuses_a_different_install() {
    const ARENA_BYTES: usize = 4 * 4096;
    let first_arena = 0x9a_0000_0000;
    let second_arena = 0x9a_0020_0000;
    let tables = std::sync::Arc::new(TestTableReservation(vec![
        page(first_arena),
        page(second_arena),
    ]));
    let inventory: std::sync::Arc<dyn crate::PhysicalFrameInventory> =
        std::sync::Arc::new(DummyInventory);
    let resources = || NativeForkStockResources {
        tables: tables.clone(),
        inventory: std::sync::Arc::clone(&inventory),
    };
    let lifecycle_base = carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + 0x10_0000;
    let extent =
        || -> Result<(u64, u64), &'static str> { Ok((lifecycle_base, 2 * LIFECYCLE_SLOT_STRIDE)) };
    let new_owner = || ForkStock::<UntaggedRoots>::new(CARRIER, None, UntaggedRoots);

    let mut owner = new_owner();
    let mut installed = None;
    let backed = RefCell::new(Vec::new());
    let back = |root: RootGpa| -> Result<u64, &'static str> {
        backed.borrow_mut().push(root.address().raw());
        Ok(root.address().raw())
    };
    install_native_fork_stock(
        &mut owner,
        &mut installed,
        resources(),
        ARENA_BYTES,
        back,
        extent,
        carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
    )
    .expect("first install");
    assert_eq!(*backed.borrow(), [first_arena, second_arena]);
    let mut expected: Vec<u64> = (0..4)
        .map(|n| first_arena + n * 4096)
        .chain((0..4).map(|n| second_arena + n * 4096))
        .collect();
    let mut stocked: Vec<u64> = owner
        .table_stock()
        .iter()
        .map(|page| page.address().raw())
        .collect();
    expected.sort_unstable();
    stocked.sort_unstable();
    assert_eq!(stocked, expected);
    assert_eq!(
        owner
            .lifecycle_stock()
            .iter()
            .map(|life| life.page.raw())
            .collect::<Vec<_>>(),
        [lifecycle_base, lifecycle_base + LIFECYCLE_SLOT_STRIDE]
    );

    // The same resources again: a no-op that backs nothing.
    install_native_fork_stock(
        &mut owner,
        &mut installed,
        resources(),
        ARENA_BYTES,
        back,
        extent,
        carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
    )
    .expect("an identical second install is a no-op");
    assert_eq!(
        backed.borrow().len(),
        2,
        "an identical install backed again"
    );
    assert_eq!(owner.table_stock().len(), 8);

    // Different resources: refused, the installed stock unchanged.
    let foreign = NativeForkStockResources {
        tables: std::sync::Arc::new(TestTableReservation(vec![page(0x9a_0040_0000)])),
        inventory: std::sync::Arc::clone(&inventory),
    };
    assert_eq!(
        install_native_fork_stock(
            &mut owner,
            &mut installed,
            foreign,
            ARENA_BYTES,
            back,
            extent,
            carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
        ),
        Err(NativeForkInstallError::AlreadyInstalled)
    );
    assert_eq!(backed.borrow().len(), 2);
    assert_eq!(owner.table_stock().len(), 8);
}

#[test]
fn native_fork_stock_install_installs_nothing_when_the_carrier_cannot_back_it() {
    const ARENA_BYTES: usize = 4096;
    let tables = std::sync::Arc::new(TestTableReservation(vec![
        page(0x9a_0000_0000),
        page(0x9a_0020_0000),
    ]));
    let inventory: std::sync::Arc<dyn crate::PhysicalFrameInventory> =
        std::sync::Arc::new(DummyInventory);
    let resources = || NativeForkStockResources {
        tables: tables.clone(),
        inventory: std::sync::Arc::clone(&inventory),
    };
    let live = std::sync::Arc::new(());
    let lifecycle_base = carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE + 0x10_0000;

    // The second arena's backing fails: the first one's drops, nothing installs.
    let mut owner = ForkStock::<UntaggedRoots>::new(CARRIER, None, UntaggedRoots);
    let mut installed = None;
    let mut calls = 0;
    assert_eq!(
        install_native_fork_stock(
            &mut owner,
            &mut installed,
            resources(),
            ARENA_BYTES,
            |_| {
                calls += 1;
                if calls == 2 {
                    Err("second arena")
                } else {
                    Ok(std::sync::Arc::clone(&live))
                }
            },
            || Ok((lifecycle_base, LIFECYCLE_SLOT_STRIDE)),
            carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
        ),
        Err(NativeForkInstallError::Backend("second arena"))
    );
    assert!(installed.is_none());
    assert!(owner.table_stock().is_empty());
    assert_eq!(
        std::sync::Arc::strong_count(&live),
        1,
        "a backed arena outlived the refusal"
    );

    // The lifecycle extent fails after every arena is backed: the same.
    assert_eq!(
        install_native_fork_stock(
            &mut owner,
            &mut installed,
            resources(),
            ARENA_BYTES,
            |_| Ok(std::sync::Arc::clone(&live)),
            || Err("lifecycle extent"),
            carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
        ),
        Err(NativeForkInstallError::Backend("lifecycle extent"))
    );
    assert!(installed.is_none());
    assert!(owner.table_stock().is_empty());
    assert!(owner.lifecycle_stock().is_empty());
    assert_eq!(std::sync::Arc::strong_count(&live), 1);

    // Then a working carrier installs into the untouched owner.
    install_native_fork_stock(
        &mut owner,
        &mut installed,
        resources(),
        ARENA_BYTES,
        |_| Ok::<_, &str>(std::sync::Arc::clone(&live)),
        || Ok((lifecycle_base, LIFECYCLE_SLOT_STRIDE)),
        carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE,
    )
    .expect("install after the refusals");
    assert_eq!(owner.table_stock().len(), 2);
    assert_eq!(std::sync::Arc::strong_count(&live), 3);
}

/// Review of #4111 (P0-2): every malformed install is refused with nothing
/// backed or installed, and the stock owner's own refusal surfaces as
/// `Stock`.
#[test]
fn native_fork_stock_install_refuses_a_malformed_arena_or_extent_and_installs_nothing() {
    let inventory: std::sync::Arc<dyn crate::PhysicalFrameInventory> =
        std::sync::Arc::new(DummyInventory);
    let resources = |arenas: Vec<RootGpa>| NativeForkStockResources {
        tables: std::sync::Arc::new(TestTableReservation(arenas)),
        inventory: std::sync::Arc::clone(&inventory),
    };
    let metadata = carrick_el1_abi::EL1_DYNAMIC_METADATA_BASE;
    let lifecycle_base = metadata + 0x10_0000;
    let whole = || Ok::<_, &str>((lifecycle_base, LIFECYCLE_SLOT_STRIDE));
    let arena = 0x9a_0000_0000;
    let top = page(!0xfff_u64);
    let live = std::sync::Arc::new(());
    let backed = RefCell::new(0);
    let back = |_: RootGpa| -> Result<std::sync::Arc<()>, &'static str> {
        *backed.borrow_mut() += 1;
        Ok(std::sync::Arc::clone(&live))
    };

    // (arena bytes, arenas, lifecycle extent): each malformed.
    let cases: [(usize, Vec<RootGpa>, (u64, u64)); 5] = [
        (
            4096 + 1,
            vec![page(arena)],
            (lifecycle_base, LIFECYCLE_SLOT_STRIDE),
        ),
        (
            0,
            vec![page(arena)],
            (lifecycle_base, LIFECYCLE_SLOT_STRIDE),
        ),
        (
            2 * 4096,
            vec![page(arena), top],
            (lifecycle_base, LIFECYCLE_SLOT_STRIDE),
        ),
        (
            4096,
            vec![page(arena)],
            (lifecycle_base, LIFECYCLE_SLOT_STRIDE - 1),
        ),
        (4096, vec![page(arena)], (0xdead_beef, 0)),
    ];
    for (arena_bytes, arenas, extent) in cases {
        let mut owner = ForkStock::<UntaggedRoots>::new(CARRIER, None, UntaggedRoots);
        let mut installed = None;
        let before = *backed.borrow();
        assert_eq!(
            install_native_fork_stock(
                &mut owner,
                &mut installed,
                resources(arenas.clone()),
                arena_bytes,
                back,
                || Ok(extent),
                metadata,
            ),
            Err(NativeForkInstallError::Malformed),
            "{arena_bytes:#x} bytes over {arenas:?} with extent {extent:x?} installed"
        );
        assert!(installed.is_none());
        assert!(owner.table_stock().is_empty());
        assert!(owner.lifecycle_stock().is_empty());
        if extent.1 >= LIFECYCLE_SLOT_STRIDE {
            assert_eq!(*backed.borrow(), before, "a malformed arena was backed");
        }
        assert_eq!(
            std::sync::Arc::strong_count(&live),
            1,
            "a backing outlived the refusal"
        );
    }

    // Two arenas naming the same pages: the stock owner refuses them, and
    // nothing is installed.
    let mut owner = ForkStock::<UntaggedRoots>::new(CARRIER, None, UntaggedRoots);
    let mut installed = None;
    assert_eq!(
        install_native_fork_stock(
            &mut owner,
            &mut installed,
            resources(vec![page(arena), page(arena)]),
            4096,
            back,
            whole,
            metadata,
        ),
        Err(NativeForkInstallError::Stock(
            ForkStockServiceError::InvalidRecord
        ))
    );
    assert!(installed.is_none());
    assert!(owner.table_stock().is_empty());
    assert_eq!(std::sync::Arc::strong_count(&live), 1);

    // The same owner then takes a well-formed install.
    install_native_fork_stock(
        &mut owner,
        &mut installed,
        resources(vec![page(arena)]),
        4096,
        back,
        whole,
        metadata,
    )
    .expect("a well-formed install after the refusals");
    assert_eq!(owner.table_stock().len(), 1);
    assert_eq!(owner.lifecycle_stock().len(), 1);
}

// A test-only custody that releases on drop: a count of pins.
impl ReleasesOnDrop for Option<u64> {}

/// The custody sink of a test stock whose custody releases itself on drop.
fn sink() -> DropReleases {
    DropReleases::new(CARRIER)
}

#[test]
fn exec_predecessor_custody_enforces_exact_adoption_settlement_and_retire_proofs() {
    use crate::exec_owner::{ExecPreparations, ExecSettleLane, ExecSettlement};
    use carrick_core_abi::service::{ServiceBirth, ServiceIdentity, ServiceOrigin};
    use carrick_el1_abi::{ExecCommitEffects, NativeChildRetire};

    fn check_on<T: ChildAddressTags>(
        mut stock: ForkStock<T, ()>,
        mut next_tag: impl FnMut(&mut ForkStock<T, ()>) -> T::Tag,
    ) {
        let first = loan(&mut stock, parent(), 302, 1, 1).unwrap();
        commit(&mut stock, parent(), first, 1, 0).unwrap();
        let second = loan(&mut stock, parent(), 303, 1, 1).unwrap();
        commit(&mut stock, parent(), second, 1, 0).unwrap();
        let child_a = child_of(first, 41);
        let child_b = child_of(second, 42);
        let succ_a_mm = mm(310);
        let succ_b_mm = mm(311);
        // SAFETY: test owns closed successor incarnations for this fixture.
        let succ_a = unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, succ_a_mm, NonZeroU64::new(2).unwrap())
        };
        let succ_b = unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, succ_b_mm, NonZeroU64::new(3).unwrap())
        };
        let tag_a = next_tag(&mut stock);
        let tag_b = next_tag(&mut stock);
        let receipt_a = stock
            .replace_child_for_exec_with_tag(
                child_a,
                succ_a,
                page(0x90_0000),
                tag_a,
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .map_err(|(e, _)| e)
            .unwrap()
            .owed_settlement()
            .unwrap();
        let receipt_b = stock
            .replace_child_for_exec_with_tag(
                child_b,
                succ_b,
                page(0x91_0000),
                tag_b,
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .map_err(|(e, _)| e)
            .unwrap()
            .owed_settlement()
            .unwrap();

        let make_identity = |task: u64, pred_mm: ReservationMm| {
            // SAFETY: test owns predecessor handle for ExecPreparations identity.
            let handle =
                unsafe { El1MmHandle::from_admitted_owner(CARRIER, pred_mm, NonZeroU64::MIN) };
            ServiceIdentity {
                birth: ServiceBirth {
                    origin: ServiceOrigin::Descendant,
                    process: carrick_sched_core::process::TaskKey {
                        id: carrick_sched_core::process::TaskId::from_registry_allocation(
                            core::num::NonZeroI32::new(task as i32).unwrap(),
                        ),
                        serial: carrick_sched_core::process::TaskSerial::from_raw_u64(task)
                            .unwrap(),
                    },
                    thread: carrick_el1_abi::EntryThreadGeneration::from_raw(task),
                    record: carrick_sched_core::RecordRef {
                        id: carrick_sched_core::RecordId::PLACEHOLDER,
                        incarnation: 1,
                    },
                    mm: handle,
                },
                execution: carrick_el1_abi::SnapshotGeneration::from_raw(1),
                sequence: NonZeroU64::MIN,
            }
        };
        let mut owner = ExecPreparations::<()>::default();
        let adopt_a_receipt = owner
            .claim(
                make_identity(41, first.request.child_mm),
                succ_a_mm,
                NonZeroU64::new(2).unwrap(),
            )
            .unwrap()
            .receipt();
        owner.stage(adopt_a_receipt, ()).unwrap();
        owner.seal(adopt_a_receipt).unwrap();
        let adopt_a = owner
            .adopt(adopt_a_receipt, first.request.child_mm)
            .unwrap()
            .custody;

        let adopt_b_receipt = owner
            .claim(
                make_identity(42, second.request.child_mm),
                succ_b_mm,
                NonZeroU64::new(3).unwrap(),
            )
            .unwrap()
            .receipt();
        owner.stage(adopt_b_receipt, ()).unwrap();
        owner.seal(adopt_b_receipt).unwrap();
        let adopt_b = owner
            .adopt(adopt_b_receipt, second.request.child_mm)
            .unwrap()
            .custody;

        let mut custody = ExecPredecessorCustody::<T::Tag>::new(owner.owner_id(), stock.stock_id());
        // Mismatched `(pred, succ)` adoption proof is refused before mutating custody.
        let (adopt_b, receipt_a) = *custody.adopt(adopt_b, receipt_a).unwrap_err();
        assert_eq!(custody.adopted_len(), 0);
        custody.adopt(adopt_a, receipt_a).unwrap();
        assert_eq!(custody.adopted_len(), 1);
        custody.adopt(adopt_b, receipt_b).unwrap();
        assert_eq!(custody.adopted_len(), 2);

        // Round-3 P0-1 witness: a SEPARATE `ExecPreparations` issuing the EXACT
        // SAME numeric receipt (#1), same `TaskKey`, same `(pred, succ)`, and
        // same `successor_generation` must be refused by `ExecOwnerId` branding,
        // leaving `custody` byte-identical.
        let mut foreign_owner = ExecPreparations::<()>::default();
        let foreign_receipt = foreign_owner
            .claim(
                make_identity(41, first.request.child_mm),
                succ_a_mm,
                NonZeroU64::new(2).unwrap(),
            )
            .unwrap()
            .receipt();
        assert_eq!(
            foreign_receipt, adopt_a_receipt,
            "independent ExecPreparations both start numeric receipts at 1"
        );
        foreign_owner.stage(foreign_receipt, ()).unwrap();
        foreign_owner.seal(foreign_receipt).unwrap();
        let _foreign_adopt = foreign_owner
            .adopt(foreign_receipt, first.request.child_mm)
            .unwrap();
        let ExecSettlement::Child(settled_foreign) = foreign_owner
            .settle(
                first.request.child_mm,
                succ_a_mm,
                ExecCommitEffects::COMPLETE,
                ExecSettleLane::RootCustody,
            )
            .unwrap()
        else {
            panic!("expected descendant settlement");
        };
        assert!(
            custody.permit_release(settled_foreign).is_none(),
            "cross-owner SettledExec with identical numeric receipt #1 and (pred, succ) must be refused"
        );
        assert_eq!(custody.adopted_len(), 2);
        assert_eq!(custody.release_permitted_len(), 0);

        // Settle A in ExecPreparations -> linear `SettledExec` permits ONLY A, once.
        let ExecSettlement::Child(settled_a) = owner
            .settle(
                first.request.child_mm,
                succ_a_mm,
                ExecCommitEffects::COMPLETE,
                ExecSettleLane::RootCustody,
            )
            .unwrap()
        else {
            panic!("expected descendant settlement");
        };
        let permitted_a = custody.permit_release(settled_a).unwrap();
        assert_eq!(permitted_a.predecessor(), first.request.child_mm);
        assert_eq!(permitted_a.successor(), succ_a_mm);
        assert_eq!(custody.adopted_len(), 1);
        // Deferring returns via `take_permitted` and settles linearly once.
        custody.defer_permitted(permitted_a);
        assert_eq!(custody.release_permitted_len(), 1);
        let mut drained = custody.take_permitted();
        assert_eq!(drained.len(), 1);
        assert_eq!(custody.release_permitted_len(), 0);
        let permitted_a = drained.pop().unwrap();
        stock
            .settle_exec_predecessor(
                &mut NoTableLedger,
                permitted_a,
                absent(first.request.child_mm).unwrap(),
                |_| true,
                |_, _| done(true),
                &mut sink(),
            )
            .unwrap();

        // Round-3 P0-2 witness: `permit_for_retiring_child` requires a
        // `CommittedChildRetire` matching BOTH `StockId` and exact
        // `(ChildIncarnation, El1MmHandle)`.
        // (1) Unrelated committed child A on the same stock leaves B adopted.
        let succ_a_exec = incarnation_of(execution(41, 1, succ_a_mm.raw(), 0x90_0000), 2);
        let mut retire_a =
            NativeChildRetire::new(succ_a_exec.binding, succ_a_exec.context).unwrap();
        let auth_a = stock
            .authenticate_child_retire(succ_a_exec, &mut retire_a)
            .unwrap();
        let committed_a = stock.commit_authenticated_child_retire(auth_a).unwrap();
        assert!(
            custody.permit_for_retiring_child(&committed_a).is_none(),
            "unrelated committed retiring child must not steal B's adopted predecessor"
        );
        assert_eq!(custody.adopted_len(), 1);

        // (2a) Foreign `ForkStock` committing a child with the EXACT SAME numeric
        //      `succ_b_mm`, incarnation (3), and root (0x91_0000) must be refused
        //      by `StockId`, leaving `custody` byte-identical!
        let mut foreign_stock = self::stock(UntaggedRoots, 16, 4);
        let foreign_first = loan(&mut foreign_stock, parent(), 303, 1, 1).unwrap();
        commit(&mut foreign_stock, parent(), foreign_first, 1, 0).unwrap();
        let foreign_child = child_of(foreign_first, 42);
        // SAFETY: test owns closed successor handle for foreign stock fixture.
        let foreign_succ_handle = unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, succ_b_mm, NonZeroU64::new(3).unwrap())
        };
        let _foreign_receipt = foreign_stock
            .replace_child_for_exec_with_tag(
                foreign_child,
                foreign_succ_handle,
                page(0x91_0000),
                (),
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .map_err(|(e, _)| e)
            .unwrap();
        let foreign_succ_exec = incarnation_of(execution(42, 1, succ_b_mm.raw(), 0x91_0000), 3);
        let mut retire_foreign =
            NativeChildRetire::new(foreign_succ_exec.binding, foreign_succ_exec.context).unwrap();
        let auth_foreign = foreign_stock
            .authenticate_child_retire(foreign_succ_exec, &mut retire_foreign)
            .unwrap();
        let committed_foreign = foreign_stock
            .commit_authenticated_child_retire(auth_foreign)
            .unwrap();
        assert!(
            custody
                .permit_for_retiring_child(&committed_foreign)
                .is_none(),
            "cross-stock CommittedChildRetire with identical numeric MM/incarnation/root must be refused"
        );
        assert_eq!(custody.adopted_len(), 1);
        assert_eq!(custody.release_permitted_len(), 0);

        // (3) Real committed child B (incarnation 3) on the owning stock permits
        //     B's predecessor and settles it cleanly BEFORE reclaiming B.
        let succ_b_exec = incarnation_of(execution(42, 1, succ_b_mm.raw(), 0x91_0000), 3);
        let mut retire_b =
            NativeChildRetire::new(succ_b_exec.binding, succ_b_exec.context).unwrap();
        let auth_b = stock
            .authenticate_child_retire(succ_b_exec, &mut retire_b)
            .unwrap();
        let committed_b = stock.commit_authenticated_child_retire(auth_b).unwrap();
        let permitted_b = custody.permit_for_retiring_child(&committed_b).unwrap();
        assert_eq!(permitted_b.predecessor(), second.request.child_mm);
        assert_eq!(permitted_b.successor(), succ_b_mm);
        assert_eq!(custody.adopted_len(), 0);
        stock
            .settle_exec_predecessor(
                &mut NoTableLedger,
                permitted_b,
                absent(second.request.child_mm).unwrap(),
                |_| true,
                |_, _| done(true),
                &mut sink(),
            )
            .unwrap();

        // (4) SAME `ForkStock` and SAME numeric `succ_b_mm`, but a DIFFERENT
        //     (recycled) incarnation: reclaim `succ_b_mm` (inc 3), adopt a new
        //     predecessor for `succ_b_mm` (inc 4), retire & reclaim `succ_b_mm`
        //     (inc 4) without consuming custody, then admit and retire
        //     `succ_b_mm` (inc 5). `permit_for_retiring_child(&committed_inc5)`
        //     MUST return `None` while `&committed_inc4` matches!
        let mut ledger = NoTableLedger;
        let maint = page(0x1_0000);
        let reclaimed = stock
            .reclaim(
                &mut ledger,
                crate::fork_stock::ReclaimExecution::maintenance_root(maint, maint).unwrap(),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink(),
            )
            .unwrap();
        assert!(reclaimed >= 1);

        let third = loan(&mut stock, parent(), 304, 1, 1).unwrap();
        commit(&mut stock, parent(), third, 1, 0).unwrap();
        let child_c = child_of(third, 43);
        // SAFETY: test owns recycled incarnation 4 for numeric MM `succ_b_mm`.
        let succ_b_inc4 = unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, succ_b_mm, NonZeroU64::new(4).unwrap())
        };
        let tag_c = next_tag(&mut stock);
        let receipt_c = stock
            .replace_child_for_exec_with_tag(
                child_c,
                succ_b_inc4,
                page(0x92_0000),
                tag_c,
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .map_err(|(e, _)| e)
            .unwrap()
            .owed_settlement()
            .unwrap();
        let adopt_c_receipt = owner
            .claim(
                make_identity(43, third.request.child_mm),
                succ_b_mm,
                NonZeroU64::new(4).unwrap(),
            )
            .unwrap()
            .receipt();
        owner.stage(adopt_c_receipt, ()).unwrap();
        owner.seal(adopt_c_receipt).unwrap();
        let adopt_c = owner
            .adopt(adopt_c_receipt, third.request.child_mm)
            .unwrap()
            .custody;
        custody.adopt(adopt_c, receipt_c).unwrap();
        assert_eq!(custody.adopted_len(), 1);

        let succ_b_inc4_exec = incarnation_of(execution(43, 1, succ_b_mm.raw(), 0x92_0000), 4);
        let mut retire_b_inc4 =
            NativeChildRetire::new(succ_b_inc4_exec.binding, succ_b_inc4_exec.context).unwrap();
        let auth_b_inc4 = stock
            .authenticate_child_retire(succ_b_inc4_exec, &mut retire_b_inc4)
            .unwrap();
        let committed_b_inc4 = stock
            .commit_authenticated_child_retire(auth_b_inc4)
            .unwrap();
        let reclaimed2 = stock
            .reclaim(
                &mut ledger,
                crate::fork_stock::ReclaimExecution::maintenance_root(maint, maint).unwrap(),
                absent,
                |_| true,
                |_| true,
                |_| done(true),
                &mut sink(),
            )
            .unwrap();
        assert!(reclaimed2 >= 1);

        let fourth = loan(&mut stock, parent(), 305, 1, 1).unwrap();
        commit(&mut stock, parent(), fourth, 1, 0).unwrap();
        let child_d = child_of(fourth, 44);
        // SAFETY: test owns recycled incarnation 5 for the same numeric MM `succ_b_mm`.
        let succ_b_inc5 = unsafe {
            El1MmHandle::from_admitted_owner(CARRIER, succ_b_mm, NonZeroU64::new(5).unwrap())
        };
        let tag_d = next_tag(&mut stock);
        let _receipt_d = stock
            .replace_child_for_exec_with_tag(
                child_d,
                succ_b_inc5,
                page(0x93_0000),
                tag_d,
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .map_err(|(e, _)| e)
            .unwrap();
        let succ_b_inc5_exec = incarnation_of(execution(44, 1, succ_b_mm.raw(), 0x93_0000), 5);
        let mut retire_b_inc5 =
            NativeChildRetire::new(succ_b_inc5_exec.binding, succ_b_inc5_exec.context).unwrap();
        let auth_b_inc5 = stock
            .authenticate_child_retire(succ_b_inc5_exec, &mut retire_b_inc5)
            .unwrap();
        let committed_b_inc5 = stock
            .commit_authenticated_child_retire(auth_b_inc5)
            .unwrap();
        assert!(
            custody
                .permit_for_retiring_child(&committed_b_inc5)
                .is_none(),
            "same-stock recycled incarnation on same numeric MM must not match older adopted predecessor"
        );
        assert_eq!(custody.adopted_len(), 1);
        assert_eq!(custody.release_permitted_len(), 0);
        let permitted_c = custody
            .permit_for_retiring_child(&committed_b_inc4)
            .unwrap();
        assert_eq!(permitted_c.predecessor(), third.request.child_mm);
        assert_eq!(custody.adopted_len(), 0);
    }

    check_on(stock(UntaggedRoots, 16, 4), |_| ());
    check_on(stock(crate::asid::AsidAllocator::new(), 16, 4), |stock| {
        stock.tags().allocate().unwrap()
    });
}
