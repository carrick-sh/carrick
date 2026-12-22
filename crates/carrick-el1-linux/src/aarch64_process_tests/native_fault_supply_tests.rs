//! Actual native birth, empty physical supply and ring COW completion.
use super::*;
use carrick_el1::fault::{CowResolution, CowResolver, OwnerFaultSupply, OwnerFaultSupplyOutcome};
use carrick_el1_abi::Lifecycle;
use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

struct FaultMemory {
    pages: RefCell<BTreeMap<u64, Vec<u8>>>,
    copies: Cell<usize>,
}
pub(super) struct SelectionWords<'a>(pub(super) &'a dyn LiveDescriptorWords);
impl carrick_el1::fault::PreparedPageResolver for SelectionWords<'_> {
    fn select_backing_window(
        &mut self,
        root: u64,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<
        carrick_el1_abi::PortalGrantWindow,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        carrick_core::mm::frames::select_backing_window::<Aarch64Mmu, _>(self.0, root, window)
    }
    fn commit_prepared(
        &mut self,
        _: u64,
        _: u64,
        _: u64,
        _: carrick_mmu_core::aarch64::LeafAccess,
    ) -> Result<
        carrick_mmu_core::aarch64::GuestPreparedCommit,
        carrick_mmu_core::aarch64::GuestPreparedCommitError,
    > {
        panic!("this fixture faults only on absent leaves or private COW leaves")
    }
    fn inherited_prepared_supply(&self) -> bool {
        true
    }
}
/// The same live selection on a lane whose host cannot serve inherited
/// prepared supply yet (x86 CPL0, #1186).
struct NoInheritedSupply<'a>(SelectionWords<'a>);
impl carrick_el1::fault::PreparedPageResolver for NoInheritedSupply<'_> {
    fn select_backing_window(
        &mut self,
        root: u64,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<
        carrick_el1_abi::PortalGrantWindow,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        self.0.select_backing_window(root, window)
    }
    fn commit_prepared(
        &mut self,
        root: u64,
        va: u64,
        ipa: u64,
        access: carrick_mmu_core::aarch64::LeafAccess,
    ) -> Result<
        carrick_mmu_core::aarch64::GuestPreparedCommit,
        carrick_mmu_core::aarch64::GuestPreparedCommitError,
    > {
        self.0.commit_prepared(root, va, ipa, access)
    }
}

fn leaf(words: &impl LiveDescriptorWords, root: u64, va: u64) -> u64 {
    let mut table = root & AARCH64_ROOT_ADDRESS_MASK;
    for (level, index) in carrick_mmu_core::aarch64::indices(va)
        .into_iter()
        .enumerate()
    {
        let descriptor = words.load(table + index as u64 * 8).unwrap();
        if level == 3 {
            return descriptor;
        }
        assert_eq!(descriptor & 3, 3);
        table = descriptor & AARCH64_ROOT_ADDRESS_MASK;
    }
    unreachable!()
}

struct FixtureReturnJournal<'a, C: Copy + Send + Sync + zerocopy::FromZeros> {
    table: &'a carrick_el1::memory::reservations::SharedReservations,
    access: carrick_sched_core::spaces::notification::SpaceAccess<'a, C>,
    index: usize,
    mm: ReservationMm,
    slot: u32,
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros>
    carrick_hal::return_settlement::ReturnJournalAccess for FixtureReturnJournal<'_, C>
{
    type Error = carrick_el1_abi::Refusal;

    fn with_journal<R>(
        &self,
        step: impl FnOnce(&mut dyn carrick_el1_abi::ReturnJournal) -> Result<R, Self::Error>,
    ) -> Result<R, Self::Error> {
        step(
            &mut self
                .table
                .lock_in(self.access, self.index, self.mm, self.slot)?,
        )
    }
}

struct FixtureOwedReturns<'a> {
    words: &'a dyn LiveDescriptorWords,
    root: RootGpa,
}

impl carrick_el1_abi::OwedReturnRetirement for FixtureOwedReturns<'_> {
    type Prepared = Vec<carrick_el1::memory::RetiredTerminal>;
    type Error = carrick_el1::memory::OwedTerminalRefusal;

    fn prepare(
        &mut self,
        request: &carrick_el1_abi::ReturnSettlementRequest,
    ) -> Result<Self::Prepared, Self::Error> {
        let mut terminals = Vec::new();
        for owed in request.iter() {
            carrick_el1::memory::owed_retired_terminals::<carrick_mmu_core::owner_mmu::Aarch64Mmu>(
                &|pa| self.words.load(pa).ok(),
                self.root.address().raw(),
                owed.range.start(),
                owed.range.len(),
                &mut |terminal| terminals.push(terminal),
            )?;
        }
        Ok(terminals)
    }

    fn apply(&mut self, terminals: Self::Prepared) {
        assert!(carrick_el1::memory::clear_retired_terminals(
            &|pa, old, new| self.words.compare_exchange(pa, old, new).ok(),
            &terminals,
        ));
    }
}

struct FixtureMapping<'a> {
    words: &'a dyn LiveDescriptorWords,
    residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
}
impl carrick_el1::memory::AnonymousBackingProbe for FixtureMapping<'_> {
    fn backing(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> carrick_el1::memory::Stage1Backing {
        carrick_el1::memory::classify_stage1_range(
            &|address| self.words.load(address).ok(),
            root.raw() & AARCH64_ROOT_ADDRESS_MASK,
            va.raw(),
            len.raw(),
        )
    }
    fn stock_span(&mut self, _: ReservationMm, _: UserVa) -> Option<carrick_guest_arch::UserRange> {
        None
    }
}
impl carrick_el1::memory::AnonymousPermissionEditor for FixtureMapping<'_> {
    fn protect_and_invalidate(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        edit: carrick_mmu_core::aarch64::GuestPermissionEdit,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestPermissionEditError> {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, InlineJournal, TableGrants, execute_descriptor_op,
        };
        assert!(matches!(
            execute_descriptor_op(
                self.words,
                carrick_mmu_core::aarch64::SubstrateGpa(root.raw() & AARCH64_ROOT_ADDRESS_MASK),
                DescriptorOp::Protect(edit),
                &TableGrants::NONE,
                &mut InlineJournal::new(),
            ),
            DescriptorOutcome::Applied(_)
        ));
        Ok(())
    }
}
impl carrick_el1::memory::AnonymousRetirementEditor for FixtureMapping<'_> {
    fn retire_and_invalidate(
        &mut self,
        mm: ReservationMm,
        root: carrick_guest_arch::AddressSpaceRegister,
        address: UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestRetirementError> {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
            execute_descriptor_op,
        };
        let residency = self
            .residency
            .begin_retire_overlapping(
                mm.raw(),
                address.raw(),
                len.raw(),
                carrick_el1_abi::SplitRowCustody::Reserved,
            )
            .map_err(carrick_el1::memory::residency_retirement_error)?;
        assert!(matches!(
            execute_descriptor_op(
                self.words,
                carrick_mmu_core::aarch64::SubstrateGpa(root.raw() & AARCH64_ROOT_ADDRESS_MASK),
                DescriptorOp::Retire(PageSpan::new(address.raw(), len.raw())),
                &TableGrants::NONE,
                &mut InlineJournal::new(),
            ),
            DescriptorOutcome::Applied(_)
        ));
        assert!(residency.commit());
        Ok(())
    }
}

struct FaultResolver<'a> {
    tables: &'a crate::mm_portal::test_support::Tables,
    memory: &'a FaultMemory,
    pool: &'a carrick_el1_abi::CowGrantPool,
    residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
}
impl CowResolver for FaultResolver<'_> {
    fn resolve_cow(&mut self, root: u64, mm: u64, address: u64) -> bool {
        self.resolve_cow_outcome(root, mm, address) == CowResolution::Resolved
    }
    fn resolve_cow_outcome(&mut self, root: u64, mm: u64, address: u64) -> CowResolution {
        let maintenance = CallerInvalidatesAsid;
        let words = self.tables.live(&maintenance);
        let root = carrick_mmu_core::aarch64::SubstrateGpa(root & AARCH64_ROOT_ADDRESS_MASK);
        let outcome = carrick_el1::cow::resolve_guest_cow(
            &carrick_el1::cow::GuestCowVenue {
                words: &words,
                root,
                pool: self.pool,
                residency: self.residency,
                copy_window: carrick_core::mm::cow::CowCopyWindow::target(&words, root),
                publish_executable: None,
            },
            mm,
            address,
            |source, destination| {
                let from = leaf(&words, root.raw(), source);
                let to = leaf(&words, root.raw(), destination);
                assert_eq!(from & 1, 1);
                assert_eq!(to & 1, 1);
                assert_eq!(from & (3 << 6), 2 << 6);
                assert_eq!(to & (3 << 6), 0);
                let bytes = self.memory.pages.borrow()[&(from & AARCH64_ROOT_ADDRESS_MASK)].clone();
                self.memory
                    .pages
                    .borrow_mut()
                    .insert(to & AARCH64_ROOT_ADDRESS_MASK, bytes);
                self.memory.copies.set(self.memory.copies.get() + 1);
            },
            || {},
        );
        carrick_el1::fault::handle_cow_outcome(outcome, &mut None)
    }
    fn editor_busy(&mut self) {}
}

/// #1100: retain the parent while exercising a real native fork child's
/// first heap growth, anonymous stack reservation and thread admission.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_first_allocation_and_thread_admission() {
    child_thread_admission(1, 1, ChildStockCase::FirstBirth);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_refills_retires_and_reuses_thread_stock() {
    child_thread_admission(6, 3, ChildStockCase::Reuse);
}

/// Admit sixteen simultaneous workers through the real ARM clone entry.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_admits_sixteen_live_siblings() {
    child_thread_admission(16, 1, ChildStockCase::Reuse);
}

/// #2734 "miss once, then success": the ninth live sibling needs a new
/// segment and the metadata allocator has none this round. The clone keeps
/// its call, releases its lease through a carrier-work round and reruns:
/// never EAGAIN, never ENOMEM, and nothing is linked by the miss.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_segment_miss_reruns_the_clone_after_a_carrier_round() {
    child_thread_admission(16, 1, ChildStockCase::CapacityMiss(CapacityMiss::Segment));
}

/// #2734: the rows a birth publishes (thread, member, namespace claim) are
/// reserved at admission. A reservation the allocator misses is the same
/// "not now", where the birth's own push was an allocation panic in the ring.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_birth_row_miss_reruns_the_clone_after_a_carrier_round() {
    child_thread_admission(16, 1, ChildStockCase::CapacityMiss(CapacityMiss::BirthRows));
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy, PartialEq)]
enum CapacityMiss {
    Segment,
    BirthRows,
}

#[cfg(not(target_os = "macos"))]
impl CapacityMiss {
    fn injector(self) -> &'static std::thread::LocalKey<core::cell::Cell<u32>> {
        use crate::native_process_runtime::thread_stock;
        match self {
            Self::Segment => &thread_stock::INJECT_SEGMENT_MISSES,
            Self::BirthRows => &thread_stock::INJECT_ROW_MISSES,
        }
    }
    /// Whether clone number `admitted` (from zero) meets the miss: the first
    /// one that finds every entry of the lifecycle page held for a segment,
    /// an early one for the birth rows.
    fn meets(self, page: &ThreadLifecyclePage, admitted: u32) -> bool {
        match self {
            Self::Segment => {
                page.entry_count() == carrick_el1_abi::THREAD_POOL_ENTRIES
                    && (0..page.entry_count()).all(|index| {
                        page.state(index).is_some_and(|(_, state)| {
                            matches!(
                                state,
                                carrick_el1_abi::EntryState::Born
                                    | carrick_el1_abi::EntryState::Published
                            )
                        })
                    })
            }
            Self::BirthRows => admitted == 2,
        }
    }
}

/// The carrier's side of a clone's "not now": claim the parked caller's exact
/// carrier-work notice, acknowledge it and notify its service queue. Then
/// give each queued peer one scheduler turn until the caller is selected
/// again, and resume it: the owned clone reruns.
#[cfg(not(target_os = "macos"))]
fn rerun_clone_after_carrier_work(
    fixture: &'static Fixture,
    caller: carrick_el1_abi::RecordRef,
    page: &ThreadLifecyclePage,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
    service: &mut Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
    counters: &carrick_el1_abi::Counters,
) {
    let identity = fixture.zone.record(caller.id).identity();
    // SAFETY: the fixture retains the caller's control for the whole test.
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let notice = fixture
        .task
        .service_notice
        .take()
        .expect("readable service notice")
        .expect("the clone published its carrier work");
    assert_eq!(notice.record, caller, "the clone caller's own notice");
    let key = carrick_sched_core::object_wait::ObjectWaitKey::native_service(caller).unwrap();
    let complete: &dyn Fn(
        carrick_sched_core::object_wait::OwnedObjectWakeEffects<'_, Aarch64ParkedContext>,
    ) = &|owned| crate::sched::object_wait::deliver_host_completion(owned.zone(), owned);
    let queue = fixture
        .zone
        .object_wait(key, &carrick_sched_core::ShortLockSpin, complete)
        .unwrap();
    // SAFETY: the fixture authenticates the notice under the member's own
    // service queue, as production intake does.
    let ticket = unsafe {
        carrick_core_abi::service::ServiceCell::claim_notice(
            &control.service,
            notice,
            NonZeroU64::MIN,
            identity,
        )
    }
    .unwrap();
    assert!(
        matches!(
            ticket.request().operation,
            carrick_core_abi::service::ServiceOperation::CarrierWork {
                demand: carrick_core_abi::service::CarrierDemand::Work,
                ..
            }
        ),
        "a capacity miss asks for one carrier round, not for host thread stock"
    );
    assert!(ticket.complete(true).is_ok());
    queue
        .notify_object(fixture.slot, &mut Default::default())
        .unwrap();
    drop(queue);
    let mut handoff = None;
    if fixture.zone.slot(fixture.slot).current().is_none() {
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut *cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert_eq!(
            crate::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                counters,
                fixture.slot,
                &mut handoff,
            )
            .idle_entry(frame, 0),
            carrick_el1_abi::Action::Served
        );
    }
    // Each queued peer takes one real scheduler turn; no clock, no retry.
    for _ in 0..page.live() {
        if fixture.zone.slot(fixture.slot).current() == Some(caller.id) {
            break;
        }
        frame.x[8] = 178;
        loan_call(fixture, frame, cpu, service, counters);
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut *cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert!(
            crate::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                counters,
                fixture.slot,
                &mut handoff,
            )
            .yield_queued(frame)
            .is_some()
        );
    }
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(caller.id));
    assert!(matches!(
        crate::aarch64_process::resume_production_with_service(
            fixture.zone,
            &fixture.task,
            fixture.slot,
            caller.id,
            service,
        ),
        crate::sched::ResumeAction::RetrySyscall
    ));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_waits_for_final_retired_control_pin() {
    child_thread_admission(7, 1, ChildStockCase::Pinned);
}

/// Keep the parent live while 256 births cycle every retired control. Each
/// round leaves a release-less final pin after dropping signal projections;
/// the fixture's WFI trap bounds a missing notification immediately.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_clone_storm_recycles_exited_pinned_controls() {
    child_thread_admission(7, 32, ChildStockCase::Pinned);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_claimed_sibling_birth_parks_until_settlement() {
    child_thread_admission(6, 1, ChildStockCase::Claimed);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_exiting_sibling_wakes_parked_clone() {
    child_thread_admission(7, 1, ChildStockCase::Exiting);
}

/// #1100 two-live-thread exit: a native child's ring-born worker has run its
/// first syscall and is still live when the leader calls `exit_group`. The
/// group exit must settle both threads in ring and return every identity,
/// lifecycle extent and root, never forward or leave the worker behind.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_leader_exit_group_with_a_live_worker() {
    child_thread_admission(1, 1, ChildStockCase::GroupExit(GroupExitCaller::Leader));
}

/// #1100 two-live-thread exit: the ring-born worker itself calls
/// `exit_group` while the leader is still live and queued.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_worker_exit_group_with_a_live_leader() {
    child_thread_admission(1, 1, ChildStockCase::GroupExit(GroupExitCaller::Worker));
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy, PartialEq)]
enum GroupExitCaller {
    Leader,
    Worker,
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy, PartialEq)]
enum ChildStockCase {
    FirstBirth,
    AdvisoryMmap,
    Madvise,
    Mremap,
    MremapPopulated,
    Reuse,
    Pinned,
    Claimed,
    Exiting,
    GroupExit(GroupExitCaller),
    CapacityMiss(CapacityMiss),
}

#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_advisory_mmap_stays_in_ring() {
    child_thread_admission(0, 0, ChildStockCase::AdvisoryMmap);
}

/// A live native fork child runs `madvise` through the production entry
/// (#1846). Discard keeps every node's protection. Unserved DONTDUMP gets a
/// counted ENOSYS.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_madvise_stays_in_ring() {
    child_thread_admission(0, 0, ChildStockCase::Madvise);
}

/// A live native fork child runs `mremap` through the production entry
/// (#3152, #3171), served in ring with zero forwards or refusals, as native
/// Linux answers each shape: shrink a row, move an untouched row past a
/// blocker with `MREMAP_MAYMOVE`, a same-size call across two mappings,
/// growth across them (EFAULT), an unmapped `old_address` (EFAULT, nothing
/// retired), then a shrink across a different-protection mapping and a hole
/// that retires the whole tail. Before #3152 every shape was a counted
/// ENOSYS for an ARM fork child.
#[cfg(not(target_os = "macos"))]
#[test]
fn native_fork_child_mremap_stays_in_ring() {
    child_thread_admission(0, 0, ChildStockCase::Mremap);
}

/// A live native fork child grows the populated first page of a private
/// row it inherited to two pages with `MREMAP_MAYMOVE`, blocked in place
/// by the row's own next page, through the production entry (#2611):
/// served in ring with zero forwards or refusals, the page at a new
/// address, its old address vacant and the rest of the row kept. The move is a
/// custody transfer: the child's moved leaf names the same frame its old
/// leaf did (nothing copied), and the parent's leaf is unchanged. On main
/// the ring declines a move whose source has a terminal (`RootDeclined`),
/// so the call is a counted refusal.
#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "red until the populated move lands on the memory core's TransferRange (#2611)"]
fn native_fork_child_mremap_moves_a_populated_row_in_ring() {
    child_thread_admission(0, 0, ChildStockCase::MremapPopulated);
}

#[cfg(not(target_os = "macos"))]
fn child_thread_admission(count: u32, rounds: u32, case: ChildStockCase) {
    const LENGTH: u64 = 256 * 1024 * 1024;
    let fixture = Box::leak(Box::new(
        if matches!(
            case,
            ChildStockCase::AdvisoryMmap
                | ChildStockCase::Madvise
                | ChildStockCase::Mremap
                | ChildStockCase::MremapPopulated
        ) {
            Fixture::with_page_and_arena(
                0x10000,
                asid(1),
                5,
                Box::leak(Box::new(ThreadLifecyclePage::new())),
                LENGTH * 2 + 8192,
            )
        } else {
            Fixture::new(0x10000, asid(1))
        },
    ));
    let metadata_scope = MetadataScope::new(fixture);
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let pages: Vec<_> = (0..16).map(|index| 0x20000 + index * 4096).collect();
    let mut crossing = TestStockCrossing::new(&pages);
    crossing.metadata_in_el1_window = true;
    crossing.metadata_allocations = Arc::clone(&metadata_scope.allocations);
    if !matches!(
        case,
        ChildStockCase::FirstBirth
            | ChildStockCase::AdvisoryMmap
            | ChildStockCase::Madvise
            | ChildStockCase::Mremap
            | ChildStockCase::MremapPopulated
    ) {
        let mut physical = super::native_retirement_tests::PhysicalStock::new(&fixture.tables);
        physical.metadata_in_el1_window = true;
        physical.bind_lane(
            &fixture.task,
            fixture.zone,
            carrick_guest_arch::CpuId::new(0),
            fixture.address.root,
        );
        crossing.physical = Some(std::sync::Mutex::new(physical));
    }
    let crossing = Box::leak(Box::new(crossing));
    *crossing.zone.lock().unwrap() = Some(fixture.zone);
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(words);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert!((frame.x[0] as i64) > 0);
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.task.mm.key.store(0, Ordering::Release);
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff,
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    let child = fixture.zone.slot(fixture.slot).current().unwrap();
    let identity = fixture.zone.record(child).identity();
    if let Some(physical) = &crossing.physical {
        // SAFETY: the synchronous fixture exclusively owns the selected record.
        let context = unsafe { fixture.zone.record(child).ctx_mut() }
            .address_context()
            .unwrap();
        physical
            .lock()
            .unwrap()
            .observe_root(u64::from(fixture.slot.raw()), context.root);
    }
    let owner = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(child))
        .unwrap();
    assert!(matches!(
        resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot
            },
            &fixture.task,
            child,
            &mut service,
        ),
        super::super::native_process_runtime::NativeResume::NoPending
    ));
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let residency = carrick_el1::cow::test_support::residency_table();
    if matches!(
        case,
        ChildStockCase::AdvisoryMmap
            | ChildStockCase::Madvise
            | ChildStockCase::Mremap
            | ChildStockCase::MremapPopulated
    ) {
        let mut editor = FixtureMapping {
            words,
            residency: &residency,
        };
        let mut call = |nr, args: [u64; 6]| {
            frame.x[8] = nr;
            frame.x[..6].copy_from_slice(&args);
            let route = loan_call_with_anonymous(
                fixture,
                &fixture.task,
                &mut frame,
                &mut cpu,
                &mut service,
                &counters,
                Some(&mut editor),
            );
            assert_eq!(
                counters.forwarded[nr as usize].load(Ordering::Relaxed),
                0,
                "nr={nr} args={args:?} forwarded, leaves {:?}",
                carrick_el1_abi::AnonymousLeave::ALL
                    .iter()
                    .filter(|leave| counters.anonymous_leaves[**leave as usize]
                        .load(Ordering::Relaxed)
                        > 0)
                    .map(|leave| leave.name())
                    .collect::<Vec<_>>()
            );
            use carrick_personality_linux::dispatch::CompletionRoute;
            assert!(
                matches!(route, CompletionRoute::Served | CompletionRoute::WithWork),
                "nr={nr} args={args:?} route={route:?}"
            );
            if let Some(work) = fixture.task.linux.take_host_work_doorbell() {
                work.settled();
            }
            let _ = fixture.task.linux.take_served_boundary();
            frame.x[0] as i64
        };
        fixture.task.linux.mark_pending_host_work();
        if case == ChildStockCase::MremapPopulated {
            const PAGE: u64 = 4096;
            use carrick_mmu_core::aarch64::descriptor_txn as txn;
            let portal = super::super::aarch64_process::Portal::for_zone(
                NonZeroU64::MIN,
                fixture.region.table(),
                fixture.zone,
            );
            let mm = ReservationMm::new(identity.mm).unwrap();
            let rows = |start: u64, end: u64| {
                let mut rows = Vec::new();
                portal
                    .root(mm, 0)
                    .unwrap()
                    .observe_range(
                        carrick_el1_abi::ReservationRange::new(start, end).unwrap(),
                        // Clipped to the query: the arena's earlier rows
                        // may coalesce with the first one.
                        &mut |mapping| {
                            rows.push((
                                mapping.range.start().max(start),
                                mapping.range.end().min(end),
                                mapping.protection.bits(),
                            ))
                        },
                    )
                    .unwrap();
                rows
            };
            // SAFETY: the synchronous fixture exclusively owns the selected record.
            let child_root = unsafe { fixture.zone.record(child).ctx_mut() }
                .address_context()
                .unwrap()
                .root
                .address()
                .raw();
            let parent_root = fixture.address.root.address().raw();
            // A ring-born private row the child maps itself, with a
            // blocker right after it so growth cannot stay in place.
            let m = call(222, [0, PAGE, 3, 0x22, u64::MAX, 0]);
            assert!(m > 0 && (m as u64).is_multiple_of(PAGE), "mmap: {m}");
            let m = m as u64;
            assert_eq!(
                call(222, [m + PAGE, PAGE, 1, 0x100022, u64::MAX, 0]),
                (m + PAGE) as i64,
                "blocker"
            );
            assert_eq!(
                rows(m, m + PAGE),
                [(m, m + PAGE, 3)],
                "the row is the ring's"
            );
            assert_eq!(leaf(words, child_root, m) & 1, 0, "the row starts lazy");
            // First touch: the child's write fault selects a backing window
            // through the production fault entry, and the portal's grant
            // service applies the supplied private frame.
            let slots = fixture.region.portal_slots();
            assert!(slots.bind_carrier(NonZeroU64::MIN));
            // SAFETY: the birth control slot outlives the synchronous fixture.
            let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
            let handle = control
                .service
                .bound_mm(
                    fixture.zone.record_ref(child),
                    carrick_el1_abi::EntryThreadGeneration::from_raw(identity.serial),
                )
                .unwrap();
            let mailbox = carrick_el1_abi::FrameGrantMailbox::new();
            let supply = OwnerFaultSupply::new(slots).with_handle(handle);
            let mut fault = carrick_el1_abi::TrapFrame {
                esr: 0x92000046, // EL0 write translation fault.
                far: m,
                ..Default::default()
            };
            assert_eq!(
                carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut fault,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    access,
                    crate::cow_resolver::native_fault_supply(
                        true,
                        carrick_el1::fault::GrantMailboxes::own(&mailbox),
                        &supply,
                    ),
                    Some(carrick_el1::fault::PreparedFaultPath {
                        residency: &residency,
                        resolver: &mut SelectionWords(words),
                        roots: Some(fixture.region.table()),
                        file_slots: Some(slots),
                    }),
                    &mut carrick_el1::fault::NoopCowResolver,
                ),
                carrick_el1_abi::Action::Forward,
                "first touch asks the host for supply"
            );
            assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
            let grant = slots.grant(0).unwrap();
            let (_, window) = grant.pending_fault_selection(identity.mm, m).unwrap();
            const FRAME_IPA: u64 = 0xa002_0000;
            let id = NonZeroU64::MIN;
            let supplied = txn::DescriptorTxn {
                id: txn::DescriptorTxnId {
                    mm_key: NonZeroU64::new(identity.mm).unwrap(),
                    generation: window.operation.sequence,
                },
                root: carrick_mmu_core::aarch64::SubstrateGpa(
                    child_root & AARCH64_ROOT_ADDRESS_MASK,
                ),
                op: txn::DescriptorOp::Prepare {
                    publication: carrick_mmu_core::aarch64::GuestLeafPublication {
                        va: window.range.start(),
                        ipa: FRAME_IPA,
                        len: window.range.len(),
                        writable: true,
                        executable: false,
                    },
                    resident: txn::PageSpan::new(m, PAGE),
                    backing: txn::BackingIdentity {
                        frame_id: id,
                        mapping_id: id,
                        owner_generation: id,
                        inventory_revision: id,
                    },
                },
                tables: txn::TableGrants::NONE,
            };
            assert!(grant.submit(window, &supplied));
            let mm_owner =
                crate::mm_portal::MmPortal::<crate::mm_portal::test_support::NoPin>::for_zone(
                    NonZeroU64::MIN,
                    fixture.region.table(),
                    fixture.zone,
                );
            let receipt = carrick_core::mm::frames::serve_grant(
                &mm_owner,
                grant,
                words,
                &residency,
                u32::from(fixture.slot.raw()),
                || {},
            )
            .unwrap()
            .unwrap();
            assert!(
                matches!(receipt.outcome, txn::DescriptorOutcome::Applied(_)),
                "{receipt:?}"
            );
            assert!(grant.take_receipt(window, &supplied).is_some());
            let before = leaf(words, child_root, m);
            assert_eq!(before & 1, 1, "first touch populated the row: {before:#x}");
            assert_eq!(
                before & AARCH64_ROOT_ADDRESS_MASK,
                FRAME_IPA,
                "the row's leaf names the supplied frame"
            );
            // The ring declines a move whose source has a terminal on
            // main: this is the precondition the witness turns on.
            assert_eq!(
                carrick_el1::memory::AnonymousBackingProbe::backing(
                    &mut FixtureMapping {
                        words,
                        residency: &residency,
                    },
                    carrick_guest_arch::AddressSpaceRegister::from_register(child_root),
                    UserVa::new(m),
                    carrick_guest_arch::GuestLen::new(PAGE),
                )
                .summary,
                carrick_el1::memory::RangeBacking::Private,
                "the source is populated private backing"
            );
            let parent_before = leaf(words, parent_root, VA);
            let declined_before = counters.anonymous_leaves
                [carrick_el1_abi::AnonymousLeave::RootDeclined as usize]
                .load(Ordering::Relaxed);
            // Grow the populated row past its blocker: MAYMOVE moves it.
            let to = call(216, [m, PAGE, 2 * PAGE, 1, 0, 0]);
            assert!(to > 0 && to as u64 != m, "moved: {to}");
            let to = to as u64;
            assert_eq!(rows(to, to + 2 * PAGE), [(to, to + 2 * PAGE, 3)]);
            assert!(rows(m, m + PAGE).is_empty(), "the moved source is vacant");
            assert_eq!(
                rows(m + PAGE, m + 2 * PAGE),
                [(m + PAGE, m + 2 * PAGE, 1)],
                "the blocker stays"
            );
            // Custody transfer, not a copy: the moved leaf names the same
            // frame, the old address has no leaf, and the growth is lazy.
            let moved = leaf(words, child_root, to);
            assert_eq!(moved & 1, 1, "the moved page is resident: {moved:#x}");
            assert_eq!(
                moved & AARCH64_ROOT_ADDRESS_MASK,
                FRAME_IPA,
                "the moved leaf names the frame the old leaf did"
            );
            assert_eq!(leaf(words, child_root, m) & 1, 0, "the old leaf is gone");
            assert_eq!(
                leaf(words, child_root, to + PAGE) & 1,
                0,
                "the growth is lazy"
            );
            assert_eq!(
                leaf(words, parent_root, VA),
                parent_before,
                "the live parent's leaf is untouched"
            );
            assert_eq!(
                counters.anonymous_leaves[carrick_el1_abi::AnonymousLeave::RootDeclined as usize]
                    .load(Ordering::Relaxed),
                declined_before,
                "the ring did not decline the move"
            );
            assert_eq!(counters.refused[216].load(Ordering::Relaxed), 0);
            assert_eq!(counters.refused_child[216].load(Ordering::Relaxed), 0);
            return;
        }
        if case == ChildStockCase::Mremap {
            const PAGE: u64 = 4096;
            const EFAULT: i64 = -14;
            let portal = super::super::aarch64_process::Portal::for_zone(
                NonZeroU64::MIN,
                fixture.region.table(),
                fixture.zone,
            );
            let mm = ReservationMm::new(identity.mm).unwrap();
            let rows = |start: u64, end: u64| {
                let mut rows = Vec::new();
                portal
                    .root(mm, 0)
                    .unwrap()
                    .observe_range(
                        carrick_el1_abi::ReservationRange::new(start, end).unwrap(),
                        // Clipped to the query: the arena's earlier rows
                        // may coalesce with the first one.
                        &mut |mapping| {
                            rows.push((
                                mapping.range.start().max(start),
                                mapping.range.end().min(end),
                                mapping.protection.bits(),
                            ))
                        },
                    )
                    .unwrap();
                rows
            };
            // Six pages, then [m, m+2) RW, [m+2, m+3) R, [m+3, m+4) RW,
            // [m+4, m+5) a hole, [m+5, m+6) RW.
            let m = call(222, [0, 6 * PAGE, 3, 0x22, u64::MAX, 0]);
            assert!(m > 0 && (m as u64).is_multiple_of(PAGE), "mmap: {m}");
            let m = m as u64;
            assert_eq!(call(226, [m + 2 * PAGE, PAGE, 1, 0, 0, 0]), 0);
            assert_eq!(call(215, [m + 4 * PAGE, PAGE, 0, 0, 0, 0]), 0);
            // An unmapped `old_address`: EFAULT, and nothing is retired.
            assert_eq!(
                call(216, [m + 4 * PAGE, 2 * PAGE, PAGE, 0, 0, 0]),
                EFAULT,
                "unmapped old_address"
            );
            assert_eq!(
                rows(m + 5 * PAGE, m + 6 * PAGE),
                [(m + 5 * PAGE, m + 6 * PAGE, 3)]
            );
            // Same size across two mappings: `old_address`, no effect.
            assert_eq!(call(216, [m, 4 * PAGE, 4 * PAGE, 0, 0, 0]), m as i64);
            // Growth across two mappings: EFAULT.
            assert_eq!(
                call(216, [m, 4 * PAGE, 8 * PAGE, 1, 0, 0]),
                EFAULT,
                "growth across mappings"
            );
            assert_eq!(
                rows(m, m + 6 * PAGE),
                [
                    (m, m + 2 * PAGE, 3),
                    (m + 2 * PAGE, m + 3 * PAGE, 1),
                    (m + 3 * PAGE, m + 4 * PAGE, 3),
                    (m + 5 * PAGE, m + 6 * PAGE, 3),
                ]
            );
            // The shrink retires every mapping and hole in the tail.
            assert_eq!(call(216, [m, 6 * PAGE, PAGE, 0, 0, 0]), m as i64, "shrink");
            assert_eq!(rows(m, m + 6 * PAGE), [(m, m + PAGE, 3)]);
            // An untouched row with a blocker after it moves with MAYMOVE:
            // a new address, and its old address is vacant.
            assert_eq!(
                call(222, [m + PAGE, PAGE, 1, 0x100022, u64::MAX, 0]),
                (m + PAGE) as i64,
                "blocker"
            );
            let to = call(216, [m, PAGE, 2 * PAGE, 1, 0, 0]);
            assert!(to > 0 && to as u64 != m, "moved: {to}");
            let to = to as u64;
            assert_eq!(rows(to, to + 2 * PAGE), [(to, to + 2 * PAGE, 3)]);
            assert!(rows(m, m + PAGE).is_empty(), "the moved source is vacant");
            assert_eq!(counters.refused[216].load(Ordering::Relaxed), 0);
            assert_eq!(counters.refused_child[216].load(Ordering::Relaxed), 0);
            return;
        }
        if case == ChildStockCase::Madvise {
            const CHUNK: u64 = 0x40000;
            let mapped = call(222, [0, CHUNK, 0, 0x4022, u64::MAX, 0]);
            assert!(mapped > 0 && mapped % 4096 == 0, "mmap: {mapped}");
            let mapped = mapped as u64;
            let guard = mapped + 0x1000;
            assert_eq!(call(226, [mapped, CHUNK, 3, 0, 0, 0]), 0);
            assert_eq!(call(226, [guard, 0x1000, 0, 0, 0, 0]), 0);
            // The refused call returned -38 (ENOSYS) here.
            assert_eq!(call(233, [guard, 0x1000, 4, 0, 0, 0]), 0, "guard DONTNEED");
            assert_eq!(call(233, [mapped, CHUNK, 4, 0, 0, 0]), 0, "chunk DONTNEED");
            assert_eq!(call(233, [mapped, CHUNK, 3, 0, 0, 0]), 0, "WILLNEED");
            assert_eq!(call(233, [mapped + 1, 1, 4, 0, 0, 0]), -22, "unaligned");
            let portal = super::super::aarch64_process::Portal::for_zone(
                NonZeroU64::MIN,
                fixture.region.table(),
                fixture.zone,
            );
            let mm = ReservationMm::new(identity.mm).unwrap();
            let dontfork = |address| {
                portal
                    .root(mm, 0)
                    .unwrap()
                    .mapping(address)
                    .unwrap()
                    .flags
                    .contains(carrick_el1_abi::ReservationNodeFlags::DONTFORK)
            };
            assert_eq!(call(233, [guard, 0x1000, 10, 0, 0, 0]), 0, "DONTFORK");
            assert!(dontfork(guard));
            assert!(!dontfork(guard + 0x1000));
            assert_eq!(call(233, [guard, 0x1000, 11, 0, 0, 0]), 0, "DOFORK");
            assert!(!dontfork(guard));
            // #3811: V8's wasm code space. A PROT_NONE MAP_NORESERVE range at
            // a free high hint lands at the hint, outside the layout; made
            // RWX, it takes DONTFORK, DOFORK and DONTNEED as Linux answers
            // them, 0, never a refusal.
            const HINT: u64 = 0x2a6f_f65d_d000;
            assert_eq!(
                call(222, [HINT, 0x8000, 0, 0x4022, u64::MAX, 0]),
                HINT as i64,
                "a free external hint is placed at the hint"
            );
            assert_eq!(call(226, [HINT, 0x8000, 7, 0, 0, 0]), 0, "external RWX");
            assert_eq!(
                call(233, [HINT, 0x8000, 10, 0, 0, 0]),
                0,
                "external DONTFORK"
            );
            assert!(dontfork(HINT));
            assert_eq!(call(233, [HINT, 0x8000, 11, 0, 0, 0]), 0, "external DOFORK");
            assert!(!dontfork(HINT));
            assert_eq!(
                call(233, [HINT, 0x8000, 4, 0, 0, 0]),
                0,
                "external DONTNEED"
            );
            assert_eq!(call(215, [HINT, 0x8000, 0, 0, 0, 0]), 0, "external munmap");
            assert_eq!(counters.refused[233].load(Ordering::Relaxed), 0);
            let mut protections = Vec::new();
            portal
                .root(mm, 0)
                .unwrap()
                .observe_range(
                    carrick_el1_abi::ReservationRange::new(mapped, mapped + CHUNK).unwrap(),
                    &mut |mapping| {
                        protections.push((
                            mapping.range.start(),
                            mapping.range.end(),
                            mapping.protection.bits(),
                        ))
                    },
                )
                .unwrap();
            assert_eq!(
                protections,
                [
                    (mapped, guard, 3),
                    (guard, guard + 0x1000, 0),
                    (guard + 0x1000, mapped + CHUNK, 3)
                ],
                "MADV_DONTNEED keeps every node and its protection"
            );
            use crate::dispatch::{
                NativeUnstagedExit, arm_thread_group_owner, native_unstaged_exit,
            };
            use carrick_el1_abi::{Action, AnonymousLeave};
            use carrick_personality_linux::dispatch::CompletionRoute;
            use carrick_syscall_abi::{LINUX_ENOSYS, LINUX_MADV_DONTDUMP};

            frame.esr = 0x15 << 26;
            frame.x[8] = 233;
            frame.x[..6].copy_from_slice(&[mapped, 4096, LINUX_MADV_DONTDUMP, 0, 0, 0]);
            assert_eq!(
                loan_call_with_anonymous(
                    fixture,
                    &fixture.task,
                    &mut frame,
                    &mut cpu,
                    &mut service,
                    &counters,
                    Some(&mut editor),
                ),
                CompletionRoute::Forward
            );
            // SAFETY: the selected child retains its lifecycle page.
            let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
            assert_eq!(
                native_unstaged_exit(
                    &mut frame,
                    &fixture.task.linux,
                    Action::Forward,
                    crate::cow_resolver::FaultExit::default(),
                    || arm_thread_group_owner(fixture.zone, &fixture.task, page),
                    &counters,
                ),
                NativeUnstagedExit::Refused(Action::Served)
            );
            assert_eq!(frame.x[0] as i64, LINUX_ENOSYS.guest_retval());
            assert_eq!(counters.refused[233].load(Ordering::Relaxed), 1);
            assert_eq!(counters.refused_child[233].load(Ordering::Relaxed), 1);
            assert_eq!(counters.venue_refused[233].load(Ordering::Relaxed), 0);
            assert_eq!(counters.venue_refused_child[233].load(Ordering::Relaxed), 0);
            assert_eq!(
                counters.anonymous_leaves[AnonymousLeave::RootDeclined as usize]
                    .load(Ordering::Relaxed),
                1,
                "the shared reservation owner declined the advice"
            );
            return;
        }
        for hint in [0x10000000, 0x200000000, 0x1000000000000000, 0] {
            let mapped = call(222, [hint, LENGTH, 0, 0x4022, u64::MAX, 0]);
            assert!(
                mapped > 0 && mapped % 4096 == 0,
                "mmap hint {hint:#x}: {mapped}"
            );
            assert_eq!(call(226, [mapped as u64, 4096, 3, 0, 0, 0]), 0);
            assert_eq!(call(226, [mapped as u64, 4096, 5, 0, 0, 0]), 0);
            assert_eq!(call(215, [mapped as u64, LENGTH, 0, 0, 0, 0]), 0);
        }
        assert!(fixture.zone.space_entry(NonZeroU64::MIN).is_some());
        return;
    }
    for (nr, args, expected) in [
        (214, [5120, 0, 0, 0, 0, 0], 5120),
        (222, [0, 0x10000, 3, 0x22, u64::MAX, 0], VA + 8192),
    ] {
        frame.x[8] = nr;
        frame.x[..6].copy_from_slice(&args);
        assert_eq!(
            carrick_el1::memory::serve_delegated_anonymous(
                &mut frame,
                &counters,
                &fixture.task,
                access,
                fixture.region.table(),
                &mut FixtureMapping {
                    words,
                    residency: &residency
                },
                None,
            ),
            carrick_el1::memory::DelegatedAnonymous::Served,
            "syscall {nr}"
        );
        assert_eq!(frame.x[0], expected, "syscall {nr}");
    }
    let parent_mm = ReservationMm::new(fixture.address.mm.raw().get()).unwrap();
    let portal = super::super::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    );
    assert_eq!(
        portal.root(parent_mm, 0).unwrap().brk_current(),
        4096,
        "child heap growth must leave the live parent's break unchanged"
    );
    // The child's lifecycle comes from the production fork loan, rather than
    // a manually stocked test page. Admission needs a usable identity before
    // a guest clone can publish its runnable thread.
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    let initial = (0..page.entry_count())
        .filter(|&index| {
            page.state(index)
                .is_some_and(|(_, state)| state == carrick_el1_abi::EntryState::Reserved)
        })
        .count();
    assert_eq!(
        initial, 0,
        "fork must not burn visible thread IDs before the first clone"
    );
    let mut baseline_claims = crate::native_process_runtime::thread_stock::claim_counts(&owner);
    // The first clone lazily reserves four distinct standing identities.
    baseline_claims.reserved_numbers += 4;
    baseline_claims.thread_claims += 4;
    let mut group_sibling = None;
    for _round in 0..rounds {
        let mut tids = Vec::new();
        for admitted in 0..count {
            frame.x[8] = 220;
            frame.x[..6].copy_from_slice(&[0x50f00, VA + 0x12000, 0, 0, 0, 0]);
            if let ChildStockCase::CapacityMiss(miss) = case
                && miss.meets(page, admitted)
            {
                let caller = fixture
                    .zone
                    .record_ref(fixture.zone.slot(fixture.slot).current().unwrap());
                let entries = page.entry_count();
                miss.injector().with(|misses| misses.set(1));
                let missed = loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters);
                assert_eq!(
                    miss.injector().with(|misses| misses.get()),
                    0,
                    "the clone met the injected capacity miss"
                );
                assert_ne!(
                    missed,
                    carrick_personality_linux::dispatch::CompletionRoute::Forward,
                    "a capacity miss stays with the clone's native owner"
                );
                assert_ne!(
                    fixture.zone.slot(fixture.slot).current(),
                    Some(caller.id),
                    "not now: the clone releases its execution lease, no errno"
                );
                assert!(fixture.zone.live(caller).is_some());
                assert_eq!(page.entry_count(), entries, "a miss links nothing");
                assert_eq!(page.live(), admitted + 1, "a miss births nothing");
                rerun_clone_after_carrier_work(
                    fixture,
                    caller,
                    page,
                    &mut frame,
                    &mut cpu,
                    &mut service,
                    &counters,
                );
                assert_eq!(frame.x[8], 220, "resumption preserves the owned clone");
                assert_eq!(
                    frame.x[..6],
                    [0x50f00, VA + 0x12000, 0, 0, 0, 0],
                    "not now writes no result over the clone's arguments"
                );
            }
            let route = loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters);
            if route == carrick_personality_linux::dispatch::CompletionRoute::Forward {
                assert_eq!(
                    counters.lifecycle_declines
                        [carrick_el1_abi::LifecycleDecline::ClonePoolEmpty as usize]
                        .load(Ordering::Acquire),
                    1,
                    "a declined clone must reach empty-pool admission rather than an earlier refusal"
                );
            }
            assert!(
                matches!(
                    route,
                    carrick_personality_linux::dispatch::CompletionRoute::Served
                        | carrick_personality_linux::dispatch::CompletionRoute::WithWork
                ),
                "child clone must complete through its native owner: {route:?}"
            );
            assert!(
                (frame.x[0] as i64) > 0,
                "child clone returned {}",
                frame.x[0] as i64
            );
            assert_eq!(
                page.live(),
                admitted + 2,
                "child leader and newborns are live"
            );
            tids.push(frame.x[0] as u32);
        }
        if case == ChildStockCase::FirstBirth {
            return;
        }
        if let ChildStockCase::CapacityMiss(_) = case {
            assert_eq!(
                page.entry_count(),
                carrick_el1_abi::THREAD_POOL_ENTRIES + carrick_el1_abi::THREAD_POOL_SEGMENT_ENTRIES,
                "the rerun linked exactly one segment"
            );
            assert!(
                tids.windows(2).all(|pair| pair[1] == pair[0] + 1),
                "a miss burns no thread id: {tids:?}"
            );
            return;
        }
        if let ChildStockCase::GroupExit(caller) = case {
            let worker_tid = tids[0];
            // The leader stays live while the scheduler switches the ring-born
            // worker in for its first syscall.
            for _ in 0..page.live() {
                let current = fixture.zone.slot(fixture.slot).current().unwrap();
                if fixture.zone.record(current).identity().tid != identity.tid {
                    break;
                }
                let mut handoff = None;
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff
                    )
                    .yield_queued(&mut frame)
                    .is_some()
                );
            }
            let worker = fixture.zone.slot(fixture.slot).current().unwrap();
            assert_eq!(
                fixture.zone.record(worker).identity().tid,
                u64::from(worker_tid)
            );
            frame.x[8] = 178;
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward,
                "the ring-born worker's first syscall is served in ring"
            );
            assert_eq!(frame.x[0], u64::from(worker_tid));
            assert_eq!(page.live(), 2, "leader and worker are both live");
            group_sibling = Some(fixture.zone.record_ref(worker));
            if caller == GroupExitCaller::Leader {
                let mut handoff = None;
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff
                    )
                    .yield_queued(&mut frame)
                    .is_some()
                );
                let leader = fixture.zone.slot(fixture.slot).current().unwrap();
                assert_eq!(fixture.zone.record(leader).identity().tid, identity.tid);
            }
            break;
        }
        if case == ChildStockCase::Claimed {
            use carrick_personality_linux::lifecycle::{ProcessNative, ThreadBirthAdmission};
            let caller = fixture
                .zone
                .record_ref(fixture.zone.slot(fixture.slot).current().unwrap());
            let claims =
                crate::native_process_runtime::thread_stock::claim_sibling_births(&owner, caller);
            assert_eq!(claims.len(), 1, "leader and six real workers remain live");
            frame.x[8] = 220;
            frame.x[..6].copy_from_slice(&[0x50f00, VA + 0x12000, 0, 0, 0, 0]);
            // SAFETY: this fixture owns the current execution record.
            let mut saved = unsafe { *fixture.zone.record(caller.id).ctx_mut() };
            crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
            {
                let mut entry = owner
                    .enter(
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot,
                        },
                        &fixture.task,
                        saved,
                        &mut service,
                    )
                    .unwrap();
                assert!(
                    matches!(
                        entry.prepare_thread_birth(),
                        ThreadBirthAdmission::Owned(
                            carrick_personality_linux::lifecycle::LifecycleOutcome::Transferred { .. }
                        )
                    ),
                    "a sibling's claim is Busy, never capacity EAGAIN"
                );
                assert!(entry.take_handoff_receipt().is_some());
                assert!(fixture.zone.slot(fixture.slot).current().is_none());
                for claim in claims {
                    page.unclaim(claim).unwrap();
                }
                // Exercise the actual publication callback, after returning the claims.
                entry.lifecycle_admission_settled().unwrap();
            }
            let mut handoff = None;
            {
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert_eq!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff,
                    )
                    .idle_entry(&mut frame, 0),
                    carrick_el1_abi::Action::Served
                );
            }
            // Give each already queued peer one real registration/scheduler
            // turn before selecting the notified caller. No clock or wait retry.
            for _ in 0..page.live() {
                if fixture.zone.slot(fixture.slot).current() == Some(caller.id) {
                    break;
                }
                frame.x[8] = 178;
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters);
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff,
                    )
                    .yield_queued(&mut frame)
                    .is_some()
                );
            }
            assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(caller.id));
            assert!(matches!(
                crate::aarch64_process::resume_production_with_service(
                    fixture.zone,
                    &fixture.task,
                    fixture.slot,
                    caller.id,
                    &mut service,
                ),
                crate::sched::ResumeAction::RetrySyscall
            ));
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward
            );
            assert!((frame.x[0] as i64) > 0);
            assert_eq!(page.live(), 8);
        }
        let mut pins = Vec::new();
        let mut transient_pins = Vec::new();
        for _ in 0..page.live() + 1 {
            if page.live() == 1 {
                break;
            }
            let current = fixture.zone.slot(fixture.slot).current().unwrap();
            if fixture.zone.record(current).identity().tid == identity.tid {
                let mut handoff = None;
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff
                    )
                    .yield_queued(&mut frame)
                    .is_some()
                );
                continue;
            }
            let record = fixture.zone.record_ref(current);
            // Register the scheduler-selected Born member through its real
            // process venue before retaining its signal publisher's snapshot.
            frame.x[8] = 178;
            loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters);
            if case == ChildStockCase::Pinned
                || (case == ChildStockCase::Exiting && page.live() > 2)
            {
                pins.push(
                    crate::native_process_runtime::thread_stock::retain_signal_snapshot(
                        &owner, record,
                    ),
                );
                transient_pins.push(
                    crate::native_process_runtime::thread_stock::retain_transient_control_pin(
                        &owner, record,
                    ),
                );
            }
            if case == ChildStockCase::Exiting && page.live() == 2 {
                let exiting = fixture.zone.record(current).identity();
                let fixture_address = fixture as *const Fixture as usize;
                let crossing_address = core::ptr::from_ref(&*crossing) as usize;
                super::super::lifecycle::install_raw_exit_before_commit_hook(
                    page,
                    Box::new(move || {
                        // SAFETY: the leaked fixture is used sequentially by this
                        // hook while the outer exit is paused after record release.
                        let fixture = unsafe { &*(fixture_address as *const Fixture) };
                        let crossing = unsafe { &*(crossing_address as *const TestStockCrossing) };
                        let control =
                            unsafe { &*(exiting.control_slot as *const ThreadControlSlot) };
                        let entry = control.entry().unwrap();
                        assert_eq!(
                            page.state(entry.index()),
                            Some((entry.generation(), carrick_el1_abi::EntryState::ExitingBorn)),
                            "the real sibling exit must be paused in ExitingBorn"
                        );
                        // The membership reservation has consumed the exiting
                        // sibling's live unit; its ABI admission is still in flight.
                        assert_eq!(page.live(), 1);
                        fixture.zone.clear_current(fixture.slot);
                        // A separate CPU-local execution snapshot keeps the
                        // paused exit's identity and boundary flags untouched.
                        let task: &'static CurrentTask = Box::leak(Box::new(CurrentTask::new()));
                        let mut cpu = crate::sched::FakeCpu::default();
                        let mut frame = carrick_el1_abi::TrapFrame::default();
                        let counters = carrick_el1_abi::Counters::new();
                        let mut handoff = None;
                        let mut zone = crate::dispatch::Zone {
                            tables: fixture.zone,
                            cpu: &mut cpu,
                            user: &crate::sched::HardwareUserWord,
                        };
                        assert_eq!(
                            crate::dispatch::native_scheduler(
                                &mut zone,
                                task,
                                &counters,
                                fixture.slot,
                                &mut handoff,
                            )
                            .idle_entry(&mut frame, 0),
                            carrick_el1_abi::Action::Served
                        );
                        let caller = fixture
                            .zone
                            .record_ref(fixture.zone.slot(fixture.slot).current().unwrap());
                        assert_eq!(fixture.zone.record(caller.id).identity().tid, identity.tid);
                        frame.x[8] = 220;
                        frame.x[..6].copy_from_slice(&[0x50f00, VA + 0x12000, 0, 0, 0, 0]);
                        let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
                        let mut service = Aarch64NativeProcessService::with_crossing(
                            task,
                            fixture.slot,
                            fixture.zone,
                            fixture.region.table(),
                            NonZeroU64::MIN,
                            crossing,
                        )
                        .with_words(words);
                        let owner = registry().for_record(fixture.zone, caller).unwrap();
                        assert!(matches!(
                            resume_selected(
                                &owner,
                                registry(),
                                BornInZoneSource {
                                    zone: fixture.zone,
                                    slot: fixture.slot
                                },
                                task,
                                caller.id,
                                &mut service,
                            ),
                            crate::native_process_runtime::NativeResume::NoPending
                        ));
                        assert_ne!(
                            loan_call_for_task(
                                fixture,
                                task,
                                &mut frame,
                                &mut cpu,
                                &mut service,
                                &counters
                            ),
                            carrick_personality_linux::dispatch::CompletionRoute::Forward
                        );
                        assert!(
                            fixture.zone.slot(fixture.slot).current().is_none(),
                            "clone must park on the exiting sibling, never return EAGAIN"
                        );
                        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
                    }),
                );
            }
            frame.x[8] = 93;
            frame.x[0] = 0;
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward
            );
            assert!(
                fixture.zone.live(record).is_none(),
                "raw exit must release the actual scheduler record"
            );
        }
        assert_eq!(page.live(), 1);
        assert_eq!(
            fixture.zone.slot(fixture.slot).current().map(|r| fixture
                .zone
                .record(r)
                .identity()
                .tid),
            Some(identity.tid)
        );
        if case == ChildStockCase::Exiting {
            let caller = fixture.zone.slot(fixture.slot).current().unwrap();
            assert_eq!(
                fixture.zone.record(caller).identity().tid,
                identity.tid,
                "ordinary sibling exit must notify the parked cloner"
            );
            assert!(matches!(
                crate::aarch64_process::resume_production_with_service(
                    fixture.zone,
                    &fixture.task,
                    fixture.slot,
                    caller,
                    &mut service,
                ),
                crate::sched::ResumeAction::RetrySyscall
            ));
            assert_eq!(frame.x[8], 220);
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward
            );
            assert!((frame.x[0] as i64) > 0, "resumed clone must succeed");
            assert_eq!(page.live(), 2);
            return;
        }
        if case == ChildStockCase::Pinned {
            assert_eq!(pins.len(), 7);
            assert_eq!(transient_pins.len(), 7);
            // Drop the signal projection first so only the release-less transient
            // pin remains on the 7th exited slot when the clone parks.
            drop(pins.pop());
            frame.x[8] = 220;
            frame.x[..6].copy_from_slice(&[0x50f00, VA + 0x12000, 0, 0, 0, 0]);
            let caller = fixture
                .zone
                .record_ref(fixture.zone.slot(fixture.slot).current().unwrap());
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward
            );
            assert!(
                fixture.zone.slot(fixture.slot).current().is_none(),
                "exited-but-pinned stock must park the clone, never return EAGAIN"
            );
            assert!(fixture.zone.live(caller).is_some());
            assert_eq!(page.live(), 1);
            let claims_pinned = crate::native_process_runtime::thread_stock::claim_counts(&owner);
            assert_eq!(
                claims_pinned.thread_claims, 10,
                "retain seven retired claims, the child leader, and both host/ring parent claims until pins return"
            );
            drop(transient_pins.pop());
            let mut handoff = None;
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            };
            assert_eq!(
                crate::dispatch::native_scheduler(
                    &mut zone,
                    &fixture.task,
                    &counters,
                    fixture.slot,
                    &mut handoff
                )
                .idle_entry(&mut frame, 0),
                carrick_el1_abi::Action::Served
            );
            assert!(matches!(
                crate::aarch64_process::resume_production_with_service(
                    fixture.zone,
                    &fixture.task,
                    fixture.slot,
                    caller.id,
                    &mut service,
                ),
                crate::sched::ResumeAction::RetrySyscall
            ));
            assert_eq!(
                frame.x[8], 220,
                "resumption preserves the owned clone syscall"
            );
            assert_eq!(frame.x[1], VA + 0x12000);
            assert_ne!(
                loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
                carrick_personality_linux::dispatch::CompletionRoute::Forward
            );
            assert!((frame.x[0] as i64) > 0);
            assert_eq!(page.live(), 2);
            drop(pins);
            drop(transient_pins);
            let mut handoff = None;
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            };
            assert!(
                crate::dispatch::native_scheduler(
                    &mut zone,
                    &fixture.task,
                    &counters,
                    fixture.slot,
                    &mut handoff
                )
                .yield_queued(&mut frame)
                .is_some()
            );
            frame.x[8] = 93;
            frame.x[0] = 0;
            loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters);
            assert_eq!(page.live(), 1);
        }
        let after = crate::native_process_runtime::thread_stock::claim_counts(&owner);
        assert_eq!(
            after, baseline_claims,
            "each round releases retired identities and restores standing stock"
        );
        assert_eq!(
            crossing.loans_requested.load(Ordering::Acquire),
            1,
            "thread admission must reuse the fork extent"
        );
    }
    // The synchronous test crossing authenticates terminal service against
    // the actual selected child's binding, as in the shared retirement tests.
    let current = fixture.zone.slot(fixture.slot).current().unwrap();
    let context = unsafe { fixture.zone.record(current).ctx_mut() }
        .address_context()
        .unwrap();
    let observed = unsafe {
        observed_entry_address(
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot,
            },
            &fixture.task,
            context.root.address().raw(),
            current,
        )
    }
    .unwrap();
    *crossing.child.lock().unwrap() = Some((
        crate::common_entry::execution_binding(&fixture.task),
        observed,
    ));
    let caller = fixture.zone.record_ref(current);
    let live_before = page.live();
    frame.x[8] = 94;
    frame.x[0] = 0;
    assert_ne!(
        loan_call(fixture, &mut frame, &mut cpu, &mut service, &counters),
        carrick_personality_linux::dispatch::CompletionRoute::Forward
    );
    if let ChildStockCase::GroupExit(_) = case {
        assert_eq!(
            fixture.zone.live(caller).map(|record| record.claim()),
            Some(carrick_sched_core::Claim::Parked { seq: 2 }),
            "the exit_group caller parks until the live sibling retires"
        );
        // Drive the vCPU like production: an idle entry that owes host work
        // leaves for the executor, which consumes the doorbell and re-enters;
        // every record the scheduler selects goes through the production
        // resume checkpoint. Nothing may return to EL0 after exit_group.
        let mut selections = 0;
        loop {
            let _ = fixture.task.linux.take_host_work_doorbell();
            if fixture.zone.slot(fixture.slot).queued() == 0 {
                break;
            }
            let mut handoff = None;
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            };
            let _ = crate::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut handoff,
            )
            .idle_entry(&mut frame, 0);
            let selected = fixture
                .zone
                .slot(fixture.slot)
                .current()
                .expect("an idle entry with a queued record selects it");
            selections += 1;
            assert!(selections <= 2, "each closing thread is selected once");
            assert!(
                matches!(
                    crate::aarch64_process::resume_production_with_service(
                        fixture.zone,
                        &fixture.task,
                        fixture.slot,
                        selected,
                        &mut service,
                    ),
                    crate::sched::ResumeAction::Left
                ),
                "a closing thread's selection retires it instead of returning to EL0"
            );
            assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
        }
        assert_eq!(selections, 2, "the sibling and then the caller retire");
        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
        assert!(group_sibling.is_some_and(|sibling| fixture.zone.live(sibling).is_none()));
        assert_eq!(live_before, 2);
        assert!(
            fixture.zone.live(caller).is_none(),
            "exit_group releases the calling thread's record"
        );
        assert_eq!(page.live(), 0, "exit_group ends the live sibling too");
    }
    assert_eq!(
        crate::native_process_runtime::thread_stock::claim_counts(&owner).thread_claims,
        2,
        "only the live parent's host and ring thread claims remain"
    );
    let physical = crossing.physical.as_ref().unwrap().lock().unwrap();
    assert_eq!(
        physical.owner.lifecycle_stock().len(),
        1,
        "return the child's reusable lifecycle extent"
    );
    // The parent is still live and retains its own table grants. The
    // child's exact root must return; shutdown also checks zero live child
    // custody, no quarantine and no retained physical inventory pin.
    assert!(physical.owner.table_stock().contains(&observed.root));
    physical.shutdown();
}

#[cfg(not(target_os = "macos"))]
struct LoanLifecycle;
#[cfg(not(target_os = "macos"))]
impl crate::thread_setup::LifecycleVenue for LoanLifecycle {
    fn thread<'a>(
        &'a self,
        task: &'a CurrentTask,
    ) -> Option<carrick_personality_linux::thread::LifecycleThread<'a>> {
        let (page, slot) = task.lifecycle_refs()?;
        Some(carrick_personality_linux::thread::LifecycleThread { page, slot })
    }
    fn born_slot(
        &self,
        page: &ThreadLifecyclePage,
        entry: carrick_el1_abi::EntryRef,
    ) -> Option<&ThreadControlSlot> {
        let address = page.control_address(entry)?;
        // SAFETY: only this fixture's retained fork loan publishes controls.
        Some(unsafe { &*(address as *const ThreadControlSlot) })
    }
}

#[cfg(not(target_os = "macos"))]
struct FixtureAnonymousVenue<'a, 'words> {
    call: &'a mut carrick_el1::memory::AnonymousCall,
    fixture: &'static Fixture,
    counters: &'a carrick_el1_abi::Counters,
    editor: &'a mut FixtureMapping<'words>,
    origin: carrick_core_abi::service::ServiceOrigin,
}

#[cfg(not(target_os = "macos"))]
impl carrick_personality_linux::pending_anonymous::PendingAnonymousVenue
    for FixtureAnonymousVenue<'_, '_>
{
    fn original_argument0(&self) -> u64 {
        use carrick_el1::memory::AnonymousCallView;
        self.call.arguments()[0]
    }

    fn task_state(&self) -> Option<&carrick_personality_linux::abi::entry::LinuxTaskState> {
        Some(&self.fixture.task.linux)
    }

    fn delegated(&mut self) -> carrick_personality_linux::pending_anonymous::DelegatedStep {
        use carrick_el1::memory::{AnonymousCallView, DelegatedAnonymous};
        use carrick_personality_linux::{
            abi::entry::SyscallResult, pending_anonymous::DelegatedStep,
        };
        match carrick_el1::memory::serve_delegated_mapping(
            self.call,
            self.counters,
            &self.fixture.task,
            crate::sched::object_wait::space_access(self.fixture.zone, self.fixture.slot),
            self.fixture.region.table(),
            self.editor,
            carrick_el1::memory::NativeMapping {
                file: None,
                file_object: None,
                origin: self.origin,
            },
        ) {
            DelegatedAnonymous::Served => {
                DelegatedStep::Served(SyscallResult::new(self.call.result().0 as i64))
            }
            DelegatedAnonymous::Forward => DelegatedStep::Forward,
            other => panic!("unexpected delegated mmap outcome: {other:?}"),
        }
    }

    fn park_prepared(&mut self) -> Option<carrick_personality_linux::dispatch::FamilyCompletion> {
        None
    }

    fn permission(&mut self) -> carrick_personality_linux::pending_anonymous::PermissionStep {
        panic!("legacy permission")
    }

    fn retirement(&mut self) -> carrick_personality_linux::pending_anonymous::RetirementStep {
        panic!("legacy retirement")
    }

    fn install_result(&mut self, _: carrick_personality_linux::abi::entry::SyscallResult) {}
}

#[cfg(not(target_os = "macos"))]
fn loan_call(
    fixture: &'static Fixture,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
    service: &mut Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
    counters: &carrick_el1_abi::Counters,
) -> carrick_personality_linux::dispatch::CompletionRoute {
    loan_call_for_task(fixture, &fixture.task, frame, cpu, service, counters)
}

#[cfg(not(target_os = "macos"))]
fn loan_call_for_task(
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
    service: &mut Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
    counters: &carrick_el1_abi::Counters,
) -> carrick_personality_linux::dispatch::CompletionRoute {
    loan_call_with_anonymous(fixture, task, frame, cpu, service, counters, None)
}

#[cfg(not(target_os = "macos"))]
fn loan_call_with_anonymous(
    fixture: &'static Fixture,
    task: &'static CurrentTask,
    frame: &mut carrick_el1_abi::TrapFrame,
    cpu: &mut crate::sched::FakeCpu,
    service: &mut Aarch64NativeProcessService<'static, &'static TestStockCrossing>,
    counters: &carrick_el1_abi::Counters,
    editor: Option<&mut FixtureMapping<'_>>,
) -> carrick_personality_linux::dispatch::CompletionRoute {
    let current = fixture.zone.slot(fixture.slot).current().unwrap();
    let identity = fixture.zone.record(current).identity();
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let child_root = access
        .grant(access.find(identity.mm).unwrap(), identity.mm)
        .unwrap()
        .ttbr0;
    // A native newborn must carry its own MM and service birth before its
    // first guest instruction; a reused record may contain another MM.
    let selected_address = unsafe { fixture.zone.record(current).ctx_mut() }
        .address_context()
        .expect("newborn address context");
    assert_eq!(selected_address.mm.raw().get(), identity.mm);
    assert_eq!(
        selected_address.root.address().raw(),
        child_root & AARCH64_ROOT_ADDRESS_MASK
    );
    assert_eq!(
        control.zone_record(),
        Some(fixture.zone.record_ref(current))
    );
    assert!(
        control
            .service
            .bound_mm(
                fixture.zone.record_ref(current),
                carrick_el1_abi::EntryThreadGeneration::from_raw(identity.serial)
            )
            .is_ok()
    );
    let mut saved = Box::new(Aarch64ParkedContext::ZERO);
    crate::sched::ThreadCpu::save(cpu, frame, &mut saved);
    let cache = carrick_el1_abi::InotifyNameCache::new();
    with_admitted_process(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        task,
        Aarch64EntryContext::saved(&saved),
        child_root,
        page,
        control,
        service,
        |process| {
            use carrick_core_abi::service::ServiceOrigin;
            use carrick_personality_linux::pending_anonymous::PendingAnonymousVenue;
            let mut invocation = carrick_el1::memory::AnonymousCall::new(
                carrick_core::CallOrdinal::from_raw(frame.x[8]),
                frame.x[..6].try_into().unwrap(),
                0,
                fixture.slot,
                UserVa::new(frame.elr),
            );
            let origin = if process.is_root_process() {
                ServiceOrigin::Initial
            } else {
                ServiceOrigin::Descendant
            };
            let mut venue = editor.map(|editor| FixtureAnonymousVenue {
                call: &mut invocation,
                fixture,
                counters,
                editor,
                origin,
            });
            let route = {
                let completed = crate::dispatch::dispatch_syscall_with_native(
                    frame,
                    counters,
                    core::slice::from_ref(task),
                    &[],
                    &[],
                    &[],
                    &[],
                    &cache,
                    Some(crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu: &mut *cpu,
                        user: &crate::sched::HardwareUserWord,
                    }),
                    None,
                    Some(&LoanLifecycle),
                    Some(&mut *process),
                    Some(BornInZoneSource {
                        zone: fixture.zone,
                        slot: fixture.slot,
                    }),
                    venue
                        .as_mut()
                        .map(|venue| venue as &mut dyn PendingAnonymousVenue),
                    |_| core::ptr::null_mut(),
                );
                // The entry runs the switch a park owed it (#3093).
                crate::dispatch::run_owed_entry_route(
                    frame,
                    counters,
                    core::slice::from_ref(task),
                    crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu,
                        user: &crate::sched::HardwareUserWord,
                    },
                    completed,
                )
            };
            assert!(
                process.take_run_failure().is_none(),
                "native lifecycle invariant failed"
            );
            route
        },
    )
    .unwrap()
}

#[test]
fn native_child_empty_supply_resumes_cow_without_changing_parent() {
    composed_native_supply(false, None, false, SupplyEnd::Resume);
}

#[test]
fn native_fault_reply_stale_owner_window_retries_instruction() {
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, TableGrants,
    };

    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    let mut service = fixture.process_service();
    let slot = carrick_el1_abi::PortalGrantSlot::new();
    let window = carrick_el1_abi::PortalGrantWindow {
        operation: carrick_el1_abi::PortalOperation {
            carrier: NonZeroU64::new(2).unwrap(),
            mm: ReservationMm::new(1).unwrap(),
            incarnation: NonZeroU64::MIN,
            sequence: NonZeroU64::MIN,
        },
        mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
        range: carrick_el1_abi::ReservationRange::new(VA, VA + 4096).unwrap(),
        protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
        fault_page: VA,
        host_backing: None,
        fork_sequence: None,
    };
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        root: carrick_mmu_core::aarch64::SubstrateGpa(0x10000),
        op: DescriptorOp::Retire(PageSpan::new(VA, 4096)),
        tables: TableGrants::NONE,
    };
    assert!(slot.submit(window, &txn));

    // A supplied reply authenticates its old operation, not the current
    // instruction. A replaced owner must retry the fault under the current
    // mapping instead of turning the stale reply into SIGSEGV.
    assert_eq!(
        NativeProcessService::apply_fault_reply(
            &mut service,
            &slot,
            crate::native_process_runtime::FaultReplyDisposition::Apply
        ),
        Ok(())
    );
}

#[test]
fn native_backing_reply_observes_a_competing_valid_publication() {
    composed_native_supply(true, None, false, SupplyEnd::Resume);
}
#[test]
fn native_child_backing_selection_excludes_inherited_live_neighbor() {
    composed_native_supply(false, Some(1), false, SupplyEnd::Resume);
}
#[test]
fn native_child_backing_selection_excludes_inherited_live_suffix() {
    composed_native_supply(false, Some(0), false, SupplyEnd::Resume);
}
#[test]
fn native_child_fixed_over_cow_preserves_parent_bytes_and_retires() {
    composed_native_supply(false, None, true, SupplyEnd::Resume);
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SupplyEnd {
    Resume,
    Cancel,
    FailTables,
    EarlyApplyError,
    ReparkAllocationFailure,
}

#[test]
fn native_backing_cancel_after_delivery_restores_private_supply() {
    composed_native_supply(false, None, false, SupplyEnd::Cancel);
}

#[test]
fn native_backing_early_apply_error_settles_the_reply_before_returning() {
    composed_native_supply(false, None, false, SupplyEnd::EarlyApplyError);
}

#[test]
fn native_backing_table_failure_retains_applied_receipt_without_ack() {
    composed_native_supply(false, None, false, SupplyEnd::FailTables);
}

#[test]
fn native_backing_repark_retains_custody_when_allocation_fails() {
    composed_native_supply(false, None, false, SupplyEnd::ReparkAllocationFailure);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreparedScenario {
    None,
    UntouchedGrant,
    /// Untouched grant, then a child write and a parent write while both
    /// processes stay live.
    UntouchedGrantWrites,
    /// As [`Self::UntouchedGrantWrites`], with the child's first write
    /// faulting while a fork of the child is published and pending.
    UntouchedGrantWritesBesidePendingFork,
    ProtNoneAcrossFork,
    /// PROT_NONE across fork, then child `mprotect(RW)` and a child write.
    ProtNoneAcrossForkWritable,
    ResidentTranslationRetry,
    CompetingValidPreparedReply,
}

/// The first publication of an inherited prepared leaf is the fork COW
/// encoding (`arm_private_cow`): VALID, EL0 read-only, bit 55 armed, bit 57
/// the leaf's Linux write intent, and the invalid-only deferred marker
/// (bit 59) consumed. Output, ceilings and every other attribute survive.
fn assert_inherited_publication_cow_armed(before: u64, published: u64, writable: bool) {
    const VALID: u64 = 1;
    const AP: u64 = 3 << 6;
    const COW: u64 = 1 << 55;
    const MAY_WRITE: u64 = 1 << 57;
    const DEFERRED: u64 = 1 << 59;
    assert_eq!(published & VALID, VALID, "published leaf {published:#x}");
    assert_eq!(
        published & AP,
        AP,
        "inherited publication must be EL0 read-only: {published:#x}"
    );
    assert_ne!(
        published & COW,
        0,
        "inherited publication must arm fork COW: before={before:#x} published={published:#x}"
    );
    assert_eq!(published & DEFERRED, 0, "marker cleared before VALID");
    assert_eq!(published & MAY_WRITE != 0, writable, "Linux write intent");
    let kept = !(VALID | AP | COW | MAY_WRITE | DEFERRED);
    assert_eq!(published & kept, before & kept, "output and tags survive");
}

#[test]
fn native_inherited_prepared_writes_stay_private_to_each_live_process() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::UntouchedGrantWrites,
    );
}

/// #2923: a copy-on-write whose replacement grant is already ready in the
/// pool needs no selection, the step a pending fork refuses. A fork
/// published meanwhile still owns the faulting MM's leaves until its
/// commit, so the fault's editor admission waits on the publication's
/// release, and the leaf the fork selected is not repointed under it.
#[test]
fn native_cow_with_a_ready_grant_waits_out_a_pending_fork_publication() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::UntouchedGrantWritesBesidePendingFork,
    );
}

#[test]
fn native_child_mprotect_rw_after_prot_none_fork_cannot_write_parent_frame() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::ProtNoneAcrossForkWritable,
    );
}

fn composed_native_supply(
    competing_publication: bool,
    absent_page: Option<usize>,
    replace_cow: bool,
    end: SupplyEnd,
) {
    composed_native_supply_with_prepared(
        competing_publication,
        absent_page,
        replace_cow,
        end,
        PreparedScenario::None,
    );
}

#[test]
fn native_child_first_touch_of_inherited_prepared_leaf_makes_progress() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::UntouchedGrant,
    );
}

#[test]
fn native_child_prot_none_across_fork_preserves_parent_bytes() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::ProtNoneAcrossFork,
    );
}

#[test]
fn native_child_translation_retry_requires_an_already_valid_leaf() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::ResidentTranslationRetry,
    );
}

#[test]
fn native_prepared_reply_retries_after_competing_valid_publication() {
    composed_native_supply_with_prepared(
        false,
        None,
        false,
        SupplyEnd::Resume,
        PreparedScenario::CompetingValidPreparedReply,
    );
}

fn composed_native_supply_with_prepared(
    competing_publication: bool,
    absent_page: Option<usize>,
    replace_cow: bool,
    end: SupplyEnd,
    prepared: PreparedScenario,
) {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    // Keep descriptor grants disjoint from the original 32-page fork arena.
    // No live-word venue or raw table pointer has been formed yet.
    let mut table_words = core::mem::take(&mut fixture.tables.words).into_vec();
    table_words.extend((0..32 * 512).map(|_| core::sync::atomic::AtomicU64::new(0)));
    fixture.tables.words = table_words.into_boxed_slice();
    match prepared {
        PreparedScenario::None | PreparedScenario::ResidentTranslationRetry => {}
        PreparedScenario::UntouchedGrant
        | PreparedScenario::UntouchedGrantWrites
        | PreparedScenario::UntouchedGrantWritesBesidePendingFork
        | PreparedScenario::CompetingValidPreparedReply => {
            // Untouched private anonymous stock has an output but is invalid.
            // Keep the non-identity IPA and Linux RW intent from the parent leaf.
            let descriptor = fixture.tables.words[1536].load(Ordering::Relaxed);
            fixture.tables.words[1536]
                .store((descriptor & !1) | (1 << 56) | (1 << 57), Ordering::Relaxed);
            assert!(
                carrick_mmu_core::aarch64::terminal_descriptor_is_prepared_private(
                    fixture.tables.words[1536].load(Ordering::Relaxed)
                )
            );
        }
        PreparedScenario::ProtNoneAcrossFork | PreparedScenario::ProtNoneAcrossForkWritable => {
            crate::mm_portal::test_support::change_policy(
                fixture.region,
                crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
                ReservationMm::new(1).unwrap(),
                &fixture.tables,
                Some(carrick_el1_abi::ReservationProtection::NONE),
            );
            assert!(
                carrick_mmu_core::aarch64::terminal_descriptor_is_prepared_private(
                    fixture.tables.words[1536].load(Ordering::Relaxed)
                )
            );
        }
    }
    if let Some(absent_page) = absent_page {
        // Parent's two-page reservation has only one page resident.
        // Actual native fork must carry that descriptor into the child even
        // though the child's lazy-grant residency table has no corresponding row.
        fixture.tables.words[1536 + absent_page].store(0, Ordering::Relaxed);
    }
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let window = carrick_el1_abi::EL1_COW_COPY_BASE;
    let indices = carrick_mmu_core::aarch64::indices(window);
    let set = |address: u64, value| {
        fixture.tables.words[((address - 0x10000) / 8) as usize].store(value, Ordering::Relaxed)
    };
    set(0x11000 + indices[1] as u64 * 8, 0x14000 | 3);
    set(0x14000 + indices[2] as u64 * 8, 0x15000 | 3);
    for page in 0..2 {
        let alias = window + page * 4096;
        set(
            0x15000 + carrick_mmu_core::aarch64::indices(alias)[3] as u64 * 8,
            alias,
        );
    }
    let words = Box::leak(Box::new(fixture.tables.live(&fixture.maintenance)));
    let pages: Vec<_> = (0..16).map(|index| 0x20000 + index * 4096).collect();
    let pool: &'static carrick_el1_abi::CowGrantPool =
        Box::leak(Box::new(carrick_el1_abi::CowGrantPool::new()));
    let residency: &'static carrick_el1_abi::FrameGrantResidencyTable =
        Box::leak(carrick_el1::cow::test_support::residency_table());
    let mut crossing = TestStockCrossing::new(&pages);
    let mut stock = super::native_retirement_tests::PhysicalStock::new(&fixture.tables);
    stock.bind_lane(
        &fixture.task,
        fixture.zone,
        carrick_guest_arch::CpuId::new(0),
        fixture.address.root,
    );
    stock.pool = Some(pool);
    stock.residency = Some(residency);
    crossing.physical = Some(std::sync::Mutex::new(stock));
    *crossing.zone.lock().unwrap() = Some(fixture.zone);
    let crossing = Box::leak(Box::new(crossing));
    let mut service = Aarch64NativeProcessService::with_crossing(
        &fixture.task,
        fixture.slot,
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        &*crossing,
    )
    .with_words(words)
    .with_fault_residency(residency);
    let mut frame = carrick_el1_abi::TrapFrame::default();
    let mut cpu = crate::sched::FakeCpu::default();
    frame.x[8] = 220;
    frame.x[0] = 17;
    arm_call_with_cpu(fixture, fixture.control, &mut service, &mut frame, &mut cpu).unwrap();
    assert!((frame.x[0] as i64) > 0);
    fixture.zone.publish_slot(
        fixture.slot,
        0,
        None,
        0,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.task.mm.key.store(0, Ordering::Release);
    let counters = carrick_el1_abi::Counters::new();
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    let child = fixture.zone.slot(fixture.slot).current().unwrap();
    let identity = fixture.zone.record(child).identity();
    if let Some(physical) = &crossing.physical {
        // SAFETY: the synchronous fixture exclusively owns the selected record.
        let context = unsafe { fixture.zone.record(child).ctx_mut() }
            .address_context()
            .unwrap();
        physical
            .lock()
            .unwrap()
            .observe_root(u64::from(fixture.slot.raw()), context.root);
    }
    let owner = registry()
        .for_record(fixture.zone, fixture.zone.record_ref(child))
        .unwrap();
    assert!(matches!(
        resume_selected(
            &owner,
            registry(),
            BornInZoneSource {
                zone: fixture.zone,
                slot: fixture.slot
            },
            &fixture.task,
            child,
            &mut service
        ),
        super::super::native_process_runtime::NativeResume::NoPending
    ));
    let memory = FaultMemory {
        pages: RefCell::new(
            (0..2)
                .map(|i| (IPA + i * 4096, vec![17 + i as u8; 4096]))
                .collect(),
        ),
        copies: Cell::new(0),
    };
    assert_eq!(pool.ready(identity.mm).count(), 0);
    let mut resolver = FaultResolver {
        tables: &fixture.tables,
        memory: &memory,
        pool,
        residency,
    };
    let portal = fixture.region.portal_slots();
    crate::aarch64_process::test_fault_lane::set(Some(portal));
    assert!(portal.bind_carrier(NonZeroU64::MIN));
    // The same immutable birth handle used by the hardware fault entry.
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let handle = control
        .service
        .bound_mm(
            fixture.zone.record_ref(child),
            carrick_el1_abi::EntryThreadGeneration::from_raw(identity.serial),
        )
        .unwrap();
    let mailbox = carrick_el1_abi::FrameGrantMailbox::new();
    let supply = OwnerFaultSupply::new(portal).with_handle(handle);
    let publish_inherited = |window: carrick_el1_abi::PortalGrantWindow, root: u64| {
        let reply = Box::new(carrick_el1_abi::PortalGrantSlot::new());
        let root = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            root & AARCH64_ROOT_ADDRESS_MASK,
        ))
        .unwrap();
        let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
        let txn = stock
            .owner
            .stage_native_prepared_reply(
                &mut carrick_hal::fork_stock::NoTableLedger,
                handle,
                root,
                &reply,
                window,
            )
            .unwrap()
            .expect("actual native fork must retain the inherited physical frame");
        assert!(matches!(
            txn.op,
            carrick_mmu_core::aarch64::descriptor_txn::DescriptorOp::Publish { .. }
        ));
        assert!(
            txn.tables.as_slice().is_empty(),
            "existing backing links no tables"
        );
        assert!(
            stock
                .owner
                .child_physical_mut(handle.mm(), root)
                .unwrap()
                .supplied
                .as_mut()
                .unwrap()
                .offer_backing_reply(&reply, &txn)
        );
        reply
    };
    // The live parent keeps the fixture's original root and MM.
    const PARENT_ROOT: u64 = 0x10000;
    const PARENT_MM: u64 = 1;
    // Hardware model of one EL0 store: a leaf that permits the write stores
    // through its output frame; any other leaf faults before storing.
    let store_through = |root: u64, offset: usize, byte: u8| {
        let current = leaf(words, root, VA);
        carrick_mmu_core::aarch64::terminal_descriptor_permits_el0(
            current,
            carrick_mmu_core::aarch64::LeafAccess::Write,
        ) && {
            memory
                .pages
                .borrow_mut()
                .get_mut(&(current & AARCH64_ROOT_ADDRESS_MASK))
                .unwrap()[offset] = byte;
            true
        }
    };
    let observed = |root: u64, offset: usize| {
        memory.pages.borrow()[&(leaf(words, root, VA) & AARCH64_ROOT_ADDRESS_MASK)][offset]
    };
    let cow_backing = |id: u64| carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
        frame_id: NonZeroU64::new(id).unwrap(),
        mapping_id: NonZeroU64::new(id).unwrap(),
        owner_generation: NonZeroU64::MIN,
        inventory_revision: NonZeroU64::MIN,
    };
    // Child store: a refused store re-enters through the production fault
    // entry, whose EL1 COW path copies the compound at write time.
    let child_store = |frame: &mut carrick_el1_abi::TrapFrame,
                       resolver: &mut FaultResolver<'_>,
                       root: u64,
                       offset: usize,
                       byte: u8| {
        if store_through(root, offset, byte) {
            return;
        }
        if pool.ready(identity.mm).count() == 0 {
            pool.publish(identity.mm, 0xa000_0000, cow_backing(21))
                .unwrap();
        }
        frame.esr = 0x9200004f;
        frame.far = VA + offset as u64;
        let cow = OwnerFaultSupply::new(portal).with_handle(handle);
        assert_eq!(
            carrick_el1::fault::dispatch_fault_with_prepared(
                frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
                crate::cow_resolver::native_fault_supply(
                    true,
                    carrick_el1::fault::GrantMailboxes::own(&mailbox),
                    &cow,
                ),
                Some(carrick_el1::fault::PreparedFaultPath {
                    residency,
                    resolver: &mut carrick_el1::fault::NoopPreparedResolver,
                    roots: Some(fixture.region.table()),
                    file_slots: Some(portal),
                }),
                resolver,
            ),
            carrick_el1_abi::Action::Served,
            "the child's write fault must resolve through the EL1 COW copy"
        );
        assert!(
            store_through(root, offset, byte),
            "COW leaves the child's own copy writable"
        );
    };
    // Parent store: the parent is live but not the scheduled task, so its
    // refused store drives the same production COW resolver directly.
    let parent_store = |resolver: &mut FaultResolver<'_>, offset: usize, byte: u8| {
        if store_through(PARENT_ROOT, offset, byte) {
            return;
        }
        if pool.ready(PARENT_MM).count() == 0 {
            pool.publish(PARENT_MM, 0xa000_4000, cow_backing(22))
                .unwrap();
        }
        assert_eq!(
            resolver.resolve_cow_outcome(PARENT_ROOT, PARENT_MM, VA + offset as u64),
            CowResolution::Resolved,
            "the parent's write fault must resolve through the EL1 COW copy"
        );
        assert!(
            store_through(PARENT_ROOT, offset, byte),
            "COW leaves the parent's own copy writable"
        );
    };
    match prepared {
        PreparedScenario::None => {}
        PreparedScenario::UntouchedGrant
        | PreparedScenario::UntouchedGrantWrites
        | PreparedScenario::UntouchedGrantWritesBesidePendingFork
        | PreparedScenario::ResidentTranslationRetry
        | PreparedScenario::CompetingValidPreparedReply => {
            frame.esr = 0x92000006;
            frame.far = VA;
            let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
            assert!(residency.lookup(identity.mm, VA).is_none());
            if prepared == PreparedScenario::UntouchedGrant {
                let index = access.find(identity.mm).unwrap();
                let held = access
                    .try_begin_edit(
                        index,
                        identity.mm,
                        carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                    )
                    .unwrap();
                let busy = OwnerFaultSupply::new(portal).with_handle(handle);
                assert_eq!(
                    carrick_el1::fault::dispatch_fault_with_prepared(
                        &mut frame,
                        &counters,
                        core::slice::from_ref(&fixture.task),
                        access,
                        crate::cow_resolver::native_fault_supply(
                            true,
                            carrick_el1::fault::GrantMailboxes::own(&mailbox),
                            &busy
                        ),
                        Some(carrick_el1::fault::PreparedFaultPath {
                            residency,
                            resolver: &mut SelectionWords(words),
                            roots: Some(fixture.region.table()),
                            file_slots: Some(portal),
                        }),
                        &mut resolver,
                    ),
                    carrick_el1_abi::Action::Forward
                );
                let OwnerFaultSupplyOutcome::Wait(wait) = busy.outcome() else {
                    panic!("Busy must retain an owner wait");
                };
                assert_eq!(wait.handle(), handle);
                assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Editor);
                drop(held);
                // A lane whose host does not read state 5 (x86 CPL0) keeps
                // re-entering without supply instead of selecting it.
                let x86_lane = OwnerFaultSupply::new(portal).with_handle(handle);
                assert_eq!(
                    carrick_el1::fault::dispatch_fault_with_prepared(
                        &mut frame,
                        &counters,
                        core::slice::from_ref(&fixture.task),
                        access,
                        crate::cow_resolver::native_fault_supply(
                            true,
                            carrick_el1::fault::GrantMailboxes::own(&mailbox),
                            &x86_lane
                        ),
                        Some(carrick_el1::fault::PreparedFaultPath {
                            residency,
                            resolver: &mut NoInheritedSupply(SelectionWords(words)),
                            roots: Some(fixture.region.table()),
                            file_slots: Some(portal),
                        }),
                        &mut resolver,
                    ),
                    carrick_el1_abi::Action::Served
                );
                assert!(
                    portal
                        .grant(0)
                        .unwrap()
                        .pending_prepared_fault_selection(identity.mm, VA)
                        .is_none()
                );
                assert!(!portal.grant(0).unwrap().has_outstanding_for(identity.mm));
            }
            let action = carrick_el1::fault::dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                access,
                crate::cow_resolver::native_fault_supply(
                    true,
                    carrick_el1::fault::GrantMailboxes::own(&mailbox),
                    &supply,
                ),
                Some(carrick_el1::fault::PreparedFaultPath {
                    residency,
                    resolver: &mut SelectionWords(words),
                    roots: Some(fixture.region.table()),
                    file_slots: Some(portal),
                }),
                &mut resolver,
            );
            let root = access
                .grant(access.find(identity.mm).unwrap(), identity.mm)
                .unwrap()
                .ttbr0;
            assert!(
                action == carrick_el1_abi::Action::Forward
                    && supply.outcome() == OwnerFaultSupplyOutcome::Selected
                    || leaf(words, root, VA) & 1 != 0,
                "first-touch must publish a usable translation or request backing, not retry the same invalid leaf: action={action:?} supply={:?} leaf={:#x}",
                supply.outcome(),
                leaf(words, root, VA),
            );
            if prepared == PreparedScenario::ResidentTranslationRetry {
                assert_eq!(action, carrick_el1_abi::Action::Served);
                assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Unavailable);
                return;
            }
            let (_, selected) = portal
                .grant(0)
                .unwrap()
                .pending_prepared_fault_selection(identity.mm, VA)
                .unwrap();
            let before = leaf(words, root, VA);
            let reply = publish_inherited(selected, root);
            let mut competing = None;
            if prepared == PreparedScenario::CompetingValidPreparedReply {
                use carrick_mmu_core::aarch64::descriptor_txn::{
                    AliasAccess, BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal,
                    PageSpan, TableGrants, execute_descriptor_op,
                };
                // A second publisher installs an already-retained neighboring
                // frame through the shipping descriptor executor while this
                // reply still retains the original expected output.
                let _editor = access
                    .try_begin_edit(
                        access.find(identity.mm).unwrap(),
                        identity.mm,
                        carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                    )
                    .unwrap();
                assert!(matches!(
                    execute_descriptor_op(
                        words,
                        carrick_mmu_core::aarch64::SubstrateGpa(root & AARCH64_ROOT_ADDRESS_MASK),
                        DescriptorOp::MapAlias {
                            access: AliasAccess::User {
                                writable: false,
                                executable: false
                            },
                            span: PageSpan::new(VA, 4096),
                            target_ipa: carrick_mmu_core::aarch64::SubstrateGpa(IPA + 4096),
                            backing: BackingIdentity {
                                frame_id: NonZeroU64::MIN,
                                mapping_id: NonZeroU64::MIN,
                                owner_generation: NonZeroU64::MIN,
                                inventory_revision: NonZeroU64::MIN,
                            },
                        },
                        &TableGrants::NONE,
                        &mut InlineJournal::new(),
                    ),
                    DescriptorOutcome::Applied(_)
                ));
                competing = Some(leaf(words, root, VA));
            }
            NativeProcessService::apply_fault_reply(
                &mut service,
                &reply,
                crate::native_process_runtime::FaultReplyDisposition::Apply,
            )
            .unwrap();
            if let Some(competing) = competing {
                assert_eq!(
                    leaf(words, root, VA),
                    competing,
                    "late reply must preserve the competing translation"
                );
                assert_eq!(memory.pages.borrow()[&IPA], vec![17; 4096]);
                return;
            }
            let published = leaf(words, root, VA);
            assert_eq!(
                memory.pages.borrow()[&(published & AARCH64_ROOT_ADDRESS_MASK)],
                vec![17; 4096]
            );
            assert_eq!(memory.pages.borrow()[&IPA], vec![17; 4096]);
            assert_eq!(
                memory.copies.get(),
                0,
                "publication allocates and copies no backing"
            );
            if matches!(
                prepared,
                PreparedScenario::UntouchedGrantWrites
                    | PreparedScenario::UntouchedGrantWritesBesidePendingFork
            ) {
                if prepared == PreparedScenario::UntouchedGrantWritesBesidePendingFork {
                    // A fork of the child is published and pending when
                    // the child's write faults with its grant ready.
                    let access =
                        crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
                    let index = access.find(identity.mm).unwrap();
                    let request = {
                        let mut reservations = fixture
                            .region
                            .table()
                            .lock_in(access, index.index(), handle.mm(), 7)
                            .unwrap();
                        let request = carrick_el1_abi::PortalForkRequest {
                            operation: carrick_el1_abi::PortalOperation {
                                carrier: portal.carrier().unwrap(),
                                mm: handle.mm(),
                                incarnation: NonZeroU64::new(reservations.incarnation().raw())
                                    .unwrap(),
                                sequence: reservations.next_transfer_sequence().unwrap(),
                            },
                            parent_generation: reservations.generation(),
                            child_mm: ReservationMm::new(handle.mm().raw() + 1).unwrap(),
                            child_tables: carrick_el1_abi::PortalForkTableArena::new(
                                0x800000, 0x200000,
                            )
                            .unwrap(),
                            parent_tables: carrick_el1_abi::PortalForkTableArena::new(
                                0xa00000, 0x200000,
                            )
                            .unwrap(),
                            kernel_control_ipa: 0xc00000,
                        };
                        reservations.begin_fork_publication(request).unwrap();
                        request
                    };
                    if pool.ready(identity.mm).count() == 0 {
                        pool.publish(identity.mm, 0xa000_0000, cow_backing(21))
                            .unwrap();
                    }
                    let before = leaf(words, root, VA);
                    let copies = memory.copies.get();
                    frame.esr = 0x9200004f;
                    frame.far = VA + 13;
                    let pending = OwnerFaultSupply::new(portal).with_handle(handle);
                    assert_eq!(
                        carrick_el1::fault::dispatch_fault_with_prepared(
                            &mut frame,
                            &counters,
                            core::slice::from_ref(&fixture.task),
                            access,
                            crate::cow_resolver::native_fault_supply(
                                true,
                                carrick_el1::fault::GrantMailboxes::own(&mailbox),
                                &pending,
                            ),
                            Some(carrick_el1::fault::PreparedFaultPath {
                                residency,
                                resolver: &mut carrick_el1::fault::NoopPreparedResolver,
                                roots: Some(fixture.region.table()),
                                file_slots: Some(portal),
                            }),
                            &mut resolver,
                        ),
                        carrick_el1_abi::Action::Forward,
                        "a COW must not resolve while a fork of its MM is pending"
                    );
                    let OwnerFaultSupplyOutcome::Wait(wait) = pending.outcome() else {
                        panic!(
                            "the COW beside a pending fork lost its wait: {:?}",
                            pending.outcome()
                        );
                    };
                    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::PendingEdit);
                    assert_eq!(wait.handle(), handle);
                    assert_eq!(
                        leaf(words, root, VA),
                        before,
                        "the pending fork's leaf was edited"
                    );
                    assert_eq!(memory.copies.get(), copies, "no copy under the fork");
                    assert_eq!(
                        pool.ready(identity.mm).count(),
                        1,
                        "the ready grant stays in the pool for the rerun"
                    );
                    let mut reservations = fixture
                        .region
                        .table()
                        .lock_in(access, index.index(), handle.mm(), 7)
                        .unwrap();
                    reservations
                        .finish_fork_publication(request.operation)
                        .unwrap();
                    reservations.clear_fork_origin();
                }
                // Both processes stay live: the child stores, then the
                // parent's own first touch commits its inherited prepared
                // leaf through the shared Publish executor and stores.
                child_store(&mut frame, &mut resolver, root, 13, 99);
                assert_eq!(
                    observed(PARENT_ROOT, 13),
                    17,
                    "the live parent must not observe the child's write"
                );
                let parent_before = leaf(words, PARENT_ROOT, VA);
                {
                    use carrick_mmu_core::aarch64::descriptor_txn::{
                        DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
                        execute_descriptor_op,
                    };
                    assert!(matches!(
                        execute_descriptor_op(
                            words,
                            carrick_mmu_core::aarch64::SubstrateGpa(PARENT_ROOT),
                            DescriptorOp::Publish {
                                span: PageSpan::new(VA, 4096),
                                expected_ipa: carrick_mmu_core::aarch64::SubstrateGpa(IPA),
                                access: carrick_mmu_core::aarch64::LeafAccess::Write,
                            },
                            &TableGrants::NONE,
                            &mut InlineJournal::new(),
                        ),
                        DescriptorOutcome::Applied(_)
                    ));
                }
                assert_eq!(parent_before & 1, 0, "parent leaf was prepared");
                assert_inherited_publication_cow_armed(
                    parent_before,
                    leaf(words, PARENT_ROOT, VA),
                    true,
                );
                parent_store(&mut resolver, 21, 55);
                assert_eq!(
                    observed(root, 21),
                    17,
                    "the live child must not observe the parent's write"
                );
                assert_eq!(observed(root, 13), 99);
                assert_eq!(observed(PARENT_ROOT, 13), 17);
                assert_eq!(observed(PARENT_ROOT, 21), 55);
                assert_eq!(
                    memory.pages.borrow()[&IPA],
                    vec![17; 4096],
                    "the shared inherited frame is never written"
                );
                let copies = memory.copies.get();
                assert!(
                    (2..=8).contains(&copies),
                    "one compound copy per writer, at write time: {copies}"
                );
            }
            assert_inherited_publication_cow_armed(before, published, true);
            return;
        }
        PreparedScenario::ProtNoneAcrossFork | PreparedScenario::ProtNoneAcrossForkWritable => {
            let writable = prepared == PreparedScenario::ProtNoneAcrossForkWritable;
            let mut inherited = None;
            let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
            frame.x[8] = 226;
            frame.x[..3].copy_from_slice(&[VA, 4096, if writable { 3 } else { 1 }]);
            assert_eq!(
                carrick_el1::memory::serve_delegated_anonymous(
                    &mut frame,
                    &counters,
                    &fixture.task,
                    access,
                    fixture.region.table(),
                    &mut FixtureMapping { words, residency },
                    None,
                ),
                carrick_el1::memory::DelegatedAnonymous::Served,
            );
            assert_eq!(frame.x[0], 0);
            let root = access
                .grant(access.find(identity.mm).unwrap(), identity.mm)
                .unwrap()
                .ttbr0;
            if leaf(words, root, VA) & 1 == 0 {
                frame.esr = 0x92000006;
                frame.far = VA;
                let action = carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    access,
                    crate::cow_resolver::native_fault_supply(
                        true,
                        carrick_el1::fault::GrantMailboxes::own(&mailbox),
                        &supply,
                    ),
                    Some(carrick_el1::fault::PreparedFaultPath {
                        residency,
                        resolver: &mut SelectionWords(words),
                        roots: Some(fixture.region.table()),
                        file_slots: Some(portal),
                    }),
                    &mut resolver,
                );
                if action == carrick_el1_abi::Action::Forward
                    && supply.outcome() == OwnerFaultSupplyOutcome::Selected
                {
                    if let Some((_, window)) = portal
                        .grant(0)
                        .unwrap()
                        .pending_prepared_fault_selection(identity.mm, VA)
                    {
                        let before = leaf(words, root, VA);
                        let reply = publish_inherited(window, root);
                        NativeProcessService::apply_fault_reply(
                            &mut service,
                            &reply,
                            crate::native_process_runtime::FaultReplyDisposition::Apply,
                        )
                        .unwrap();
                        inherited = Some((before, leaf(words, root, VA)));
                    } else {
                        let (_, window) = portal
                            .grant(0)
                            .unwrap()
                            .pending_fault_selection(identity.mm, VA)
                            .unwrap();
                        memory.pages.borrow_mut().insert(0xa0020000, vec![0; 4096]);
                        let id = NonZeroU64::MIN;
                        let txn = carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn {
                            id: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxnId {
                                mm_key: NonZeroU64::new(identity.mm).unwrap(),
                                generation: window.operation.sequence,
                            },
                            root: carrick_mmu_core::aarch64::SubstrateGpa(
                                root & AARCH64_ROOT_ADDRESS_MASK,
                            ),
                            op: carrick_mmu_core::aarch64::descriptor_txn::DescriptorOp::Prepare {
                                publication: carrick_mmu_core::aarch64::GuestLeafPublication {
                                    va: window.range.start(),
                                    ipa: 0xa0020000,
                                    len: 4096,
                                    writable: false,
                                    executable: false,
                                },
                                resident: carrick_mmu_core::aarch64::descriptor_txn::PageSpan::new(
                                    VA, 4096,
                                ),
                                backing:
                                    carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                                        frame_id: id,
                                        mapping_id: id,
                                        owner_generation: id,
                                        inventory_revision: id,
                                    },
                            },
                            tables: carrick_mmu_core::aarch64::descriptor_txn::TableGrants::NONE,
                        };
                        let slot = portal.grant(0).unwrap();
                        assert!(slot.submit(window, &txn));
                        let mm_owner = crate::mm_portal::MmPortal::<
                            crate::mm_portal::test_support::NoPin,
                        >::for_zone(
                            NonZeroU64::MIN, fixture.region.table(), fixture.zone
                        );
                        let receipt = carrick_core::mm::frames::serve_grant(
                            &mm_owner,
                            slot,
                            words,
                            residency,
                            u32::from(fixture.slot.raw()),
                            || {},
                        )
                        .unwrap()
                        .unwrap();
                        assert!(matches!(
                            receipt.outcome,
                            carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(
                                _
                            )
                        ));
                        assert!(slot.take_receipt(window, &txn).is_some());
                    }
                }
            }
            let child_leaf = leaf(words, root, VA);
            assert_ne!(
                child_leaf & 1,
                0,
                "child page must be readable after mprotect(PROT_READ): leaf={child_leaf:#x}"
            );
            let child_ipa = child_leaf & AARCH64_ROOT_ADDRESS_MASK;
            assert_eq!(
                memory.pages.borrow()[&child_ipa],
                vec![17; 4096],
                "PROT_NONE across fork must preserve parent's written bytes, not replace with zeros (child_ipa={child_ipa:#x})"
            );
            if writable {
                child_store(&mut frame, &mut resolver, root, 13, 99);
                assert_eq!(observed(root, 13), 99);
                assert_eq!(
                    memory.pages.borrow()[&IPA],
                    vec![17; 4096],
                    "child mprotect(RW) after a PROT_NONE fork must not grant writes onto the parent's frame"
                );
                assert_eq!(
                    leaf(words, PARENT_ROOT, VA) & AARCH64_ROOT_ADDRESS_MASK,
                    IPA,
                    "the parent keeps its original frame"
                );
            }
            let (before, published) =
                inherited.expect("the child publishes its inherited prepared leaf");
            assert_inherited_publication_cow_armed(before, published, writable);
            return;
        }
    }
    if let Some(absent_page) = absent_page {
        let fault_page = VA + absent_page as u64 * 4096;
        let neighbor = VA + (1 - absent_page) as u64 * 4096;
        frame.esr = 0x92000046;
        frame.far = fault_page;
        let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
        let root = access
            .grant(access.find(identity.mm).unwrap(), identity.mm)
            .unwrap()
            .ttbr0;
        assert_ne!(leaf(words, root, neighbor), 0);
        assert_eq!(leaf(words, root, fault_page), 0);
        assert!(residency.lookup(identity.mm, neighbor).is_none());
        // A sibling's first touch while a fork publication is in flight:
        // the fork owns the transfer sequence until it publishes, so the
        // fault waits on PendingEdit instead of losing the supply (#2581).
        {
            let index = access.find(identity.mm).unwrap();
            let mut root = fixture
                .region
                .table()
                .lock_in(access, index.index(), handle.mm(), 7)
                .unwrap();
            let request = carrick_el1_abi::PortalForkRequest {
                operation: carrick_el1_abi::PortalOperation {
                    carrier: portal.carrier().unwrap(),
                    mm: handle.mm(),
                    incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
                    sequence: root.next_transfer_sequence().unwrap(),
                },
                parent_generation: root.generation(),
                child_mm: ReservationMm::new(handle.mm().raw() + 1).unwrap(),
                child_tables: carrick_el1_abi::PortalForkTableArena::new(0x800000, 0x200000)
                    .unwrap(),
                parent_tables: carrick_el1_abi::PortalForkTableArena::new(0xa00000, 0x200000)
                    .unwrap(),
                kernel_control_ipa: 0xc00000,
            };
            root.begin_fork_publication(request).unwrap();
            drop(root);
            let forking = OwnerFaultSupply::new(portal).with_handle(handle);
            assert_eq!(
                carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    access,
                    crate::cow_resolver::native_fault_supply(
                        true,
                        carrick_el1::fault::GrantMailboxes::own(&mailbox),
                        &forking,
                    ),
                    Some(carrick_el1::fault::PreparedFaultPath {
                        residency,
                        resolver: &mut SelectionWords(words),
                        roots: Some(fixture.region.table()),
                        file_slots: Some(portal),
                    }),
                    &mut resolver,
                ),
                carrick_el1_abi::Action::Forward
            );
            let OwnerFaultSupplyOutcome::Wait(wait) = forking.outcome() else {
                panic!(
                    "first touch during a fork lost its producer: {:?}",
                    forking.outcome()
                );
            };
            assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::PendingEdit);
            assert_eq!(wait.handle(), handle);
            assert!(!portal.grant(0).unwrap().has_outstanding_for(identity.mm));
            let mut root = fixture
                .region
                .table()
                .lock_in(access, index.index(), handle.mm(), 7)
                .unwrap();
            root.finish_fork_publication(request.operation).unwrap();
            root.clear_fork_origin();
        }
        assert_eq!(
            carrick_el1::fault::dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                access,
                crate::cow_resolver::native_fault_supply(
                    true,
                    carrick_el1::fault::GrantMailboxes::own(&mailbox),
                    &supply,
                ),
                Some(carrick_el1::fault::PreparedFaultPath {
                    residency,
                    resolver: &mut SelectionWords(words),
                    roots: Some(fixture.region.table()),
                    file_slots: Some(portal),
                }),
                &mut resolver,
            ),
            carrick_el1_abi::Action::Forward
        );
        assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
        let (_, window) = portal
            .grant(0)
            .unwrap()
            .pending_fault_selection(identity.mm, frame.far)
            .unwrap();
        assert_eq!(
            window.range.start(),
            fault_page,
            "physical supply must exclude the inherited live neighbor"
        );
        assert_eq!(window.range.len(), 4096);
        // Trimming a file-backed window advances its retained source by the
        // same prefix. No adapter may restart at the original file offset.
        let mut file_window = window;
        file_window.range = carrick_el1_abi::ReservationRange::new(VA, VA + 8192).unwrap();
        file_window.host_backing = Some(carrick_el1_abi::HostBackingIdentity::new(
            NonZeroU64::MIN,
            NonZeroU64::MIN,
            0x2000,
        ));
        let selected = carrick_core::mm::frames::select_backing_window::<Aarch64Mmu, _>(
            words,
            root,
            file_window,
        )
        .unwrap();
        assert_eq!(selected.range, window.range);
        assert_eq!(
            selected.host_backing.unwrap().offset(),
            0x2000 + fault_page - VA
        );
        assert!(
            portal
                .grant(0)
                .unwrap()
                .cancel_fault_selection(window, window.operation.sequence.get())
        );
        // A translation fault observed before a competing publication must
        // retry the now-live instruction, not allocate backing or signal it.
        frame.esr = 0x92000006;
        frame.far = neighbor;
        let retry = OwnerFaultSupply::new(portal).with_handle(handle);
        assert_eq!(
            carrick_el1::fault::dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                access,
                crate::cow_resolver::native_fault_supply(
                    true,
                    carrick_el1::fault::GrantMailboxes::own(&mailbox),
                    &retry,
                ),
                Some(carrick_el1::fault::PreparedFaultPath {
                    residency,
                    resolver: &mut SelectionWords(words),
                    roots: Some(fixture.region.table()),
                    file_slots: Some(portal),
                }),
                &mut resolver,
            ),
            carrick_el1_abi::Action::Served
        );
        assert!(!portal.grant(0).unwrap().has_outstanding_for(identity.mm));
        return;
    }
    frame.esr = 0x9200004f;
    frame.far = VA + 13;
    frame.elr = 0x401234;
    frame.x[3] = 0x7abc;
    for cause in [
        carrick_el1_abi::PortalWaitCause::Editor,
        carrick_el1_abi::PortalWaitCause::Reservations,
        carrick_el1_abi::PortalWaitCause::Gate,
        carrick_el1_abi::PortalWaitCause::PendingEdit,
    ] {
        for release_before_enroll in [true, false] {
            let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
            let index = access.find(identity.mm).unwrap();
            let child_root = access.grant(index, identity.mm).unwrap().ttbr0;
            let mut held_editor = (cause == carrick_el1_abi::PortalWaitCause::Editor).then(|| {
                access
                    .try_begin_edit(
                        index,
                        identity.mm,
                        carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
                    )
                    .unwrap()
            });
            let mut held_root =
                (cause == carrick_el1_abi::PortalWaitCause::Reservations).then(|| {
                    fixture
                        .region
                        .table()
                        .lock_in(access, index.index(), handle.mm(), 7)
                        .unwrap()
                });
            if cause == carrick_el1_abi::PortalWaitCause::Gate {
                access.raise(index);
            }
            // A fork publication in flight owns this MM's transfer sequence
            // between root holds; its finish releases PendingEdit (#2581).
            let fork = (cause == carrick_el1_abi::PortalWaitCause::PendingEdit).then(|| {
                let mut root = fixture
                    .region
                    .table()
                    .lock_in(access, index.index(), handle.mm(), 7)
                    .unwrap();
                let request = carrick_el1_abi::PortalForkRequest {
                    operation: carrick_el1_abi::PortalOperation {
                        carrier: portal.carrier().unwrap(),
                        mm: handle.mm(),
                        incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
                        sequence: root.next_transfer_sequence().unwrap(),
                    },
                    parent_generation: root.generation(),
                    child_mm: ReservationMm::new(handle.mm().raw() + 1).unwrap(),
                    child_tables: carrick_el1_abi::PortalForkTableArena::new(0x800000, 0x200000)
                        .unwrap(),
                    parent_tables: carrick_el1_abi::PortalForkTableArena::new(0xa00000, 0x200000)
                        .unwrap(),
                    kernel_control_ipa: 0xc00000,
                };
                root.begin_fork_publication(request).unwrap();
                assert!(root.fork_pending());
                request
            });
            let busy = OwnerFaultSupply::new(portal).with_handle(handle);
            assert_eq!(
                carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    access,
                    crate::cow_resolver::native_fault_supply(
                        true,
                        carrick_el1::fault::GrantMailboxes::own(&mailbox),
                        &busy,
                    ),
                    Some(carrick_el1::fault::PreparedFaultPath {
                        residency,
                        resolver: &mut carrick_el1::fault::NoopPreparedResolver,
                        roots: Some(fixture.region.table()),
                        file_slots: Some(portal)
                    }),
                    &mut resolver,
                ),
                carrick_el1_abi::Action::Forward
            );
            let OwnerFaultSupplyOutcome::Wait(wait) = busy.outcome() else {
                panic!("known contention lost its producer: {:?}", busy.outcome());
            };
            assert_eq!(wait.cause(), cause);
            assert_eq!(wait.handle(), handle);
            let mut fork = fork;
            let mut release = || {
                drop(held_editor.take());
                drop(held_root.take());
                if let Some(request) = fork.take() {
                    let mut root = fixture
                        .region
                        .table()
                        .lock_in(access, index.index(), handle.mm(), 7)
                        .unwrap();
                    root.finish_fork_publication(request.operation).unwrap();
                    root.clear_fork_origin();
                }
                if cause == carrick_el1_abi::PortalWaitCause::Gate {
                    access.lower(index);
                }
            };
            if release_before_enroll {
                release();
            }
            let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
            let mut saved = Aarch64ParkedContext::ZERO;
            crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
            let result = with_admitted_process(
                BornInZoneSource {
                    zone: fixture.zone,
                    slot: fixture.slot,
                },
                &fixture.task,
                Aarch64EntryContext::saved(&saved),
                child_root,
                page,
                control,
                &mut service,
                |entry| {
                    let result = entry
                        .begin_owner_service_wait(
                            ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                                address: UserVa::new(frame.far),
                                access: carrick_guest_arch::Access::Write,
                                cause: carrick_guest_arch::FaultCause::Permission,
                            }),
                            wait,
                        )
                        .unwrap();
                    assert_eq!(
                        entry.take_handoff_receipt().is_some(),
                        !release_before_enroll
                    );
                    result
                },
            )
            .unwrap();
            assert_eq!(
                fixture.task.service_notice.take().unwrap(),
                None,
                "ring contention must not request physical service"
            );
            if release_before_enroll {
                assert!(
                    matches!(result, NativeResume::NoPending),
                    "publication in the enrollment gap retries once without parking"
                );
            } else {
                assert!(matches!(result, NativeResume::Left(None)));
                assert_eq!(page.claimed_count(), 1);
                crate::dispatch::native_service_idle(fixture.zone, fixture.slot, &mut cpu);
                release();
                let mut handoff = None;
                let mut zone = crate::dispatch::Zone {
                    tables: fixture.zone,
                    cpu: &mut cpu,
                    user: &crate::sched::HardwareUserWord,
                };
                assert_eq!(
                    crate::dispatch::native_scheduler(
                        &mut zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut handoff
                    )
                    .idle_entry(&mut frame, 0),
                    carrick_el1_abi::Action::Served
                );
                assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
                assert!(matches!(
                    resume_selected(
                        &owner,
                        registry(),
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot
                        },
                        &fixture.task,
                        child,
                        &mut service
                    ),
                    NativeResume::NoPending
                ));
                frame.esr = 0x9200004f;
                frame.far = VA + 13;
            }
            assert_eq!(page.claimed_count(), 0);
            assert_eq!(memory.copies.get(), 0);
        }
    }
    let action = carrick_el1::fault::dispatch_fault_with_prepared(
        &mut frame,
        &counters,
        core::slice::from_ref(&fixture.task),
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
        crate::cow_resolver::native_fault_supply(
            true,
            carrick_el1::fault::GrantMailboxes::own(&mailbox),
            &supply,
        ),
        Some(carrick_el1::fault::PreparedFaultPath {
            residency,
            resolver: &mut carrick_el1::fault::NoopPreparedResolver,
            roots: Some(fixture.region.table()),
            file_slots: Some(portal),
        }),
        &mut resolver,
    );
    assert_eq!(action, carrick_el1_abi::Action::Forward);
    assert_eq!(
        supply.outcome(),
        OwnerFaultSupplyOutcome::CowSelected,
        "native empty-pool COW must select the exact MM supply portal"
    );
    let (_, selected) = portal
        .grant(0)
        .unwrap()
        .pending_cow_fault_selection(identity.mm, frame.far)
        .unwrap();
    assert_eq!(selected.operation.mm.raw(), identity.mm);
    assert_eq!(selected.fault_page, VA);
    assert_eq!(
        memory.copies.get(),
        0,
        "selection cannot copy before physical supply"
    );
    use super::super::native_process_runtime::NativeResume;
    use carrick_core_abi::service::{ServiceCell, ServiceOperation};
    use carrick_sched_core::object_wait::ObjectWaitKey;
    let source = BornInZoneSource {
        zone: fixture.zone,
        slot: fixture.slot,
    };
    // SAFETY: the native child retains its initialized lifecycle/control allocation.
    let page = unsafe { &*(identity.lifecycle_page as *const ThreadLifecyclePage) };
    let control = unsafe { &*(identity.control_slot as *const ThreadControlSlot) };
    let mut saved = Aarch64ParkedContext::ZERO;
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let child_root = fixture
        .zone
        .spaces
        .grant(fixture.zone.spaces.find(identity.mm).unwrap(), identity.mm)
        .unwrap()
        .ttbr0;
    let fault = carrick_guest_arch::FaultInfo {
        address: UserVa::new(frame.far),
        access: carrick_guest_arch::Access::Write,
        cause: carrick_guest_arch::FaultCause::Permission,
    };
    assert!(matches!(
        with_admitted_process(
            source,
            &fixture.task,
            Aarch64EntryContext::saved(&saved),
            child_root,
            page,
            control,
            &mut service,
            |entry| {
                let result = entry
                    .begin_service(
                        ServiceOperation::Fault(fault),
                        Some(selected.operation.sequence),
                    )
                    .unwrap();
                assert!(entry.take_handoff_receipt().is_some());
                result
            }
        )
        .unwrap(),
        NativeResume::Left(None)
    ));
    // #3393: the parked request took its selection off this CPU's lane. A
    // sibling of the same MM that runs here next and copy-on-write faults on
    // another page must find the lane idle and select (go-hello's SIGSEGV:
    // its publication met state 4 held by this MM's other page, the fault
    // reached the host unselected and was answered SEGV_ACCERR).
    assert!(
        !portal.grant(0).unwrap().has_outstanding_for(identity.mm),
        "a parked fault request must leave its CPU lane idle"
    );
    let mut sibling = selected;
    sibling.fault_page += 4096;
    sibling.range =
        carrick_el1_abi::ReservationRange::new(sibling.fault_page, sibling.fault_page + 4096)
            .unwrap();
    sibling.operation.sequence = selected.operation.sequence.checked_add(1).unwrap();
    assert!(
        portal
            .grant(0)
            .unwrap()
            .publish_cow_fault_selection(sibling.operation.sequence.get(), sibling),
        "a sibling's copy-on-write selection on the same CPU must publish"
    );
    assert!(
        portal
            .grant(0)
            .unwrap()
            .withdraw_native_demand(identity.mm, sibling.operation.sequence.get())
    );
    let selector = fixture.task.service_notice.take().unwrap().unwrap();
    let key = ObjectWaitKey::native_service(selector.record).unwrap();
    let mut ticket = {
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        let member = queue.native_service_member(selector.record).unwrap();
        unsafe { ServiceCell::claim_notice(&control.service, selector, NonZeroU64::MIN, member) }
            .ok()
            .unwrap()
    };
    let captured = ticket
        .take_fault_selection(reply_selection_slot(ticket.reply_address()))
        .unwrap()
        .unwrap();
    assert_eq!(
        captured,
        carrick_core_abi::service::ServiceFaultSupply::Cow(selected)
    );
    assert!(!portal.grant(0).unwrap().has_outstanding_for(identity.mm));
    assert!(
        ticket
            .take_fault_selection(reply_selection_slot(ticket.reply_address()))
            .is_err(),
        "one selection transfer per ticket"
    );
    assert_eq!(
        ticket.request().identity.birth.mm.mm().raw(),
        selected.operation.mm.raw()
    );
    assert_eq!(
        ticket.request().identity.birth.mm.incarnation(),
        selected.operation.incarnation
    );
    assert_eq!(page.claimed_count(), 1);
    // The physical supplier uses the same inventory publication as CPL0 boot.
    // It receives only an exact-MM grant window, never a VMA/table owner.
    let physical = crossing
        .physical
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .inventory
        .clone();
    let physical_owner = carrick_hal::GuestFrameOwner {
        native_mm: MmGeneration::new(NonZeroU64::new(identity.mm).unwrap()),
        root_generation: ContextGeneration::new(selected.operation.incarnation),
    };
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let exclusion = access
        .try_exclude_editor(access.find(identity.mm).unwrap(), identity.mm)
        .unwrap();
    let mut physical_grants =
        carrick_hal::physical_grants::NativePhysicalGrants::new(physical_owner);
    // Row 7 of the zone's carrier record admits this carrier's grant supply
    // (HVF stamps `GuestGrant`); the supplier cannot publish without it.
    let _ = unsafe {
        fixture
            .zone
            .carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked({
                use carrick_core_abi::carrier_capabilities::{
                    CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue,
                    JobControl, PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors,
                    TimerDelivery, VcpuBudget,
                };
                CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                    executors: ThreadExecutors::Siblings,
                    cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                    vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                    counter_frequency: carrick_guest_arch::CounterFrequency::new(NonZeroU64::MIN),
                    process_fork: ProcessFork::Native,
                    exec_venue: ExecVenue::NativeSuccessor,
                    signal_delivery: SignalDelivery::Full,
                    timer_delivery: TimerDelivery::Full,
                    job_control: JobControl::Served,
                    cow_supply: CowSupply::GuestGrant,
                    private_file_venue: PrivateFileVenue::OwnerGrant,
                    host_thread_birth:
                        carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
                })
            })
    };
    let admission = carrick_el1_abi::CowSupplyAdmission::of_zone(fixture.zone)
        .expect("a GuestGrant carrier admits guest COW supply");
    // Carrier allocation generations already advanced before the first child
    // fault. They must not become the fresh inventory mapping's generation.
    for (gpa, physical_generation) in [(0xa0000000, 5), (0xa0004000, 6)] {
        let physical_generation = NonZeroU64::new(physical_generation).unwrap();
        let staged = carrick_hal::physical_grants::StagedPhysicalGrants::stage_with_permissions(
            std::sync::Arc::default(),
            physical.clone(),
            [FrameGpa::new(gpa)],
            0,
            16384,
            physical_owner,
            carrick_hal::physical_grants::COW_GRANT_PERMISSIONS,
        )
        .unwrap();
        let retained = crossing.physical.as_ref().unwrap().lock().unwrap().backing(
            &staged,
            16384,
            physical_generation,
        );
        physical_grants
            .publish_cow(
                staged.with_backing(retained),
                pool,
                admission,
                exclusion.proof(),
                carrick_el1_abi::CowSplitTables::NONE,
            )
            .unwrap();
    }
    assert_eq!(pool.ready(identity.mm).count(), 2, "bounded first refill");
    for grant in pool.ready(identity.mm) {
        let row = physical
            .bind(physical_owner)
            .live_mapping_row(carrick_hal::MappingId::from_kernel_allocation(
                grant.backing.mapping_id,
            ))
            .unwrap();
        assert!(
            row.permissions.exec,
            "COW backing must permit later execution"
        );
        assert_eq!(row.generation.raw(), 1, "fresh inventory publication");
    }
    let child_physical_root =
        RootGpa::page_aligned(FrameGpa::new(child_root & AARCH64_ROOT_ADDRESS_MASK)).unwrap();
    crossing
        .physical
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .owner
        .child_physical_mut(handle.mm(), child_physical_root)
        .unwrap()
        .supplied = Some(physical_grants);

    drop(exclusion);
    {
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        assert!(ticket.complete(true).is_ok());
        queue
            .notify_object(fixture.slot, &mut Default::default())
            .unwrap();
    }
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    assert_eq!(fixture.zone.slot(fixture.slot).current(), Some(child));
    assert!(matches!(
        resume_selected(
            &owner,
            registry(),
            source,
            &fixture.task,
            child,
            &mut service
        ),
        NativeResume::NoPending
    ));
    assert_eq!(page.claimed_count(), 0);
    assert_eq!(frame.elr, 0x401234, "resume exact fault PC");
    assert_eq!(frame.x[3], 0x7abc, "resume exact fault registers");
    // ESR/FAR describe the next hardware retry of that unchanged instruction.
    frame.esr = 0x9200004f;
    frame.far = VA + 13;
    assert_eq!(
        carrick_el1::fault::dispatch_fault_with_prepared(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
            crate::cow_resolver::native_fault_supply(
                true,
                carrick_el1::fault::GrantMailboxes::own(&mailbox),
                &supply,
            ),
            Some(carrick_el1::fault::PreparedFaultPath {
                residency,
                resolver: &mut carrick_el1::fault::NoopPreparedResolver,
                roots: Some(fixture.region.table()),
                file_slots: Some(portal)
            }),
            &mut resolver,
        ),
        carrick_el1_abi::Action::Served
    );
    let destination = leaf(words, child_root, VA) & AARCH64_ROOT_ADDRESS_MASK;
    assert_ne!(destination, IPA);
    memory.pages.borrow_mut().get_mut(&destination).unwrap()[13] = 99;
    assert_eq!(
        memory.pages.borrow()[&IPA][13],
        17,
        "parent bytes unchanged"
    );
    assert_eq!(memory.pages.borrow()[&destination][13], 99);
    assert!(
        memory.copies.get() > 0 && memory.copies.get() <= 4,
        "at most one compound copied"
    );
    assert_eq!(leaf(words, 0x10000, VA) & AARCH64_ROOT_ADDRESS_MASK, IPA);
    assert_eq!(pool.ready(identity.mm).count(), 1);

    // Dispatch the child's first syscall through the real ARM native adapter.
    frame.x[8] = 172;
    let cache = carrick_el1_abi::InotifyNameCache::new();
    let route = {
        let completed = super::super::dispatch::dispatch_arm_syscall_with_native_process(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            &[],
            &[],
            &[],
            &[],
            &cache,
            Some(crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            }),
            None,
            Some(fixture),
            page,
            control,
            Aarch64EntryContext::saved(&after_svc(ThreadCtx::ZERO)),
            child_root,
            &mut service,
            |_| core::ptr::null_mut(),
        );
        // The entry runs the switch a park owed it (#3093).
        crate::dispatch::run_owed_entry_result(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut cpu,
                user: &crate::sched::HardwareUserWord,
            },
            completed,
        )
    }
    .unwrap();
    assert!(matches!(
        route,
        carrick_personality_linux::dispatch::CompletionRoute::Served
            | carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(frame.x[0], identity.tid);
    assert_eq!(counters.served[172].load(Ordering::Acquire), 1);
    // Exercise request-owned backing through native park/resume. The fixed
    // variant replaces the second page of the completed COW span while its
    // USED receipt is still pending; the first page and parent remain live.
    frame.esr = 0x15 << 26;
    frame.x[8] = 222;
    let map_base = if replace_cow { VA + 4096 } else { VA + 0x10000 };
    let replacement_len = if replace_cow { 65536 } else { 8192 };
    let backing_len = if replace_cow { replacement_len } else { 16384 };
    frame.x[..6].copy_from_slice(&[map_base, replacement_len, 3, 0x32, u64::MAX, 0]);
    let transfer_pin = replace_cow.then(|| {
        let page = residency
            .lookup(identity.mm, map_base)
            .expect("completed COW span retains residency");
        residency
            .pin_transfer(page)
            .expect("fixture owns the live residency generation")
    });
    let first = carrick_el1::memory::serve_delegated_anonymous(
        &mut frame,
        &counters,
        &fixture.task,
        access,
        fixture.region.table(),
        &mut FixtureMapping { words, residency },
        None,
    );
    if let Some(pin) = transfer_pin {
        assert_eq!(
            first,
            carrick_el1::memory::DelegatedAnonymous::Forward,
            "a transfer pin must refuse before stage-1 replacement"
        );
        assert!(
            residency.lookup(identity.mm, map_base).is_some(),
            "refusal preserves the original residency"
        );
        drop(pin);
        frame.x[..6].copy_from_slice(&[map_base, replacement_len, 3, 0x32, u64::MAX, 0]);
        assert_eq!(
            carrick_el1::memory::serve_delegated_anonymous(
                &mut frame,
                &counters,
                &fixture.task,
                access,
                fixture.region.table(),
                &mut FixtureMapping { words, residency },
                None,
            ),
            carrick_el1::memory::DelegatedAnonymous::Served
        );
    } else {
        assert_eq!(first, carrick_el1::memory::DelegatedAnonymous::Served);
    }
    let fresh = frame.x[0];
    assert!(fresh == map_base, "native mmap: {fresh:#x}");
    let assert_foreign_mm_cannot_settle_cow = || {
        let parent_mm = fixture.leader.mm;
        assert_ne!(parent_mm, identity.mm);
        let exclusion = access
            .try_exclude_editor(access.find(parent_mm).unwrap(), parent_mm)
            .unwrap();
        let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
        let physical_grants = stock
            .owner
            .child_physical_mut(handle.mm(), child_physical_root)
            .unwrap()
            .supplied
            .as_mut()
            .unwrap();
        assert!(physical_grants.settle(pool, exclusion.proof()).is_err());
        assert!(
            pool.has_completions_for(identity.mm),
            "failed authentication retains USED"
        );
    };
    frame.esr = 0x92000046;
    frame.far = fresh + 7;
    frame.elr = 0x401300;
    let dispatch_backing = |frame: &mut carrick_el1_abi::TrapFrame,
                            supply: &OwnerFaultSupply<'_>,
                            resolver: &mut FaultResolver<'_>| {
        carrick_el1::fault::dispatch_fault_with_prepared(
            frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            access,
            crate::cow_resolver::native_fault_supply(
                true,
                carrick_el1::fault::GrantMailboxes::own(&mailbox),
                supply,
            ),
            Some(carrick_el1::fault::PreparedFaultPath {
                residency,
                resolver: &mut SelectionWords(words),
                roots: Some(fixture.region.table()),
                file_slots: Some(portal),
            }),
            resolver,
        )
    };
    if replace_cow {
        use carrick_el1_abi::{
            ReturnSettlementDoorbell, SettlementBound, SettlementDoorbellReply, SettlementOutcome,
        };
        use carrick_hal::return_settlement::{SettlementLock, settle_owed_returns};
        use carrick_mmu_core::aarch64::{El1PrivateLeafState, el1_private_leaf_state};

        assert_foreign_mm_cannot_settle_cow();
        let table = fixture.region.table();
        let mm = handle.mm();
        let index = access.find(mm.raw()).unwrap();
        assert!(
            table
                .lock_in(access, index.index(), mm, u32::from(fixture.slot.raw()))
                .unwrap()
                .owed_return_at(fresh)
        );
        assert_eq!(
            el1_private_leaf_state(leaf(words, child_root, fresh)),
            El1PrivateLeafState::Retired
        );

        // Model the carrier side of ARM's synchronous settlement crossing.
        // COW must settle before clearing the retired terminals it can name.
        let rings = Cell::new(0);
        let settlement_lock = SettlementLock::new();
        let ring = |record: &mut ReturnSettlementDoorbell| {
            rings.set(rings.get() + 1);
            let (caller, claim) = record.decode().unwrap();
            assert_eq!(caller, mm);
            let exclusion = access.try_exclude_editor(index, mm.raw()).unwrap();
            let excluded = exclusion.proof();
            crossing
                .physical
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .settle_cow(excluded, child_physical_root);
            let SettlementOutcome::Settled(receipt) = settle_owed_returns(
                excluded,
                &settlement_lock.lock(excluded),
                SettlementBound::Chunk,
                &FixtureReturnJournal {
                    table,
                    access,
                    index: index.index(),
                    mm,
                    slot: u32::from(fixture.slot.raw()),
                },
                &mut FixtureOwedReturns {
                    words,
                    root: child_physical_root,
                },
            )
            .unwrap() else {
                panic!("the child's retired range must settle");
            };
            assert_eq!(receipt.freed, 1);
            assert!(!receipt.owed_remains);
            drop(exclusion);
            assert!(table.release_return_settlement(claim));
            record.answer(SettlementDoorbellReply::Settled);
        };
        let settling = OwnerFaultSupply::new(portal)
            .with_handle(handle)
            .with_settlement(&ring);
        assert_eq!(
            dispatch_backing(&mut frame, &settling, &mut resolver),
            carrick_el1_abi::Action::Served
        );
        assert_eq!(rings.get(), 1);
        assert!(!portal.grant(0).unwrap().has_outstanding_for(identity.mm));
        assert!(
            !table
                .lock_in(access, index.index(), mm, u32::from(fixture.slot.raw()))
                .unwrap()
                .owed_return_at(fresh)
        );
        assert_eq!(leaf(words, child_root, fresh), 0);
        assert!(!pool.has_completions_for(identity.mm));
        assert_eq!(
            crossing.physical.as_ref().unwrap().lock().unwrap().settled,
            1
        );
    }
    let backing_supply = OwnerFaultSupply::new(portal).with_handle(handle);
    assert_eq!(
        dispatch_backing(&mut frame, &backing_supply, &mut resolver),
        carrick_el1_abi::Action::Forward
    );
    assert_eq!(backing_supply.outcome(), OwnerFaultSupplyOutcome::Selected);
    let (_, window) = portal
        .grant(0)
        .unwrap()
        .pending_fault_selection(identity.mm, frame.far)
        .unwrap();
    let mut saved = Aarch64ParkedContext::ZERO;
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    assert!(matches!(
        with_admitted_process(
            source,
            &fixture.task,
            Aarch64EntryContext::saved(&saved),
            child_root,
            page,
            control,
            &mut service,
            |entry| {
                let result = entry
                    .begin_service(
                        ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                            address: UserVa::new(frame.far),
                            access: carrick_guest_arch::Access::Write,
                            cause: carrick_guest_arch::FaultCause::Translation,
                        }),
                        Some(window.operation.sequence),
                    )
                    .unwrap();
                assert!(entry.take_handoff_receipt().is_some());
                result
            }
        )
        .unwrap(),
        NativeResume::Left(None)
    ));
    let notice = fixture.task.service_notice.take().unwrap().unwrap();
    let mut ticket = {
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        let member = queue.native_service_member(notice.record).unwrap();
        unsafe { ServiceCell::claim_notice(&control.service, notice, NonZeroU64::MIN, member) }
            .unwrap()
    };
    assert_eq!(
        ticket
            .take_fault_selection(reply_selection_slot(ticket.reply_address()))
            .unwrap(),
        Some(carrick_core_abi::service::ServiceFaultSupply::Backing(
            window
        ))
    );
    let reply = ticket.reply_address().unwrap();
    let staged = carrick_hal::physical_grants::StagedPhysicalGrants::stage(
        std::sync::Arc::default(),
        physical.clone(),
        [FrameGpa::new(0xa0020000)],
        0,
        backing_len,
        physical_owner,
    )
    .unwrap();
    let rows = staged.grants().to_vec();
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, TableGrants,
    };
    let mut txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: NonZeroU64::new(identity.mm).unwrap(),
            generation: window.operation.sequence,
        },
        root: carrick_mmu_core::aarch64::SubstrateGpa(child_physical_root.address().raw()),
        op: DescriptorOp::Prepare {
            publication: carrick_mmu_core::aarch64::GuestLeafPublication {
                va: window.range.start(),
                ipa: rows[0].gpa.raw(),
                len: if replace_cow {
                    window.range.len()
                } else {
                    4096
                },
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(window.fault_page, 4096),
            backing: rows[0].identity,
        },
        tables: TableGrants::new(&[]).unwrap(),
    };
    assert_eq!(window.range.start(), fresh);
    assert_eq!(window.range.len(), replacement_len);
    // SAFETY: the retained native ticket owns this exact reply through ACK.
    let reply_slot = unsafe { &*(reply.raw() as *const carrick_el1_abi::PortalGrantSlot) };
    {
        let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
        let retained = stock.backing(&staged, backing_len, NonZeroU64::new(7).unwrap());
        stock.track_backing_tables(handle, child_physical_root, &mut txn);
        let grants = stock
            .owner
            .child_physical_mut(handle.mm(), child_physical_root)
            .unwrap()
            .supplied
            .as_mut()
            .unwrap();
        grants
            .stage_backing_reply(
                reply_slot,
                window,
                txn,
                staged.with_backing(retained),
                super::native_retirement_tests::SupplyBacking::release_unused,
            )
            .unwrap();
        assert!(grants.offer_backing_reply(reply_slot, &txn));
    }
    // Guest-originated stale candidates must leave the real pending supply
    // untouched. The same two native MMs remain live for the real completion.
    {
        let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
        let stale_owner = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                handle.carrier(),
                handle.mm(),
                NonZeroU64::new(handle.incarnation().get() + 1).unwrap(),
            )
        };
        let unrelated_reply = carrick_el1_abi::PortalGrantSlot::new();
        let mut stale_txn = txn;
        stale_txn.id.generation = NonZeroU64::new(txn.id.generation.get() + 1).unwrap();
        for (candidate_owner, candidate_root, candidate_reply, candidate_txn) in [
            (stale_owner, child_physical_root, reply_slot, txn),
            (
                handle,
                RootGpa::page_aligned(FrameGpa::new(0xffff0000)).unwrap(),
                reply_slot,
                txn,
            ),
            (handle, child_physical_root, &unrelated_reply, txn),
            (handle, child_physical_root, reply_slot, stale_txn),
        ] {
            let result = stock.owner.settle_native_backing_reply(
                &mut carrick_hal::fork_stock::NoTableLedger,
                candidate_owner,
                candidate_root,
                candidate_reply,
                &candidate_txn,
                |_| panic!("a stale request must not release physical custody"),
            );
            assert!(
                !result.unwrap(),
                "guest mismatch must be refused without settling the real supply"
            );
            assert!(!stock.owner.is_quarantined(handle.mm()));
            assert_eq!(
                stock.owner.pending_native_descriptor_transaction(
                    handle,
                    child_physical_root,
                    txn.id.generation
                ),
                Some(txn)
            );
        }
    }
    if competing_publication {
        let competing = carrick_el1_abi::PortalGrantSlot::new();
        // A competing producer owns different bytes and an independent
        // request. Reusing the refused reply's bytes would hide early release.
        let mut competing_window = window;
        competing_window.operation.sequence =
            NonZeroU64::new(window.operation.sequence.get() + 1).unwrap();
        let competitor = carrick_hal::physical_grants::StagedPhysicalGrants::stage(
            std::sync::Arc::default(),
            physical.clone(),
            [FrameGpa::new(0xb0020000)],
            0,
            backing_len,
            physical_owner,
        )
        .unwrap();
        let data = competitor.grants()[0];
        let mut competing_txn = txn;
        competing_txn.id.generation = competing_window.operation.sequence;
        if let DescriptorOp::Prepare {
            publication,
            backing,
            ..
        } = &mut competing_txn.op
        {
            publication.ipa = data.gpa.raw();
            *backing = data.identity;
        }
        {
            let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
            let retained = stock.backing(&competitor, backing_len, NonZeroU64::new(8).unwrap());
            stock.track_backing_tables(handle, child_physical_root, &mut competing_txn);
            let grants = stock
                .owner
                .child_physical_mut(handle.mm(), child_physical_root)
                .unwrap()
                .supplied
                .as_mut()
                .unwrap();
            grants
                .stage_backing_reply(
                    &competing,
                    competing_window,
                    competing_txn,
                    competitor.with_backing(retained),
                    super::native_retirement_tests::SupplyBacking::release_unused,
                )
                .unwrap();
            assert!(grants.offer_backing_reply(&competing, &competing_txn));
        }
        let mm = crate::aarch64_process::Portal::for_zone(
            NonZeroU64::MIN,
            fixture.region.table(),
            fixture.zone,
        );
        let target = carrick_core::mm::frames::grant_target(&mm, &competing_window, 0).unwrap();
        let receipt = carrick_core::mm::frames::apply_grant::<Aarch64Mmu, _>(
            &competing,
            words,
            residency,
            target,
            || {},
        )
        .unwrap();
        assert!(matches!(
            receipt.outcome,
            carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(_)
        ));
        crossing
            .physical
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .settle_backing_reply(handle, competing_window.operation.sequence, &competing);
    }
    if end == SupplyEnd::FailTables {
        // Apply through the real ring owner, then inject loss of the pending
        // table journal between physical application and combined settlement.
        let portal = crate::aarch64_process::Portal::for_zone(
            NonZeroU64::MIN,
            fixture.region.table(),
            fixture.zone,
        );
        let target = carrick_core::mm::frames::grant_target(&portal, &window, 0).unwrap();
        let receipt = carrick_core::mm::frames::apply_grant::<Aarch64Mmu, _>(
            reply_slot,
            words,
            residency,
            target,
            || {},
        )
        .unwrap();
        assert!(matches!(
            receipt.outcome,
            carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome::Applied(_)
        ));
        let mut stock = crossing.physical.as_ref().unwrap().lock().unwrap();
        stock
            .owner
            .cancel_submitted_native_descriptor_tables(
                &mut carrick_hal::fork_stock::NoTableLedger,
                handle,
                child_physical_root,
                txn.id.generation,
            )
            .unwrap();
        assert!(
            stock
                .owner
                .settle_native_backing_reply(
                    &mut carrick_hal::fork_stock::NoTableLedger,
                    handle,
                    child_physical_root,
                    reply_slot,
                    &txn,
                    super::native_retirement_tests::SupplyBacking::release_unused
                )
                .is_err()
        );
        assert!(stock.owner.is_quarantined(handle.mm()));
        assert!(
            stock
                .owner
                .child_physical_mut(handle.mm(), child_physical_root)
                .unwrap()
                .supplied
                .as_mut()
                .unwrap()
                .failed()
        );
        assert_eq!(reply_slot.inspect_receipt(window, &txn), Some(receipt));
        assert_eq!(
            leaf(words, child_root, fresh) & AARCH64_ROOT_ADDRESS_MASK,
            rows[0].gpa.raw()
        );
        assert_eq!(
            control.service.consume(ticket.request().identity),
            Err(carrick_core_abi::service::ServiceError::Busy)
        );
        // The leaked carrier fixture retains the failed journal and both live
        // MMs; no retirement/ACK is manufactured to make this failure pass.
        return;
    }
    if end == SupplyEnd::EarlyApplyError {
        // The native target is valid, but the host-portable adapter has no
        // live words. This error used to bypass the settlement crossing.
        service.words = None;
        assert_eq!(
            NativeProcessService::apply_fault_reply(
                &mut service,
                reply_slot,
                crate::native_process_runtime::FaultReplyDisposition::Apply,
            ),
            Err(carrick_core::mm::transaction::MmError::Core)
        );
        assert!(
            reply_slot.window().is_none(),
            "early apply error stranded the supplied lane"
        );
    }
    let delivered_request = ticket.request();
    {
        let queue = fixture
            .zone
            .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
            })
            .unwrap();
        assert!(ticket.complete(true).is_ok());
        if end == SupplyEnd::Cancel {
            assert!(control.service.cancel(delivered_request.identity).unwrap());
        }
        queue
            .notify_object(fixture.slot, &mut Default::default())
            .unwrap();
    }
    let mut handoff = None;
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    if end == SupplyEnd::ReparkAllocationFailure {
        // A sibling owns the editor when the delivered physical reply resumes.
        // Allocation failure must not drop the pending service or its claim.
        // The adapter settles the unused physical offer before returning Wait;
        // release must finish the retained retry without settling it twice.
        let editor = access
            .try_begin_edit(
                access.find(identity.mm).unwrap(),
                identity.mm,
                carrick_sched_core::EditorHolder::from_worker(98).unwrap(),
            )
            .unwrap();
        let injection = crate::native_process_runtime::InjectTryReserveFailure::activate();
        let resumed = resume_selected(
            &owner,
            registry(),
            source,
            &fixture.task,
            child,
            &mut service,
        );
        drop(injection);
        assert!(
            matches!(resumed, NativeResume::Left(None)),
            "repark must retain custody despite allocator failure"
        );
        assert_eq!(page.claimed_count(), 1, "the exact claim survives repark");
        assert!(
            reply_slot.window().is_none(),
            "the adapter settled the unused physical offer before waiting"
        );
        assert_eq!(
            leaf(words, child_root, fresh),
            0,
            "no publication under the editor"
        );
        crate::dispatch::native_service_idle(fixture.zone, fixture.slot, &mut cpu);
        drop(editor);
        let mut handoff = None;
        let mut zone = crate::dispatch::Zone {
            tables: fixture.zone,
            cpu: &mut cpu,
            user: &crate::sched::HardwareUserWord,
        };
        assert_eq!(
            crate::dispatch::native_scheduler(
                &mut zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut handoff
            )
            .idle_entry(&mut frame, 0),
            carrick_el1_abi::Action::Served
        );
    }
    assert!(matches!(
        resume_selected(
            &owner,
            registry(),
            source,
            &fixture.task,
            child,
            &mut service
        ),
        NativeResume::NoPending
    ));
    assert_eq!(frame.elr, 0x401300);
    assert!(
        !registry().signal_checkpoint_needed(fixture.zone, fixture.zone.record_ref(child)),
        "a competing valid publication cannot manufacture SIGSEGV"
    );
    assert_eq!(
        leaf(words, child_root, fresh) & AARCH64_ROOT_ADDRESS_MASK,
        if matches!(
            end,
            SupplyEnd::Cancel | SupplyEnd::EarlyApplyError | SupplyEnd::ReparkAllocationFailure
        ) {
            0
        } else if competing_publication {
            0xb0020000
        } else {
            rows[0].gpa.raw()
        }
    );
    if !replace_cow {
        assert_eq!(
            leaf(words, child_root, fresh + 4096),
            0,
            "unreadable suffix must remain absent"
        );
    }
    if replace_cow {
        assert_eq!(fresh % 16384, 4096, "exercise a sub-compound boundary");
        assert_eq!(
            leaf(words, 0x10000, fresh) & AARCH64_ROOT_ADDRESS_MASK,
            IPA + 4096
        );
        assert_eq!(memory.pages.borrow()[&(IPA + 4096)][13], 18);
        // The fixture's physical memory model gives fresh anonymous backing
        // zero bytes, just as the real physical allocator does.
        let replacement = rows[0].gpa.raw();
        for offset in (0..replacement_len).step_by(4096) {
            memory
                .pages
                .borrow_mut()
                .insert(replacement + offset, vec![0; 4096]);
        }

        let child_output = leaf(words, child_root, fresh) & AARCH64_ROOT_ADDRESS_MASK;
        assert!(
            memory.pages.borrow()[&child_output]
                .iter()
                .all(|byte| *byte == 0)
        );
        memory.pages.borrow_mut().get_mut(&child_output).unwrap()[13] = 77;
        assert_eq!(memory.pages.borrow()[&child_output][13], 77);
        assert_eq!(memory.pages.borrow()[&(IPA + 4096)][13], 18);
        assert_eq!(memory.pages.borrow()[&destination][13], 99);
        assert_eq!(memory.pages.borrow()[&IPA][13], 17);
    } else {
        assert_eq!(
            leaf(words, 0x10000, fresh),
            0,
            "parent acquires no child backing"
        );
    }
    assert_eq!(page.claimed_count(), 0);
    if !replace_cow {
        // Leave USED for the terminal adapter on paths that did not ring.
        assert_foreign_mm_cannot_settle_cow();
    }
    // The terminal adapter returns stock without any later fork loan.
    let context =
        unsafe { observed_entry_address(source, &fixture.task, child_root, child) }.unwrap();
    *crossing.child.lock().unwrap() = Some((
        crate::common_entry::execution_binding(&fixture.task),
        context,
    ));
    let mut saved = Aarch64ParkedContext::ZERO;
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    with_admitted_process(
        source,
        &fixture.task,
        Aarch64EntryContext::saved(&saved),
        child_root,
        page,
        control,
        &mut service,
        |entry| {
            assert!(matches!(
                entry.exit_group(0),
                LifecycleOutcome::Transferred { .. }
            ));
            assert_eq!(entry.take_run_failure(), None);
        },
    )
    .unwrap();
    assert!(fixture.zone.spaces.find(identity.mm).is_none());
    assert_eq!(crossing.loans_requested.load(Ordering::Acquire), 1);
    assert_eq!(pool.ready(identity.mm).count(), 0);
    assert!(!pool.has_completions_for(identity.mm));
    let stock = crossing.physical.as_ref().unwrap().lock().unwrap();
    assert_eq!(stock.settled, 1, "USED settlement is once-only");
    assert_eq!(memory.pages.borrow()[&IPA][13], 17);
    assert_eq!(
        leaf(words, 0x10000, VA) & AARCH64_ROOT_ADDRESS_MASK,
        IPA,
        "child table clear cannot alter the parent's translation"
    );
    stock.shutdown();
}

/// Two live threads of one MM: while sibling B holds the reservation root or
/// MM editor preparing a first-touch grant for a shared block, thread A's
/// write into that block must wait on the shared owner publication and retry
/// rather than erasing `Busy` to `None` and forwarding an empty mailbox to
/// host first-touch (`backend-refused` -> `SIGSEGV`, #1008).
#[test]
fn arm_two_live_threads_wait_for_sibling_first_touch_publication() {
    use crate::native_process_runtime::NativeResume;
    use carrick_core_abi::service::ServiceOperation;
    use carrick_el1::fault::{GrantMailboxes, NoopCowResolver, PreparedFaultPath};
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let sibling_slot = SlotId::new(1);
    fixture
        .zone
        .drive(sibling_slot, 1, &carrick_sched_core::OwedPasses::new());
    fixture.zone.publish_slot(
        sibling_slot,
        1,
        Some(1),
        2,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(sibling_slot);
    fixture.zone.install_space(sibling_slot, 1).unwrap();
    let (_, sibling) =
        imported_thread_on_slot(fixture, sibling_slot, |identity| identity.affinity = 2);
    let mut service = fixture.process_service();
    let portal = fixture.region.portal_slots();
    crate::aarch64_process::test_fault_lane::set(Some(portal));
    assert!(portal.bind_carrier(NonZeroU64::MIN));

    assert_eq!(fixture.page.live(), 2);
    assert!(fixture.zone.live(sibling).is_some());
    assert!(
        !fixture
            .zone
            .slot(fixture.slot)
            .current()
            .is_some_and(|record| fixture.zone.record(record).is_native_owned())
    );
    let mut cpu = crate::sched::FakeCpu::default();
    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .expect("admitted reservation root must supply the exact MM handle before native entry");

    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let sibling_access = crate::sched::object_wait::space_access(fixture.zone, sibling_slot);
    let index = access.find(handle.mm().raw()).unwrap();
    let residency = carrick_el1::cow::test_support::residency_table();
    let words = fixture.tables.live(&fixture.maintenance);
    let counters = carrick_el1_abi::Counters::new();

    // 1. Host-cloned (`!native`) mailbox venue (exact #1008 capture shape):
    // Sibling B holds the reservation root lock on slot 1 while inspecting/planning
    // a grant for the shared block. Thread A faults on slot 0.
    let mailbox_a = carrick_el1_abi::FrameGrantMailbox::new();
    for release_before_enroll in [false, true] {
        let mut frame = carrick_el1_abi::TrapFrame {
            esr: 0x92000046,
            far: VA + 8,
            elr: 0x401234,
            ..Default::default()
        };
        frame.x[3] = 0x7abc;

        if release_before_enroll {
            let held_root = fixture
                .region
                .table()
                .lock_in(
                    sibling_access,
                    index.index(),
                    handle.mm(),
                    u32::from(sibling_slot.raw()),
                )
                .unwrap();
            let supply = OwnerFaultSupply::new(portal).with_handle(handle);
            assert_eq!(
                carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    access,
                    crate::cow_resolver::native_fault_supply(
                        false,
                        GrantMailboxes::own(&mailbox_a),
                        &supply,
                    ),
                    Some(PreparedFaultPath {
                        residency: &residency,
                        resolver: &mut SelectionWords(&words),
                        roots: Some(fixture.region.table()),
                        file_slots: Some(portal),
                    }),
                    &mut NoopCowResolver,
                ),
                carrick_el1_abi::Action::Forward
            );
            assert!(
                mailbox_a.claim_request().is_none(),
                "contended root cannot publish an unauthenticated request"
            );
            let OwnerFaultSupplyOutcome::Wait(wait) = supply.outcome() else {
                panic!(
                    "host-born mailbox fault erased Busy instead of waiting on sibling root owner: {:?}",
                    supply.outcome()
                );
            };
            assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
            assert_eq!(wait.handle(), handle);
            drop(held_root);
            assert_eq!(
                crate::cow_resolver::park_fault_owner_wait(
                    fixture.zone,
                    &fixture.task,
                    &counters,
                    fixture.slot,
                    &mut cpu,
                    &crate::sched::HardwareUserWord,
                    &mut frame,
                    wait,
                ),
                None,
                "release before enrollment must retry immediately without parking"
            );
        } else {
            let (locked_tx, locked_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let (released_tx, released_rx) = std::sync::mpsc::channel();
            struct ReleaseSiblingOnDrop(Option<std::sync::mpsc::Sender<()>>);
            impl Drop for ReleaseSiblingOnDrop {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let table = fixture.region.table();
            let zone = fixture.zone;
            std::thread::scope(|scope| {
                let mut release_guard = ReleaseSiblingOnDrop(Some(release_tx));
                let sibling_thread = scope.spawn(move || {
                    let lock_result = table
                        .lock_in(
                            crate::sched::object_wait::space_access(zone, sibling_slot),
                            index.index(),
                            handle.mm(),
                            u32::from(sibling_slot.raw()),
                        )
                        .map_err(|err| format!("{err:?}"));
                    let held_root = match lock_result {
                        Ok(guard) => {
                            let _ = locked_tx.send(Ok(()));
                            guard
                        }
                        Err(err) => {
                            let _ = locked_tx.send(Err(err));
                            return;
                        }
                    };
                    let wait_res = release_rx.recv_timeout(std::time::Duration::from_secs(5));
                    drop(held_root);
                    let _ = released_tx.send(wait_res);
                });
                locked_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("timed out waiting for sibling thread to lock reservation root")
                    .expect("sibling thread failed to lock reservation root");
                let supply = OwnerFaultSupply::new(portal).with_handle(handle);
                assert_eq!(
                    carrick_el1::fault::dispatch_fault_with_prepared(
                        &mut frame,
                        &counters,
                        core::slice::from_ref(&fixture.task),
                        access,
                        crate::cow_resolver::native_fault_supply(
                            false,
                            GrantMailboxes::own(&mailbox_a),
                            &supply,
                        ),
                        Some(PreparedFaultPath {
                            residency: &residency,
                            resolver: &mut SelectionWords(&words),
                            roots: Some(fixture.region.table()),
                            file_slots: Some(portal),
                        }),
                        &mut NoopCowResolver,
                    ),
                    carrick_el1_abi::Action::Forward
                );
                assert!(
                    mailbox_a.claim_request().is_none(),
                    "contended root cannot publish an unauthenticated request"
                );
                let OwnerFaultSupplyOutcome::Wait(wait) = supply.outcome() else {
                    panic!(
                        "host-born mailbox fault erased Busy instead of waiting on sibling root owner: {:?}",
                        supply.outcome()
                    );
                };
                assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
                assert_eq!(wait.handle(), handle);
                fixture.task.linux.mark_pending_host_work();
                assert_eq!(
                    crate::cow_resolver::park_fault_owner_wait(
                        fixture.zone,
                        &fixture.task,
                        &counters,
                        fixture.slot,
                        &mut cpu,
                        &crate::sched::HardwareUserWord,
                        &mut frame,
                        wait,
                    ),
                    Some(carrick_el1_abi::Action::Idle)
                );
                assert!(fixture.task.linux.take_host_work_doorbell().is_some());
                assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
                assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
                release_guard
                    .0
                    .take()
                    .unwrap()
                    .send(())
                    .expect("sibling thread exited before release signal");
                released_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("timed out waiting for sibling thread to release reservation root")
                    .expect("sibling thread timed out waiting for fault waiter to park");
                sibling_thread.join().unwrap();
            });
            assert_eq!(
                fixture.zone.slot(fixture.slot).queued(),
                1,
                "sibling root release must wake the parked fault waiter onto its slot"
            );
            assert_eq!(fixture.task.service_notice.take().unwrap(), None);
            let mut handoff = None;
            let mut prod_cpu = ProductionResumeCpu {
                inner: cpu,
                zone: fixture.zone,
                task: &fixture.task,
                service: &mut service,
            };
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut prod_cpu,
                user: &crate::sched::HardwareUserWord,
            };
            assert_eq!(
                crate::dispatch::native_scheduler(
                    &mut zone,
                    &fixture.task,
                    &counters,
                    fixture.slot,
                    &mut handoff,
                )
                .idle_entry(&mut frame, 0),
                carrick_el1_abi::Action::Served
            );
            cpu = prod_cpu.inner;
            assert_eq!(cpu.wfis, 0);
            let record = fixture.zone.slot(fixture.slot).current().unwrap();
            assert!(
                registry()
                    .for_record(fixture.zone, fixture.zone.record_ref(record))
                    .is_none(),
                "host-born fault wait resumes before any NativeProcessRuntime registration"
            );
            assert!(
                !fixture.zone.record(record).has_object_operation(),
                "production resume custody must consume the metadata operation token"
            );
            assert_eq!(frame.elr, 0x401234, "resume exact fault PC");
            assert_eq!(frame.x[3], 0x7abc, "resume exact fault registers");
            assert_eq!(
                fixture.zone.release_current(
                    fixture.slot,
                    record,
                    &carrick_sched_core::ShortLockSpin,
                    &carrick_sched_core::OwedPasses::new(),
                ),
                carrick_sched_core::CurrentRelease::Released
            );
        }
    }

    // Retry after sibling B releases the reservation root lock: thread A's
    // mailbox now receives the authenticated FrameGrantRequest for the block.
    let retry_supply = OwnerFaultSupply::new(portal).with_handle(handle);
    let mut retry_frame = carrick_el1_abi::TrapFrame {
        esr: 0x92000046,
        far: VA + 8,
        elr: 0x401234,
        ..Default::default()
    };
    assert_eq!(
        carrick_el1::fault::dispatch_fault_with_prepared(
            &mut retry_frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            access,
            crate::cow_resolver::native_fault_supply(
                false,
                GrantMailboxes::own(&mailbox_a),
                &retry_supply,
            ),
            Some(PreparedFaultPath {
                residency: &residency,
                resolver: &mut SelectionWords(&words),
                roots: Some(fixture.region.table()),
                file_slots: Some(portal),
            }),
            &mut NoopCowResolver,
        ),
        carrick_el1_abi::Action::Forward
    );
    assert_eq!(retry_supply.outcome(), OwnerFaultSupplyOutcome::Unavailable);
    let request = mailbox_a
        .claim_request()
        .expect("uncontended retry must publish an authenticated frame grant request");
    assert_eq!(request.mm_key, handle.mm().raw());
    assert_eq!(request.fault_va, VA + 8);
    assert!(mailbox_a.complete_resolved_owner_fault(request));

    // 2. Native owner venue (`native = true`): sibling B holds the MM editor
    // while preparing publication; thread A waits on `PortalWaitCause::Editor`.
    let editor = access
        .try_begin_edit(
            index,
            handle.mm().raw(),
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    let supply = OwnerFaultSupply::new(portal).with_handle(handle);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x92000046,
        far: VA + 8,
        ..Default::default()
    };
    assert_eq!(
        carrick_el1::fault::dispatch_fault_with_prepared(
            &mut frame,
            &counters,
            core::slice::from_ref(&fixture.task),
            access,
            crate::cow_resolver::native_fault_supply(
                true,
                GrantMailboxes::own(&mailbox_a),
                &supply,
            ),
            Some(PreparedFaultPath {
                residency: &residency,
                resolver: &mut SelectionWords(&words),
                roots: Some(fixture.region.table()),
                file_slots: Some(portal),
            }),
            &mut NoopCowResolver,
        ),
        carrick_el1_abi::Action::Forward
    );
    let OwnerFaultSupplyOutcome::Wait(wait) = supply.outcome() else {
        panic!(
            "valid shared-MM write lost sibling publication: {:?}",
            supply.outcome()
        );
    };
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Editor);
    assert_eq!(wait.handle(), handle);
    let mut saved = Aarch64ParkedContext::ZERO;
    crate::sched::ThreadCpu::save(&mut cpu, &frame, &mut saved);
    let result = with_admitted_process(
        BornInZoneSource {
            zone: fixture.zone,
            slot: fixture.slot,
        },
        &fixture.task,
        Aarch64EntryContext::saved(&saved),
        fixture_ttbr0(fixture),
        fixture.page,
        fixture.control,
        &mut service,
        |entry| {
            entry
                .begin_owner_service_wait(
                    ServiceOperation::Fault(carrick_guest_arch::FaultInfo {
                        address: UserVa::new(frame.far),
                        access: carrick_guest_arch::Access::Write,
                        cause: carrick_guest_arch::FaultCause::Translation,
                    }),
                    wait,
                )
                .unwrap()
        },
    )
    .unwrap();
    assert!(matches!(result, NativeResume::Left(None)));
    assert_eq!(fixture.task.service_notice.take().unwrap(), None);
    crate::dispatch::native_service_idle(fixture.zone, fixture.slot, &mut cpu);
    drop(editor);
    let mut handoff = None;
    let mut prod_cpu = ProductionResumeCpu {
        inner: cpu,
        zone: fixture.zone,
        task: &fixture.task,
        service: &mut service,
    };
    let mut zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut prod_cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff,
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    let record = fixture.zone.slot(fixture.slot).current().unwrap();
    assert!(
        registry()
            .for_record(fixture.zone, fixture.zone.record_ref(record))
            .is_some()
    );
    assert!(
        !fixture.zone.record(record).has_object_operation(),
        "production resume custody must consume the native fault wait metadata token"
    );
    assert!(
        !registry().signal_checkpoint_needed(fixture.zone, fixture.zone.record_ref(record)),
        "sibling contention wait must never manufacture SIGSEGV"
    );
    assert_eq!(fixture.page.claimed_count(), 0);
}

struct ProductionResumeCpu<'a, X: ForkStockCrossing> {
    inner: crate::sched::FakeCpu,
    zone: &'static ZoneTables<Aarch64ParkedContext>,
    task: &'static CurrentTask,
    service: &'a mut Aarch64NativeProcessService<'static, X>,
}

impl<X: ForkStockCrossing> crate::sched::ThreadCpu for ProductionResumeCpu<'_, X> {
    fn save(&mut self, frame: &carrick_el1_abi::TrapFrame, ctx: &mut Aarch64ParkedContext) {
        self.inner.save(frame, ctx);
    }

    fn publish_user_sp(&mut self, sp: carrick_guest_arch::UserVa) {
        self.inner.publish_user_sp(sp);
    }
    fn load(&mut self, frame: &mut carrick_el1_abi::TrapFrame, ctx: &Aarch64ParkedContext) {
        self.inner.load(frame, ctx);
    }

    fn resume_lifecycle(
        &mut self,
        _: &ZoneTables<Aarch64ParkedContext>,
        _: &CurrentTask,
        slot: SlotId,
        record: carrick_el1_abi::RecordId,
    ) -> crate::sched::ResumeAction {
        crate::aarch64_process::resume_production_with_service(
            self.zone,
            self.task,
            slot,
            record,
            self.service,
        )
    }

    fn set_translation(&mut self, a: u64, b: u64) {
        self.inner.set_translation(a, b);
    }
    fn live_ttbr0(&self) -> Option<u64> {
        self.inner.live_ttbr0()
    }

    fn invalidate_asid(&mut self, root: u64) {
        self.inner.invalidate_asid(root);
    }

    fn now(&self) -> u64 {
        self.inner.now()
    }

    fn freq(&self) -> u64 {
        self.inner.freq()
    }

    fn set_timer(&mut self, deadline: Option<u64>) {
        self.inner.set_timer(deadline);
    }

    fn send_sgi(&mut self, route: u64) {
        self.inner.send_sgi(route);
    }

    fn ack_irq(&mut self) -> u32 {
        self.inner.ack_irq()
    }

    fn end_irq(&mut self, intid: u32) {
        self.inner.end_irq(intid);
    }

    fn wait_for_interrupt(&mut self) {
        self.inner.wait_for_interrupt();
    }

    fn spin(&mut self) {
        self.inner.spin();
    }

    fn own_sgi_target(&self) -> u64 {
        self.inner.own_sgi_target()
    }
}

#[test]
fn arm_host_born_fault_waiter_cancels_cleanly_on_exit_group_kill_and_sibling_exec() {
    use crate::native_process_runtime::NativeResume;
    use carrick_core_abi::service::{
        EXEC_PAYLOAD_HEADER_BYTES, ExecAdoptionReceipt, ExecCall, ExecSuccessorBacking,
        ExecSuccessorEntry, ExecSuccessorManifest, ServiceCell, encode_exec_payload_header,
    };
    use carrick_el1::fault::{GrantMailboxes, NoopCowResolver, PreparedFaultPath};
    use carrick_sched_core::object_wait::ObjectWaitKey;
    use core::num::NonZeroU16;

    #[derive(Clone, Copy, Debug)]
    enum CancelTrigger {
        ExitGroup,
        Kill,
        SiblingExec,
    }

    #[derive(Clone, Copy, Debug)]
    enum CancelMode {
        WhileParked,
        QueuedProductionResume,
        QueuedHostCancelSweep,
    }

    for (trigger_idx, trigger) in [
        CancelTrigger::ExitGroup,
        CancelTrigger::Kill,
        CancelTrigger::SiblingExec,
    ]
    .into_iter()
    .enumerate()
    {
        for (mode_idx, mode) in [
            CancelMode::WhileParked,
            CancelMode::QueuedProductionResume,
            CancelMode::QueuedHostCancelSweep,
        ]
        .into_iter()
        .enumerate()
        {
            let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
            fixture.zone.spaces.set_idle_ttbr(0x30000);
            let mut service = fixture.process_service();
            fixture
                .enter(
                    fixture.control,
                    fixture_ttbr0(fixture),
                    &mut service,
                    |_| (),
                )
                .unwrap();
            let portal = fixture.region.portal_slots();
            crate::aarch64_process::test_fault_lane::set(Some(portal));
            assert!(portal.bind_carrier(NonZeroU64::MIN));

            let mm_key = fixture.task.mm.key.load(Ordering::Acquire);
            let waiter_slot = SlotId::new(1);
            fixture
                .zone
                .drive(waiter_slot, 1, &carrick_sched_core::OwedPasses::new());
            fixture.zone.publish_slot(
                waiter_slot,
                1,
                Some(1),
                2,
                &carrick_sched_core::OwedPasses::new(),
            );
            fixture.zone.enter_guest(waiter_slot);
            fixture.zone.install_space(waiter_slot, mm_key).unwrap();
            let waiter_control = host_born_sibling(fixture, 42);
            let birth = waiter_control.host_birth_identity().unwrap();
            run_as(fixture, 42, 12, 102, waiter_control);

            let handle = crate::cow_resolver::admitted_fault_mm_handle(
                fixture.zone,
                fixture.region.table(),
                NonZeroU64::MIN,
                waiter_slot,
                &fixture.task,
            )
            .expect("host-born sibling must obtain admitted MM handle");
            let leader_access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
            let waiter_access = crate::sched::object_wait::space_access(fixture.zone, waiter_slot);
            let index = waiter_access.find(handle.mm().raw()).unwrap();
            let residency = carrick_el1::cow::test_support::residency_table();
            let words = fixture.tables.live(&fixture.maintenance);
            let counters = carrick_el1_abi::Counters::new();

            let held_root = fixture
                .region
                .table()
                .lock_in(
                    leader_access,
                    index.index(),
                    handle.mm(),
                    u32::from(fixture.slot.raw()),
                )
                .unwrap();

            let mailbox = carrick_el1_abi::FrameGrantMailbox::new();
            let supply = OwnerFaultSupply::new(portal).with_handle(handle);
            let mut waiter_frame = carrick_el1_abi::TrapFrame {
                esr: 0x92000046,
                far: VA + 8,
                elr: 0x401234,
                ..Default::default()
            };
            waiter_frame.x[3] = 0x7abc;
            assert_eq!(
                carrick_el1::fault::dispatch_fault_with_prepared(
                    &mut waiter_frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    waiter_access,
                    crate::cow_resolver::native_fault_supply(
                        false,
                        GrantMailboxes::own(&mailbox),
                        &supply,
                    ),
                    Some(PreparedFaultPath {
                        residency: &residency,
                        resolver: &mut SelectionWords(&words),
                        roots: Some(fixture.region.table()),
                        file_slots: Some(portal),
                    }),
                    &mut NoopCowResolver,
                ),
                carrick_el1_abi::Action::Forward
            );
            let OwnerFaultSupplyOutcome::Wait(wait) = supply.outcome() else {
                panic!(
                    "expected reservation wait for {trigger:?}/{mode:?}: {:?}",
                    supply.outcome()
                );
            };
            let mut waiter_cpu = crate::sched::FakeCpu::default();
            fixture.task.linux.mark_pending_host_work();
            assert_eq!(
                crate::cow_resolver::park_fault_owner_wait(
                    fixture.zone,
                    &fixture.task,
                    &counters,
                    waiter_slot,
                    &mut waiter_cpu,
                    &crate::sched::HardwareUserWord,
                    &mut waiter_frame,
                    wait,
                ),
                Some(carrick_el1_abi::Action::Idle)
            );
            assert!(fixture.task.linux.take_host_work_doorbell().is_some());
            let waiter_record_id = fixture
                .zone
                .slot(waiter_slot)
                .host_record()
                .expect("park_fault_owner_wait must allocate and park the slot's home record");
            let waiter_record = fixture.zone.record_ref(waiter_record_id);
            waiter_control.bind_zone_record(waiter_record);
            assert!(fixture.zone.record(waiter_record.id).has_object_operation());
            assert!(
                !fixture
                    .zone
                    .record(waiter_record.id)
                    .has_adapter_operation(),
                "fault owner wait uses a metadata receipt, not an adapter IPC operation"
            );
            let census = fixture
                .zone
                .record(waiter_record.id)
                .object_wait_census()
                .expect("parked fault waiter must be enrolled in object wait queue");
            assert_ne!(census.queue, 0);
            assert_eq!(census.operation, u64::MAX);

            // Switch to the leader on slot 0 and drive the production exit_group,
            // fatal signal (SIGKILL), or sibling execve closing path.
            run_as_leader(fixture);
            let mut exec_successor_mm = None;
            match trigger {
                CancelTrigger::ExitGroup => {
                    let mut exit_frame = carrick_el1_abi::TrapFrame::default();
                    exit_frame.x[0] = 7;
                    exit_frame.x[8] = 94;
                    assert_eq!(
                        arm_call(fixture, fixture.control, &mut service, &mut exit_frame).unwrap(),
                        carrick_personality_linux::dispatch::CompletionRoute::Suspended
                    );
                }
                CancelTrigger::Kill => {
                    let saved = Aarch64ParkedContext::ZERO;
                    with_admitted_process(
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot,
                        },
                        &fixture.task,
                        Aarch64EntryContext::saved(&saved),
                        fixture_ttbr0(fixture),
                        fixture.page,
                        fixture.control,
                        &mut service,
                        |entry| {
                            assert!(matches!(
                                entry
                                    .exit_with_signal(
                                        carrick_signal_core::policy::Signal::from_number(9)
                                            .unwrap(),
                                    )
                                    .unwrap(),
                                LifecycleOutcome::Transferred { .. }
                            ));
                        },
                    )
                    .unwrap();
                }
                CancelTrigger::SiblingExec => {
                    let path = b"/bin/sh";
                    let mut payload = vec![0; EXEC_PAYLOAD_HEADER_BYTES];
                    payload.extend_from_slice(path);
                    payload.push(0);
                    encode_exec_payload_header(
                        &mut payload,
                        ExecCall::Execve,
                        path.len() + 1,
                        0,
                        0,
                    )
                    .unwrap();
                    let saved = Aarch64ParkedContext::ZERO;
                    let result = with_admitted_process(
                        BornInZoneSource {
                            zone: fixture.zone,
                            slot: fixture.slot,
                        },
                        &fixture.task,
                        Aarch64EntryContext::saved(&saved),
                        fixture_ttbr0(fixture),
                        fixture.page,
                        fixture.control,
                        &mut service,
                        |entry| {
                            entry.give_fixture_root_a_cwd();
                            let res = entry.begin_exec_service(
                                payload.into_boxed_slice(),
                                None,
                                crate::native_process_runtime::NativeServiceCall::new(
                                    carrick_guest_arch::NativeOrdinal::new(221),
                                    &carrick_el1_abi::Counters::new(),
                                ),
                            );
                            assert!(entry.take_handoff_receipt().is_some());
                            res
                        },
                    )
                    .unwrap();
                    assert!(matches!(result, Ok(NativeResume::Left(None))));
                    let mut leader_cpu = crate::sched::FakeCpu::default();
                    let selector = fixture.task.service_notice.take().unwrap().unwrap();
                    crate::dispatch::native_service_idle(
                        fixture.zone,
                        fixture.slot,
                        &mut leader_cpu,
                    );
                    let key = ObjectWaitKey::native_service(selector.record).unwrap();
                    let queue = fixture
                        .zone
                        .object_wait(key, &carrick_sched_core::ShortLockSpin, &|owned| {
                            crate::sched::object_wait::deliver_host_completion(owned.zone(), owned)
                        })
                        .unwrap();
                    let member = fixture.zone.record(selector.record.id).identity();
                    let ticket = unsafe {
                        ServiceCell::claim_notice(
                            &fixture.control.service,
                            selector,
                            NonZeroU64::MIN,
                            member,
                        )
                    }
                    .unwrap();
                    let request = ticket.request();
                    let manifest_address = ticket.reply_address().unwrap();
                    let manifest =
                        unsafe { &mut *(manifest_address.raw() as *mut ExecSuccessorManifest) };
                    let (successor_mm, _) = manifest.proposal(request.identity).unwrap();
                    let receipt_raw = 200 + (trigger_idx * 10 + mode_idx) as u64;
                    let receipt =
                        ExecAdoptionReceipt::checked(NonZeroU64::new(receipt_raw).unwrap())
                            .unwrap();
                    let successor_asid = carrick_guest_arch::Asid::from_registry_allocation(
                        NonZeroU16::new(u16::try_from(receipt_raw + 12).unwrap()).unwrap(),
                    );
                    let successor_root = RootGpa::page_aligned(FrameGpa::new(0x90_0000)).unwrap();
                    *manifest = manifest
                        .seal(
                            request.identity,
                            receipt,
                            ExecSuccessorBacking {
                                root: successor_root,
                                asid: successor_asid,
                                asid_generation: NonZeroU64::new(receipt_raw + 14).unwrap(),
                            },
                            ExecSuccessorEntry {
                                entry: UserVa::new(0x40_0000),
                                stack_pointer: UserVa::new(0x7fff_f000),
                            },
                        )
                        .unwrap();
                    let successor_index = fixture.zone.spaces.find(successor_mm.raw()).unwrap();
                    let ttbr =
                        (u64::from(successor_asid.raw()) << 48) | successor_root.address().raw();
                    assert!(fixture.zone.spaces.bind_initial_root(
                        successor_index,
                        successor_mm.raw(),
                        ttbr,
                        ttbr,
                    ));
                    assert!(
                        ticket
                            .publish_exec_prepared(receipt, (), |_, ()| {})
                            .is_ok()
                    );
                    let mut effects = carrick_sched_core::WakeEffects::default();
                    queue.notify_object(fixture.slot, &mut effects).unwrap();
                    drop(queue);
                    NativeProcessService::wake_effects(&mut service, effects);
                    exec_successor_mm = Some(successor_mm);

                    let _ = fixture.task.linux.take_host_work_doorbell();
                    let mut leader_frame = carrick_el1_abi::TrapFrame::default();
                    let mut handoff = None;
                    let mut prod_cpu = ProductionResumeCpu {
                        inner: leader_cpu,
                        zone: fixture.zone,
                        task: &fixture.task,
                        service: &mut service,
                    };
                    let mut zone = crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu: &mut prod_cpu,
                        user: &crate::sched::HardwareUserWord,
                    };
                    assert_eq!(
                        crate::dispatch::native_scheduler(
                            &mut zone,
                            &fixture.task,
                            &counters,
                            fixture.slot,
                            &mut handoff,
                        )
                        .idle_entry(&mut leader_frame, 0),
                        carrick_el1_abi::Action::Idle,
                        "exec closing must suspend the leader while the fault waiter sibling is live"
                    );
                }
            }

            assert!(
                fixture.page.host_birth_requested(birth),
                "{trigger:?}/{mode:?} must request cancellation of the host-born fault waiter"
            );

            run_as(fixture, 42, 12, 102, waiter_control);
            let live_before_resume = fixture.page.live();
            let mut resume_frame = carrick_el1_abi::TrapFrame::default();
            let mut handoff = None;
            let mut waiter_service = Aarch64NativeProcessService::with_crossing(
                &fixture.task,
                waiter_slot,
                fixture.zone,
                fixture.region.table(),
                NonZeroU64::MIN,
                TestStockCrossing::new(&[]),
            );
            let mut prod_cpu = ProductionResumeCpu {
                inner: waiter_cpu,
                zone: fixture.zone,
                task: &fixture.task,
                service: &mut waiter_service,
            };
            let mut zone = crate::dispatch::Zone {
                tables: fixture.zone,
                cpu: &mut prod_cpu,
                user: &crate::sched::HardwareUserWord,
            };
            match mode {
                CancelMode::WhileParked => {
                    fixture.zone.unhome(waiter_slot, waiter_record.id, 2);
                    assert_eq!(
                        fixture.zone.claim_for_host(
                            waiter_record,
                            None,
                            carrick_el1_abi::Handback::Cancelled,
                            &carrick_sched_core::ShortLockSpin,
                            &|owned| crate::sched::object_wait::deliver_host_completion(
                                owned.zone(),
                                owned
                            ),
                            &carrick_sched_core::OwedPasses::new()
                        ),
                        carrick_sched_core::HostClaim::Claimed
                    );
                    fixture.zone.free_record(waiter_record.id);
                    drop(held_root);
                    assert_eq!(
                        crate::dispatch::native_scheduler(
                            &mut zone,
                            &fixture.task,
                            &counters,
                            waiter_slot,
                            &mut handoff,
                        )
                        .run_ready(&mut resume_frame),
                        None,
                        "{trigger:?}/{mode:?} must never reload a host-claimed fault waiter"
                    );
                }
                CancelMode::QueuedProductionResume => {
                    drop(held_root);
                    assert_eq!(
                        fixture.zone.slot(waiter_slot).queued(),
                        1,
                        "owner publication wakes waiter onto slot before {trigger:?} retirement"
                    );
                    let _ = fixture.task.linux.take_host_work_doorbell();
                    assert_eq!(
                        crate::dispatch::native_scheduler(
                            &mut zone,
                            &fixture.task,
                            &counters,
                            waiter_slot,
                            &mut handoff,
                        )
                        .idle_entry(&mut resume_frame, 0),
                        carrick_el1_abi::Action::Idle,
                        "{trigger:?}/{mode:?} must retire the fault waiter via production resume custody"
                    );
                    assert!(
                        fixture.task.linux.take_host_work_doorbell().is_some(),
                        "{trigger:?}/{mode:?} production resume retirement must ring host-work doorbell"
                    );
                }
                CancelMode::QueuedHostCancelSweep => {
                    drop(held_root);
                    assert_eq!(
                        fixture.zone.slot(waiter_slot).queued(),
                        1,
                        "owner publication wakes waiter onto slot before host cancel claim"
                    );
                    assert_eq!(
                        fixture.zone.claim_for_host(
                            waiter_record,
                            None,
                            carrick_el1_abi::Handback::Cancelled,
                            &carrick_sched_core::ShortLockSpin,
                            &|owned| crate::sched::object_wait::deliver_host_completion(
                                owned.zone(),
                                owned
                            ),
                            &carrick_sched_core::OwedPasses::new()
                        ),
                        carrick_sched_core::HostClaim::Claimed
                    );
                    assert!(fixture.zone.record(waiter_record.id).is_cancelled());
                    assert_eq!(fixture.zone.runnable_head(waiter_slot), None);
                    fixture.zone.free_record(waiter_record.id);
                    assert_eq!(
                        crate::dispatch::native_scheduler(
                            &mut zone,
                            &fixture.task,
                            &counters,
                            waiter_slot,
                            &mut handoff,
                        )
                        .run_ready(&mut resume_frame),
                        None,
                        "{trigger:?}/{mode:?} must never reload a swept cancelled fault waiter"
                    );
                }
            }
            assert_eq!(
                resume_frame.elr, 0,
                "{trigger:?}/{mode:?} must never restore the cancelled fault waiter's trap frame"
            );
            assert!(
                !fixture.zone.record(waiter_record.id).has_object_operation(),
                "{trigger:?}/{mode:?} must not leave a metadata operation token on the record"
            );
            assert!(
                fixture
                    .zone
                    .record(waiter_record.id)
                    .object_wait_census()
                    .is_none(),
                "{trigger:?}/{mode:?} must leave an empty object-wait census"
            );
            assert!(
                fixture.zone.live(waiter_record).is_none(),
                "{trigger:?}/{mode:?} must release the fault waiter's zone record"
            );
            assert_eq!(fixture.zone.slot(waiter_slot).current(), None);
            assert_eq!(fixture.zone.slot(waiter_slot).queued(), 0);
            fixture.zone.release_space(waiter_slot);

            assert!(live_before_resume >= 1, "the waiter retains a live unit");
            assert_eq!(
                fixture.page.live(),
                if matches!(mode, CancelMode::QueuedProductionResume) {
                    live_before_resume - 1
                } else {
                    live_before_resume
                },
                "only production resume consumes the waiter's unit in the zone"
            );
            carrick_core::terminal::reserve_host_thread_exit_membership(
                fixture.page,
                waiter_control,
            )
            .unwrap()
            .commit_zone_retirement(&carrick_core::lifecycle::RegistryWriteHeld::for_test())
            .publish();
            assert_eq!(
                fixture.page.live(),
                live_before_resume - 1,
                "native resume and host retirement together consume exactly one unit"
            );
            fixture
                .page
                .publish_exact_host_retirement(waiter_control, birth.retirement());
            run_as_leader(fixture);
            match trigger {
                CancelTrigger::ExitGroup | CancelTrigger::Kill => {
                    assert!(matches!(
                        wake_closing_root(fixture, &mut service),
                        crate::sched::ResumeAction::Left
                    ));
                    assert_eq!(service.crossing.root_exits.load(Ordering::Acquire), 1);
                }
                CancelTrigger::SiblingExec => {
                    let (mm, address) = fixture.page.exit_wait().unwrap();
                    let guard = fixture
                        .zone
                        .lock(
                            ZoneTables::<Aarch64ParkedContext>::bucket_of_with_context(
                                mm.raw(),
                                address,
                            ),
                            &carrick_sched_core::ShortLockSpin,
                        )
                        .unwrap();
                    assert_eq!(
                        fixture.zone.wake_host(
                            guard,
                            mm.raw(),
                            address,
                            u32::MAX,
                            u32::MAX,
                            true,
                            &mut |_| panic!("exec leader must be placed in guest"),
                            &mut |_| {},
                            &carrick_sched_core::OwedPasses::new()
                        ),
                        1
                    );
                    let _ = fixture.task.linux.take_host_work_doorbell();
                    let mut exec_frame = carrick_el1_abi::TrapFrame::default();
                    let mut handoff = None;
                    let mut prod_cpu = ProductionResumeCpu {
                        inner: crate::sched::FakeCpu::default(),
                        zone: fixture.zone,
                        task: &fixture.task,
                        service: &mut service,
                    };
                    let mut zone = crate::dispatch::Zone {
                        tables: fixture.zone,
                        cpu: &mut prod_cpu,
                        user: &crate::sched::HardwareUserWord,
                    };
                    assert_eq!(
                        crate::dispatch::native_scheduler(
                            &mut zone,
                            &fixture.task,
                            &counters,
                            fixture.slot,
                            &mut handoff,
                        )
                        .idle_entry(&mut exec_frame, 0),
                        carrick_el1_abi::Action::Idle
                    );
                    assert!(
                        service.crossing.exec_adopted.load(Ordering::Acquire),
                        "exec leader must adopt successor after cancelled fault waiter retires"
                    );
                    assert!(
                        fixture
                            .zone
                            .spaces
                            .is_open(exec_successor_mm.unwrap().raw()),
                        "exec leader must open successor address space after cancelled fault waiter retires"
                    );
                }
            }
        }
    }
}

/// M4 (#4258 L7b.4): a run root that a host load put back on its seat faults
/// on an untouched page as the ring's own thread. The load switched its
/// registered record in, so the existing selection, which reads only the
/// slot's current record, asks the owner's supply once and never the host's
/// grant mailbox. With the home at rest the fault took the mailbox path of a
/// thread the ring owned, and the run ended on `FaultSupplyUnselected`.
#[test]
fn registered_root_first_touch_is_owner_supplied() {
    use super::resident_root_tests::{load_leader, resident_root};
    use carrick_el1::substrate::sched::NativeEntryVenue;
    use carrick_sched_core::{HomeRest, HomeRetention};

    let fixture = super::root_thread_stock_tests::slot_root();
    // `VA + 4096` is reserved in the root's VMA tree and never touched.
    fixture.tables.words[1536 + 1].store(0, Ordering::Relaxed);
    let portal = fixture.region.portal_slots();
    assert!(portal.bind_carrier(NonZeroU64::MIN));
    let home = resident_root(fixture);
    assert_eq!(fixture.zone.rest_home(fixture.slot), HomeRest::Rested(home));
    load_leader(
        fixture,
        HomeRetention::Registered(home),
        fixture.leader.generation + 4,
    );

    let venue = carrick_el1::substrate::sched::NativeEntryVenue::select_fault(
        fixture.zone,
        fixture.slot,
        &fixture.task,
    );
    let native = matches!(venue, Ok(NativeEntryVenue::NativeProcess(_)));
    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .unwrap();
    let words = fixture.tables.live(&fixture.maintenance);
    let residency = carrick_el1::cow::test_support::residency_table();
    let mailbox = carrick_el1_abi::FrameGrantMailbox::new();
    let counters = carrick_el1_abi::Counters::new();
    let supply = OwnerFaultSupply::new(portal).with_handle(handle);
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x9200_0047, // EL0 write, level-3 translation fault.
        far: VA + 4096,
        ..Default::default()
    };
    let action = carrick_el1::fault::dispatch_fault_with_prepared(
        &mut frame,
        &counters,
        core::slice::from_ref(&fixture.task),
        crate::sched::object_wait::space_access(fixture.zone, fixture.slot),
        crate::cow_resolver::native_fault_supply(
            native,
            carrick_el1::fault::GrantMailboxes::own(&mailbox),
            &supply,
        ),
        Some(carrick_el1::fault::PreparedFaultPath {
            residency: &residency,
            resolver: &mut SelectionWords(&words),
            roots: Some(fixture.region.table()),
            file_slots: Some(portal),
        }),
        &mut carrick_el1::fault::NoopCowResolver,
    );
    assert_eq!(action, carrick_el1_abi::Action::Forward);
    assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
    assert_eq!(
        (0..carrick_sched_core::ZONE_SLOTS)
            .filter(|index| portal.grant(*index).is_some_and(|slot| {
                slot.pending_fault_selection(fixture.leader.mm, VA + 4096)
                    .is_some()
            }))
            .count(),
        1,
        "the owner is asked once"
    );
    assert!(
        mailbox.claim_request().is_none(),
        "the host's grant mailbox is never asked"
    );
    assert_eq!(venue, Ok(NativeEntryVenue::NativeProcess(home.id)));
}

#[test]
fn arm_clone_tid_output_waits_for_sibling_in_flight_grant_publication() {
    use crate::mm_portal::{GuestVa, MmError, SelectionVenues, TransferIntent, TransferStep};
    use carrick_el1::fault::{NoopCowResolver, NoopPreparedResolver};
    use carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal;

    let fixture = Box::leak(Box::new(Fixture::with_page(
        0x10000,
        asid(1),
        5,
        Box::leak(Box::new(ThreadLifecyclePage::with_hatches(
            carrick_el1_abi::LifecycleHatches::ON,
        ))),
    )));
    fixture
        .page
        .publish_thread_executors(carrick_el1_abi::ThreadExecutors::Siblings);
    // `VA + 4096` is reserved in the VMA tree (`VA..VA + 8192`), but its
    // Stage-1 leaf is not yet resident while sibling B's grant is in flight.
    fixture.tables.words[1536 + 1].store(0, Ordering::Relaxed);
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    assert!(fixture.control.publish_visible_tid(41));
    let child_control = Box::leak(Box::new(ThreadControlSlot::new()));
    let stocked_entry = fixture
        .page
        .stock(
            0,
            carrick_el1_abi::EntryIdentity {
                tid: 43,
                visible_tid: 43,
                thread_serial: 103,
                birth: carrick_core_abi::entry::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(11).unwrap(),
                ),
                uid_credit: 1,
            },
        )
        .unwrap();
    fixture
        .page
        .bind_control_address(stocked_entry, child_control as *const _ as u64)
        .unwrap();
    let mut service = fixture.process_service();
    fixture
        .enter(
            fixture.control,
            fixture_ttbr0(fixture),
            &mut service,
            |_| (),
        )
        .unwrap();
    let portal_slots = fixture.region.portal_slots();
    assert!(portal_slots.bind_carrier(NonZeroU64::MIN));

    let mm_key = fixture.task.mm.key.load(Ordering::Acquire);
    let sibling_slot = SlotId::new(1);
    fixture
        .zone
        .drive(sibling_slot, 1, &carrick_sched_core::OwedPasses::new());
    fixture.zone.publish_slot(
        sibling_slot,
        1,
        Some(1),
        2,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(sibling_slot);
    fixture.zone.install_space(sibling_slot, mm_key).unwrap();
    let _sibling_control = host_born_sibling(fixture, 42);
    run_as_leader(fixture);

    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .expect("leader must obtain admitted MM handle");
    let mm_portal = crate::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    );

    let tid_words = carrick_test_support::GuestUserBuffer::from_values(&[11i32, 22]);
    let parent_tid_va = tid_words.arg_at(0);
    let child_tid_va = tid_words.arg_at(4);
    let non_resident_tid_va = VA + 4096;
    let child_stack = VA + 0x1000;
    // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
    // CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID
    let clone_flags: u64 = 0x0135_0f00;
    let mut clone_frame = carrick_el1_abi::TrapFrame {
        elr: 0x402000,
        ..Default::default()
    };
    clone_frame.x[0] = clone_flags;
    clone_frame.x[1] = child_stack;
    clone_frame.x[2] = parent_tid_va;
    clone_frame.x[3] = 0;
    clone_frame.x[4] = child_tid_va;
    clone_frame.x[8] = 220; // SYS_clone

    // 1. Before the 2 MiB stack block page `VA + 4096` is resident in Stage-1,
    // EL1 `serve_clone` faults in `TidOutput::capture` and forwards `clone` to
    // the host.
    crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(true, Ordering::Relaxed));
    let forwarded = arm_call(fixture, fixture.control, &mut service, &mut clone_frame);
    crate::file::SIMULATE_COPY_FAULT.with(|fault| fault.store(false, Ordering::Relaxed));
    assert_eq!(
        forwarded.unwrap(),
        carrick_personality_linux::dispatch::CompletionRoute::Forward,
        "non-resident clone TID output in a valid VMA must forward to the host owner path"
    );

    // 2. On the host, `CloneTidOutputTransaction::capture` reads the TID output
    // address through `MmPortal::select`. When sibling B acquires the
    // reservation root lock while thread A's transfer is between `authorize`
    // and `Supply` planning (the exact window at `MmPortal::select` line 648),
    // `select` must return `Err(MmError::Wait(PortalOwnerWait { cause: Reservations, .. }))`
    // rather than `Err(MmError::Busy)` or `EFAULT`.
    let sibling_access = crate::sched::object_wait::space_access(fixture.zone, sibling_slot);
    let index = sibling_access.find(handle.mm().raw()).unwrap();
    let residency = Box::leak(crate::mm_portal::test_support::residency());
    let words = fixture.tables.live(&fixture.maintenance);
    let transfer = mm_portal
        .begin(
            handle,
            GuestVa::new(non_resident_tid_va),
            core::mem::size_of::<i32>() as u64,
            TransferIntent::UserRead,
            0,
        )
        .unwrap();

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (released_tx, released_rx) = std::sync::mpsc::channel();
    struct ReleaseSiblingOnDrop(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseSiblingOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }
    struct LockRootOnTranslate<'a, W> {
        inner: &'a W,
        ready_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        locked_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<Result<(), String>>>>,
    }
    impl<W: LiveDescriptorWords> LiveDescriptorWords for LockRootOnTranslate<'_, W> {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            let value = self.inner.load(pa)?;
            if value == 0
                && let Some(tx) = self.ready_tx.lock().unwrap().take()
            {
                let _ = tx.send(());
                if let Some(rx) = self.locked_rx.lock().unwrap().take() {
                    rx.recv_timeout(std::time::Duration::from_secs(5))
                        .expect("timed out waiting for sibling to lock root during clone transfer")
                        .expect("sibling failed to lock root during clone transfer");
                }
            }
            Ok(value)
        }
        fn compare_exchange(
            &self,
            pa: u64,
            current: u64,
            new: u64,
        ) -> Result<bool, DescriptorRefusal> {
            self.inner.compare_exchange(pa, current, new)
        }
        fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
            self.inner.store_unlinked(pa, value)
        }
        fn publish_barrier(&self) {
            self.inner.publish_barrier();
        }
        fn invalidate_range(&self, va: u64, len: u64) {
            self.inner.invalidate_range(va, len);
        }
    }

    let table = fixture.region.table();
    let zone = fixture.zone;
    let counters = carrick_el1_abi::Counters::new();
    let mut cpu = crate::sched::FakeCpu::default();
    std::thread::scope(|scope| {
        let mut release_guard = ReleaseSiblingOnDrop(Some(release_tx));
        let sibling_thread = scope.spawn(move || {
            if ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_err()
            {
                return;
            }
            let lock_result = table
                .lock_in(
                    crate::sched::object_wait::space_access(zone, sibling_slot),
                    index.index(),
                    handle.mm(),
                    u32::from(sibling_slot.raw()),
                )
                .map_err(|err| format!("{err:?}"));
            let held_root = match lock_result {
                Ok(guard) => {
                    let _ = locked_tx.send(Ok(()));
                    guard
                }
                Err(err) => {
                    let _ = locked_tx.send(Err(err));
                    return;
                }
            };
            let wait_res = release_rx.recv_timeout(std::time::Duration::from_secs(5));
            drop(held_root);
            let _ = released_tx.send(wait_res);
        });

        let hook_words = LockRootOnTranslate {
            inner: &words,
            ready_tx: std::sync::Mutex::new(Some(ready_tx)),
            locked_rx: std::sync::Mutex::new(Some(locked_rx)),
        };
        let step = mm_portal.select(
            &transfer,
            &hook_words,
            SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency,
                slot: u32::from(fixture.slot.raw()),
            },
        );
        let Err(MmError::Wait(wait)) = step else {
            panic!(
                "clone TID transfer must wait on sibling's in-flight grant reservation root instead of returning Busy/EFAULT: {step:?}"
            );
        };
        assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
        assert_eq!(wait.handle(), handle);

        fixture.task.linux.mark_pending_host_work();
        assert_eq!(
            crate::cow_resolver::park_fault_owner_wait(
                fixture.zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut cpu,
                &crate::sched::HardwareUserWord,
                &mut clone_frame,
                wait,
            ),
            Some(carrick_el1_abi::Action::Idle)
        );
        assert!(fixture.task.linux.take_host_work_doorbell().is_some());
        assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);

        // Sibling B finishes publishing the 2 MiB stack grant leaf and releases
        // the reservation root lock.
        fixture.tables.words[1536 + 1].store(
            (IPA + 4096) | crate::mm_portal::test_support::RW,
            Ordering::Release,
        );
        release_guard
            .0
            .take()
            .unwrap()
            .send(())
            .expect("sibling thread exited before release signal");
        released_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("timed out waiting for sibling thread to release reservation root")
            .expect("sibling thread timed out waiting for clone waiter to park");
        sibling_thread.join().unwrap();
    });

    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        1,
        "sibling grant publication must wake the parked clone thread onto its slot"
    );
    let mut handoff = None;
    let mut prod_cpu = ProductionResumeCpu {
        inner: cpu,
        zone: fixture.zone,
        task: &fixture.task,
        service: &mut service,
    };
    let mut zone_view = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut prod_cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut zone_view,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff,
        )
        .idle_entry(&mut clone_frame, 0),
        carrick_el1_abi::Action::Served
    );
    let record = fixture.zone.slot(fixture.slot).current().unwrap();
    assert!(!fixture.zone.record(record).has_object_operation());
    assert_eq!(
        fixture.zone.release_current(
            fixture.slot,
            record,
            &carrick_sched_core::ShortLockSpin,
            &carrick_sched_core::OwedPasses::new(),
        ),
        carrick_sched_core::CurrentRelease::Released
    );
    fixture.zone.release_space(sibling_slot);

    // 3. Redispatching `clone` after sibling B's grant publication now selects
    // the resident page on the host portal AND completes in EL1, writing the
    // new child's visible TID to both `parent_tid_addr` and `child_tid_addr`.
    assert!(matches!(
        mm_portal.select(
            &transfer,
            &words,
            SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency,
                slot: u32::from(fixture.slot.raw()),
            },
        ),
        Ok(TransferStep::Selected(_))
    ));
    assert_eq!(
        arm_call(fixture, fixture.control, &mut service, &mut clone_frame).unwrap(),
        carrick_personality_linux::dispatch::CompletionRoute::WithWork,
        "redispatched clone must succeed once sibling grant publication is resident"
    );
    let child_visible_tid = i32::try_from(clone_frame.x[0] as i64)
        .expect("clone return value must be a positive visible TID");
    assert!(
        child_visible_tid > 0,
        "clone must not fail with EFAULT (-14): got {child_visible_tid}"
    );
    assert_eq!(tid_words.get::<i32>(0), child_visible_tid);
    assert_eq!(tid_words.get::<i32>(1), child_visible_tid);
}

/// #898: interleave reservation admission and first touch, as the signed
/// fixture does. Count published physical-supply selections, not mmap calls
/// or synthetic reservation-tree visits. Every selection is settled through
/// the production grant authenticator and descriptor executor before continuing.
#[test]
#[ignore = "tracks the open #898 service budget; un-ignored by the layer that completes the native supply path"]
fn anonymous_reservation_first_touch_service_budget() {
    let observations = [64, 256, 1024].map(|count| (count, reservation_supply_requests(count)));
    for &(count, requests) in &observations {
        eprintln!("anonymous-reservations count={count} backing_requests={requests}");
    }
    for pair in observations.windows(2) {
        let added = pair[1].0 - pair[0].0;
        let requests = pair[1].1.saturating_sub(pair[0].1);
        // Each supply requires at least one host exit. This is a necessary
        // lower-layer consequence of the signed <0.125 host-exit slope,
        // not a replacement for that full exit-population assertion.
        assert!(
            requests * 8 < added,
            "physical supply grows per reservation: {:?}; delta={requests}/{added}, required <1/8",
            observations,
        );
    }
}

// This venue also supports the existing prepared-stock adoption mechanism,
// so a repaired supplier can spend earlier stock without changing the witness.
struct ReservationSupplyMemory<'a> {
    tables: &'a crate::mm_portal::test_support::Tables,
    residency: &'a carrick_el1_abi::FrameGrantResidencyTable,
}
impl carrick_el1::memory::AnonymousBackingProbe for ReservationSupplyMemory<'_> {
    fn backing(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> carrick_el1::memory::Stage1Backing {
        let maintenance = CallerInvalidatesAsid;
        FixtureMapping {
            words: &self.tables.live(&maintenance),
            residency: self.residency,
        }
        .backing(root, va, len)
    }
    fn stock_span(
        &mut self,
        mm: ReservationMm,
        va: UserVa,
    ) -> Option<carrick_guest_arch::UserRange> {
        let page = self.residency.lookup(mm.raw(), va.raw())?;
        carrick_guest_arch::UserRange::checked(
            UserVa::new(page.identity.semantic_base),
            carrick_guest_arch::GuestLen::new(page.identity.len),
        )
    }
}
impl carrick_el1::memory::AnonymousPermissionEditor for ReservationSupplyMemory<'_> {
    fn protect_and_invalidate(
        &mut self,
        root: carrick_guest_arch::AddressSpaceRegister,
        edit: carrick_mmu_core::aarch64::GuestPermissionEdit,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestPermissionEditError> {
        assert_eq!(root.raw() & AARCH64_ROOT_ADDRESS_MASK, self.tables.base);
        // SAFETY: retained aligned atomic table arena, under the production
        // anonymous owner's exclusive editor. No hardware TLB exists here.
        unsafe {
            carrick_mmu_core::aarch64::protect_existing_el1_private_pages(
                self.tables.words.as_ptr().cast_mut(),
                self.tables.base,
                self.tables.words.len() * 8,
                None,
                edit,
            )
        }
        .map(|_| ())
    }
}
impl carrick_el1::memory::AnonymousRetirementEditor for ReservationSupplyMemory<'_> {
    fn retire_and_invalidate(
        &mut self,
        mm: ReservationMm,
        root: carrick_guest_arch::AddressSpaceRegister,
        va: UserVa,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<(), carrick_mmu_core::aarch64::GuestRetirementError> {
        let maintenance = CallerInvalidatesAsid;
        FixtureMapping {
            words: &self.tables.live(&maintenance),
            residency: self.residency,
        }
        .retire_and_invalidate(mm, root, va, len)
    }
}
impl carrick_el1::fault::PreparedPageResolver for ReservationSupplyMemory<'_> {
    fn select_backing_window(
        &mut self,
        root: u64,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<
        carrick_el1_abi::PortalGrantWindow,
        carrick_mmu_core::descriptor_refusal::DescriptorRefusal,
    > {
        let maintenance = CallerInvalidatesAsid;
        SelectionWords(&self.tables.live(&maintenance)).select_backing_window(root, window)
    }
    fn commit_prepared(
        &mut self,
        root: u64,
        va: u64,
        ipa: u64,
        access: carrick_mmu_core::aarch64::LeafAccess,
    ) -> Result<
        carrick_mmu_core::aarch64::GuestPreparedCommit,
        carrick_mmu_core::aarch64::GuestPreparedCommitError,
    > {
        assert_eq!(root & AARCH64_ROOT_ADDRESS_MASK, self.tables.base);
        // SAFETY: retained aligned atomic table arena, under the production
        // fault owner's exclusive editor. No hardware TLB exists here.
        unsafe {
            carrick_mmu_core::aarch64::commit_existing_el1_prepared_page(
                self.tables.words.as_ptr().cast_mut(),
                self.tables.base,
                self.tables.words.len() * 8,
                None,
                va,
                ipa,
                access,
            )
        }
    }
}

fn reservation_supply_requests(count: usize) -> usize {
    use crate::mm_portal::test_support::{IPA, ROOT, Region, Tables, admit, nodes, residency};
    use carrick_el1::fault::{NoopCowResolver, PreparedFaultPath};
    use carrick_el1_abi::{CurrentTask, FrameGrantMailbox, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, PageSpan,
        TableGrants,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
    let region = Region::new();
    let spaces = carrick_sched_core::AddressSpaces::new();
    let mm = admit(&region, &spaces, 77, ROOT, 1, 0);
    let access =
        carrick_sched_core::spaces::notification::SpaceAccess::<Aarch64ParkedContext>::source_free_with_context(&spaces);
    let task = CurrentTask::new();
    task.execution.task.store(1, Ordering::Release);
    task.mm.thread_generation.store(1, Ordering::Release);
    task.mm.key.store(mm.raw(), Ordering::Release);
    let view = nodes(&region);
    let owner = crate::mm_portal::MmPortal::new(NonZeroU64::MIN, region.table(), &spaces, &view);
    let slots = region.portal_slots();
    assert!(slots.bind_carrier(NonZeroU64::MIN));
    let tables = Tables::new(ROOT, IPA, 0);
    // Supply table storage ahead of time so this witness isolates backing
    // demand. 1024 mappings of 1/2/3/4 pages occupy five L3 tables.
    for index in 0..6 {
        tables.words[1024 + index].store((ROOT + (3 + index as u64) * 4096) | 3, Ordering::Release);
    }
    let maintenance = CallerInvalidatesAsid;
    let words = tables.live(&maintenance);
    let residency = residency();
    let counters = carrick_el1_abi::Counters::default();
    let mailbox = FrameGrantMailbox::new();
    let mut requests = 0;
    let mut mappings = Vec::new();
    for index in 0..count {
        let len = ((index % 4) + 1) as u64 * 4096;
        let mut frame = TrapFrame::default();
        frame.x[8] = 222;
        frame.x[..6].copy_from_slice(&[0, len, 3, 0x22, u64::MAX, 0]);
        assert_eq!(
            carrick_el1::memory::serve_delegated_anonymous(
                &mut frame,
                &counters,
                &task,
                access,
                region.table(),
                &mut ReservationSupplyMemory {
                    tables: &tables,
                    residency: &residency
                },
                None,
            ),
            carrick_el1::memory::DelegatedAnonymous::Served,
            "mmap index={index} counters={counters:?}",
        );
        let va = frame.x[0];
        assert_eq!(va % 4096, 0);
        assert!(va < crate::mm_portal::test_support::VA + 6 * 512 * 4096);
        frame.esr = 0x92000046; // EL0 write translation fault.
        frame.far = va;
        let supply = OwnerFaultSupply::new(slots);
        let action = carrick_el1::fault::dispatch_fault_with_prepared(
            &mut frame,
            &counters,
            core::slice::from_ref(&task),
            access,
            crate::cow_resolver::native_fault_supply(
                true,
                carrick_el1::fault::GrantMailboxes::own(&mailbox),
                &supply,
            ),
            Some(PreparedFaultPath {
                residency: &residency,
                resolver: &mut ReservationSupplyMemory {
                    tables: &tables,
                    residency: &residency,
                },
                roots: Some(region.table()),
                file_slots: Some(slots),
            }),
            &mut NoopCowResolver,
        );
        if action == carrick_el1_abi::Action::Forward {
            assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
            let slot = slots.grant(0).unwrap();
            let (_, window) = slot.pending_fault_selection(mm.raw(), va).unwrap();
            requests += 1;
            let id = NonZeroU64::new(index as u64 + 1).unwrap();
            let txn = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: NonZeroU64::new(mm.raw()).unwrap(),
                    generation: window.operation.sequence,
                },
                root: SubstrateGpa(ROOT),
                op: DescriptorOp::Prepare {
                    publication: GuestLeafPublication {
                        va: window.range.start(),
                        ipa: IPA + index as u64 * 0x200000,
                        len: window.range.len(),
                        writable: true,
                        executable: false,
                    },
                    resident: PageSpan::new(va, 4096),
                    backing: BackingIdentity {
                        frame_id: id,
                        mapping_id: id,
                        owner_generation: id,
                        inventory_revision: id,
                    },
                },
                tables: TableGrants::NONE,
            };
            assert!(slot.submit(window, &txn));
            let receipt =
                carrick_core::mm::frames::serve_grant(&owner, slot, &words, &residency, 0, || {})
                    .unwrap()
                    .unwrap();
            assert!(
                matches!(receipt.outcome, DescriptorOutcome::Applied(_)),
                "{receipt:?}"
            );
            assert!(slot.take_receipt(window, &txn).is_some());
        } else {
            assert_eq!(action, carrick_el1_abi::Action::Served);
        }
        assert!(residency.is_guest_committed(mm.raw(), va));
        let descriptor = leaf(&words, ROOT, va);
        assert_ne!(descriptor & 1, 0);
        mappings.push((va, descriptor));
    }
    // Later grants cannot replace or alias an earlier reservation's private
    // frame. Real bytes/VM execution remain the signed fixture's obligation.
    let mut physical = std::collections::BTreeSet::new();
    for (va, descriptor) in mappings {
        assert_eq!(leaf(&words, ROOT, va), descriptor);
        assert!(physical.insert(descriptor & AARCH64_ROOT_ADDRESS_MASK));
    }
    requests
}

/// A declined-fault signal admission that meets an owner-memory dependency
/// (#1044 `NativeProcessError::OwnerWait`) is contention, not a fault and not
/// a carrier invariant. The production classifier keeps the retained
/// host-classified payload and hands back the real owner receipt; the
/// `dispatch_fault` composition parks the faulting thread on the owner's
/// release notification, the release wakes it, and production resumption
/// reruns the exact faulting instruction with the payload still retained.
#[test]
fn declined_fault_owner_wait_parks_on_owner_and_reruns_with_retained_fault() {
    use carrick_el1::fault::{GrantMailboxes, NoopCowResolver, PreparedFaultPath};
    use carrick_signal_core::policy::Signal;
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    fixture.zone.spaces.set_idle_ttbr(0x30000);
    let sibling_slot = SlotId::new(1);
    fixture
        .zone
        .drive(sibling_slot, 1, &carrick_sched_core::OwedPasses::new());
    fixture.zone.publish_slot(
        sibling_slot,
        1,
        Some(1),
        2,
        &carrick_sched_core::OwedPasses::new(),
    );
    fixture.zone.enter_guest(sibling_slot);
    fixture.zone.install_space(sibling_slot, 1).unwrap();
    let (_, sibling) =
        imported_thread_on_slot(fixture, sibling_slot, |identity| identity.affinity = 2);
    let mut service = fixture.process_service();
    let portal = fixture.region.portal_slots();
    crate::aarch64_process::test_fault_lane::set(Some(portal));
    assert!(portal.bind_carrier(NonZeroU64::MIN));
    assert_eq!(fixture.page.live(), 2, "two live threads share the MM");
    assert!(fixture.zone.live(sibling).is_some());
    let mut cpu = crate::sched::FakeCpu::default();
    let handle = crate::cow_resolver::admitted_fault_mm_handle(
        fixture.zone,
        fixture.region.table(),
        NonZeroU64::MIN,
        fixture.slot,
        &fixture.task,
    )
    .expect("admitted reservation root must supply the exact MM handle");
    let access = crate::sched::object_wait::space_access(fixture.zone, fixture.slot);
    let index = access.find(handle.mm().raw()).unwrap();
    let residency = carrick_el1::cow::test_support::residency_table();
    let words = fixture.tables.live(&fixture.maintenance);
    let counters = carrick_el1_abi::Counters::new();
    let mailbox = carrick_el1_abi::FrameGrantMailbox::new();
    let mut frame = carrick_el1_abi::TrapFrame {
        esr: 0x92000046,
        far: VA + 8,
        elr: 0x401234,
        ..Default::default()
    };
    frame.x[3] = 0x7abc;
    // The host classified this thread's fault; delivery is still pending.
    fixture
        .control
        .publish_synchronous_fault(Signal::SEGV, 1, VA + 8);

    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (released_tx, released_rx) = std::sync::mpsc::channel();
    struct ReleaseSiblingOnDrop(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseSiblingOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }
    let table = fixture.region.table();
    let zone = fixture.zone;
    std::thread::scope(|scope| {
        let mut release_guard = ReleaseSiblingOnDrop(Some(release_tx));
        let holder = scope.spawn(move || {
            let held_root = match table.lock_in(
                crate::sched::object_wait::space_access(zone, sibling_slot),
                index.index(),
                handle.mm(),
                u32::from(sibling_slot.raw()),
            ) {
                Ok(guard) => {
                    let _ = locked_tx.send(Ok(()));
                    guard
                }
                Err(error) => {
                    let _ = locked_tx.send(Err(format!("{error:?}")));
                    return;
                }
            };
            let waited = release_rx.recv_timeout(std::time::Duration::from_secs(5));
            drop(held_root);
            let _ = released_tx.send(waited);
        });
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("timed out waiting for the sibling to hold the owner")
            .expect("sibling failed to hold the owner");
        // Obtain the genuine owner receipt the sibling's custody produces.
        let supply = OwnerFaultSupply::new(portal).with_handle(handle);
        assert_eq!(
            carrick_el1::fault::dispatch_fault_with_prepared(
                &mut frame,
                &counters,
                core::slice::from_ref(&fixture.task),
                access,
                crate::cow_resolver::native_fault_supply(
                    false,
                    GrantMailboxes::own(&mailbox),
                    &supply,
                ),
                Some(PreparedFaultPath {
                    residency: &residency,
                    resolver: &mut SelectionWords(&words),
                    roots: Some(fixture.region.table()),
                    file_slots: Some(portal),
                }),
                &mut NoopCowResolver,
            ),
            carrick_el1_abi::Action::Forward
        );
        let OwnerFaultSupplyOutcome::Wait(wait) = supply.outcome() else {
            panic!("held owner must yield a wait: {:?}", supply.outcome());
        };

        // Production classifier: OwnerWait is Forward plus the receipt,
        // never a carrier invariant and never a consumed or defaulted fault.
        let mut declined_wait = None;
        assert_eq!(
            crate::dispatch::declined_fault_admission_result(
                Err(NativeProcessError::OwnerWait(wait)),
                &mut declined_wait,
            ),
            Ok(carrick_el1_abi::Action::Forward)
        );
        assert_eq!(declined_wait, Some(wait));
        assert_eq!(
            fixture.control.synchronous_fault(),
            Some((Signal::SEGV, 1, VA + 8, false)),
            "owner contention must neither consume nor default the fault"
        );

        // `dispatch_fault` parks on that receipt exactly as for a supply wait.
        fixture.task.linux.mark_pending_host_work();
        assert_eq!(
            crate::cow_resolver::park_fault_owner_wait(
                fixture.zone,
                &fixture.task,
                &counters,
                fixture.slot,
                &mut cpu,
                &crate::sched::HardwareUserWord,
                &mut frame,
                declined_wait.take().unwrap(),
            ),
            Some(carrick_el1_abi::Action::Idle),
            "the waiter releases its execution lease while the owner holds"
        );
        assert!(fixture.task.linux.take_host_work_doorbell().is_some());
        assert_eq!(fixture.zone.slot(fixture.slot).current(), None);
        assert_eq!(fixture.zone.slot(fixture.slot).queued(), 0);
        release_guard
            .0
            .take()
            .unwrap()
            .send(())
            .expect("holder exited before release");
        released_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("timed out waiting for the holder to release")
            .expect("holder timed out before the waiter parked");
        holder.join().unwrap();
    });
    assert_eq!(
        fixture.zone.slot(fixture.slot).queued(),
        1,
        "the owner's release must wake the parked fault waiter"
    );
    assert_eq!(fixture.task.service_notice.take().unwrap(), None);
    let mut handoff = None;
    let mut prod_cpu = ProductionResumeCpu {
        inner: cpu,
        zone: fixture.zone,
        task: &fixture.task,
        service: &mut service,
    };
    let mut sched_zone = crate::dispatch::Zone {
        tables: fixture.zone,
        cpu: &mut prod_cpu,
        user: &crate::sched::HardwareUserWord,
    };
    assert_eq!(
        crate::dispatch::native_scheduler(
            &mut sched_zone,
            &fixture.task,
            &counters,
            fixture.slot,
            &mut handoff,
        )
        .idle_entry(&mut frame, 0),
        carrick_el1_abi::Action::Served
    );
    let record = fixture.zone.slot(fixture.slot).current().unwrap();
    assert!(
        !fixture.zone.record(record).has_object_operation(),
        "resumption consumes the owner-wait operation"
    );
    assert_eq!(frame.elr, 0x401234, "rerun the exact faulting instruction");
    assert_eq!(frame.x[3], 0x7abc, "with the exact fault registers");
    assert_eq!(
        fixture.control.synchronous_fault(),
        Some((Signal::SEGV, 1, VA + 8, false)),
        "the retained fault survives the wait for the rerun to deliver"
    );
    assert_eq!(
        fixture.zone.release_current(
            fixture.slot,
            record,
            &carrick_sched_core::ShortLockSpin,
            &carrick_sched_core::OwedPasses::new(),
        ),
        carrick_sched_core::CurrentRelease::Released
    );
}

#[test]
fn unmanaged_thread_birth_reusing_freed_record_does_not_observe_stale_mm() {
    let fixture = Box::leak(Box::new(Fixture::new(0x10000, asid(1))));
    assert!(fixture.control.publish_visible_tid(41));

    let stale_record = fixture
        .zone
        .alloc_record(carrick_sched_core::ThreadIdentity {
            tid: 90,
            serial: 190,
            mm: 99,
            file_table: 9,
            generation: 1,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: 0,
            control_slot: 0,
        })
        .unwrap();
    unsafe {
        *fixture.zone.record(stale_record).ctx_mut() =
            Aarch64ParkedContext::from_register(ThreadCtx::ZERO, 0x90000, 99, 7);
    }
    fixture.zone.free_record(stale_record);

    let child_control: &'static ThreadControlSlot = Box::leak(Box::new(ThreadControlSlot::new()));
    let stocked_entry = fixture
        .page
        .stock(
            0,
            carrick_el1_abi::EntryIdentity {
                tid: 42,
                visible_tid: 42,
                thread_serial: 102,
                birth: carrick_core_abi::entry::BirthSerial::of_task(
                    carrick_sched_core::process::TaskSerial::from_raw_u64(12).unwrap(),
                ),
                uid_credit: 1,
            },
        )
        .unwrap();
    fixture
        .page
        .bind_control_address(stocked_entry, child_control as *const _ as u64)
        .unwrap();

    let mut service = fixture.process_service();
    let mut frame = carrick_el1_abi::TrapFrame::default();
    frame.x[8] = 220;
    frame.x[..6].copy_from_slice(&[0x50f00, VA + 0x1000, 0, 0, 0, 0]);
    assert!(matches!(
        arm_call(fixture, fixture.control, &mut service, &mut frame).unwrap(),
        carrick_personality_linux::dispatch::CompletionRoute::Served
            | carrick_personality_linux::dispatch::CompletionRoute::WithWork
    ));
    assert_eq!(frame.x[0], 42);

    assert_eq!(
        fixture.zone.record(stale_record).identity().tid,
        42,
        "unmanaged birth must reuse the freed record slot"
    );
    let child_address = unsafe {
        (*fixture.zone.record(stale_record).ctx_mut())
            .address_context()
            .expect("prepare_child must seed caller address context on unmanaged birth")
    };
    assert_eq!(
        child_address.mm.raw().get(),
        1,
        "reused record must carry caller MM, never a freed predecessor's MM"
    );
}

/// Native owner admission plus the full Linux entry pipeline, with only the
/// physical descriptor venue substituted. Host instruction execution below is
/// a VM-free backing check, not evidence of guest TLB or VMM execution.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn native_owner_noreserve_code_range_writes_and_executes() {
    native_owner_code_range(false);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn native_owner_whole_code_range_writes_and_executes() {
    native_owner_code_range(true);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn native_owner_code_range(whole: bool) {
    use carrick_el1::memory::AnonymousCall;
    use carrick_el1_abi::{Counters, InotifyNameCache, ReservationRange, TrapFrame};
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants,
        execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{
        GuestLeafPublication, LeafAccess, SubstrateGpa, terminal_descriptor_permits_el0,
    };
    use carrick_personality_linux::dispatch::CompletionRoute;

    const LENGTH: u64 = 256 * 1024 * 1024;
    const START: u64 = VA + 8192;
    const CODE: u64 = START + 4096;
    let page = Box::leak(Box::new(ThreadLifecyclePage::new()));
    let control = Box::leak(Box::new(ThreadControlSlot::new()));
    let fixture = Box::leak(Box::new(Fixture::with_identity_and_arena(
        0x10000,
        asid(1),
        page,
        control,
        ThreadIdentity {
            tid: 41,
            serial: 101,
            mm: 1,
            file_table: 5,
            generation: 11,
            affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
            affinity: 1,
            lifecycle_page: page as *const _ as u64,
            control_slot: control as *const _ as u64,
        },
        LENGTH + 8192,
    )));
    let words = fixture.tables.live(&fixture.maintenance);
    let residency = carrick_el1::cow::test_support::residency_table();
    let counters = Box::new(Counters::new());
    let names = Box::new(InotifyNameCache::new());
    let mut service = fixture.process_service();
    let mut invoke = |nr: u64, args: [u64; 6]| {
        let mut frame = TrapFrame::default();
        frame.x[8] = nr;
        frame.x[..6].copy_from_slice(&args);
        let mut call = AnonymousCall::new(
            carrick_core::CallOrdinal::from_raw(nr),
            args,
            0,
            fixture.slot,
            UserVa::new(0x40004),
        );
        let mut editor = FixtureMapping {
            words: &words,
            residency: &residency,
        };
        let mut venue = FixtureAnonymousVenue {
            call: &mut call,
            fixture,
            counters: &counters,
            editor: &mut editor,
            origin: carrick_core_abi::service::ServiceOrigin::Initial,
        };
        let before = counters.served[nr as usize].load(Ordering::Relaxed);
        let route = fixture
            .enter(control, fixture_ttbr0(fixture), &mut service, |process| {
                assert!(process.is_root_process(), "real native owner is admitted");
                crate::dispatch::dispatch_syscall_with_native::<
                    _,
                    crate::sched::FakeCpu,
                    crate::sched::HardwareUserWord,
                    _,
                    Aarch64ParkedContext,
                >(
                    &mut frame,
                    &counters,
                    core::slice::from_ref(&fixture.task),
                    &[],
                    &[],
                    &[],
                    &[],
                    &names,
                    None,
                    None,
                    None,
                    Some(process),
                    Some(BornInZoneSource {
                        zone: fixture.zone,
                        slot: fixture.slot,
                    }),
                    Some(&mut venue),
                    |_| core::ptr::null_mut(),
                )
            })
            .unwrap();
        assert!(
            matches!(route, CompletionRoute::Served | CompletionRoute::WithWork),
            "{route:?}"
        );
        assert_eq!(
            counters.served[nr as usize].load(Ordering::Relaxed),
            before + 1
        );
        assert_eq!(counters.forwarded[nr as usize].load(Ordering::Relaxed), 0);
        frame.x[0]
    };
    assert_eq!(invoke(222, [START, LENGTH, 0, 0x4022, u64::MAX, 0]), START);
    let (protect_start, protect_len) = if whole {
        (START, LENGTH)
    } else {
        (CODE, LENGTH - 8192)
    };
    assert_eq!(invoke(226, [protect_start, protect_len, 7, 0, 0, 0]), 0);
    let mm = ReservationMm::new(1).unwrap();
    let portal = super::super::aarch64_process::Portal::for_zone(
        NonZeroU64::MIN,
        fixture.region.table(),
        fixture.zone,
    );
    let mut rows = Vec::new();
    portal
        .root(mm, 0)
        .unwrap()
        .observe_range(
            ReservationRange::new(START, START + LENGTH).unwrap(),
            &mut |row| rows.push(row),
        )
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.protection.bits())
            .collect::<Vec<_>>(),
        if whole { vec![7] } else { vec![0, 7, 0] }
    );
    assert_eq!(
        leaf(&words, fixture_ttbr0(fixture), CODE),
        0,
        "reservation and protection allocate no backing"
    );

    // A real host executable allocation stands for one supplied physical frame.
    // Its address is used only as the fixture's IPA, never as the guest VA.
    struct CodePage(*mut libc::c_void);
    impl Drop for CodePage {
        fn drop(&mut self) {
            // SAFETY: this owns exactly one live mmap page.
            assert_eq!(unsafe { libc::munmap(self.0, 4096) }, 0);
        }
    }
    // SAFETY: fresh private host storage; Linux on this test lane permits RWX.
    let backing = CodePage(unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    });
    assert_ne!(backing.0, libc::MAP_FAILED);
    let ipa = backing.0 as u64;
    let nz = |v| NonZeroU64::new(v).unwrap();
    assert!(matches!(
        execute_descriptor_op(
            &words,
            SubstrateGpa(fixture.address.root.address().raw()),
            DescriptorOp::Prepare {
                publication: GuestLeafPublication {
                    va: CODE,
                    ipa,
                    len: 4096,
                    writable: true,
                    executable: true
                },
                resident: PageSpan::new(CODE, 4096),
                backing: BackingIdentity {
                    frame_id: nz(1),
                    mapping_id: nz(2),
                    owner_generation: nz(3),
                    inventory_revision: nz(4)
                },
            },
            &TableGrants::NONE,
            &mut InlineJournal::new(),
        ),
        DescriptorOutcome::Applied(_)
    ));
    // Exercise the resident editor as well as the untouched-range transaction.
    assert_eq!(invoke(226, [CODE, 4096, 3, 0, 0, 0]), 0);
    assert!(!terminal_descriptor_permits_el0(
        leaf(&words, fixture_ttbr0(fixture), CODE),
        LeafAccess::Execute
    ));
    assert_eq!(invoke(226, [CODE, 4096, 7, 0, 0, 0]), 0);
    let descriptor = leaf(&words, fixture_ttbr0(fixture), CODE);
    assert_eq!(descriptor & AARCH64_ROOT_ADDRESS_MASK, ipa);
    assert!(terminal_descriptor_permits_el0(
        descriptor,
        LeafAccess::Write
    ));
    assert!(terminal_descriptor_permits_el0(
        descriptor,
        LeafAccess::Execute
    ));
    // ENDBR64; mov eax,42; ret. No arguments, stack writes or external calls.
    let code = [0xf3_u8, 0x0f, 0x1e, 0xfa, 0xb8, 42, 0, 0, 0, 0xc3];
    // SAFETY: the validated translated frame is our live RWX allocation;
    // x86 instruction and data caches are coherent, and the code returns u32.
    unsafe {
        core::ptr::copy_nonoverlapping(code.as_ptr(), backing.0.cast::<u8>(), code.len());
        let run: unsafe extern "C" fn() -> u32 = core::mem::transmute(backing.0);
        assert_eq!(run(), 42);
    }
}

/// #3304: a plain kernel copy that needed a page supplied, and could not
/// prepare it (a native child's inherited copy-on-write page), fails as a
/// fault, never as an unsupported run failure. A fork child's
/// `CLONE_CHILD_SETTID` store ignores a fault, as Linux does; mapped to
/// `Unsupported` it killed every fork child that stored into an inherited
/// page (the shell row, 10 of 10 on main 0dc77a7bf7). A copy that can
/// prepare (a signal frame) matches `NeedsSupply` itself, before this.
#[test]
fn a_plain_copy_that_needed_supply_fails_as_a_fault() {
    assert_eq!(
        NativeProcessError::NeedsSupply.failure(),
        Ok(NativeFailure::Fault)
    );
    assert_eq!(
        NativeProcessError::Fault.failure(),
        Ok(NativeFailure::Fault)
    );
    // A supply request no owner took stays unsupported where it ran.
    assert_eq!(
        NativeProcessError::SupplySelected.failure(),
        Ok(NativeFailure::Unsupported)
    );
    assert_eq!(
        NativeProcessError::Unsupported.failure(),
        Ok(NativeFailure::Unsupported)
    );
}

/// The request's own reply slot, where the ring bound its fault selection
/// before park (#3393): the slot a native-service intake takes it from.
fn reply_selection_slot<'a>(
    reply: Option<carrick_guest_arch::KernelVa>,
) -> Option<&'a carrick_el1_abi::PortalGrantSlot> {
    // SAFETY: the claimed ticket retains its ring reply box until ACK.
    reply.map(|address| unsafe { &*(address.raw() as *const carrick_el1_abi::PortalGrantSlot) })
}

#[test]
fn arm_fork_waits_for_unbound_fault_selection() {
    use crate::mm_portal::NativeForkPortal;
    use crate::mm_portal::test_support::{
        IPA, ROOT, Region, Tables, VA, admit_notified, nodes, residency,
    };
    use carrick_core::mm::transaction::MmError;
    use carrick_el1_abi::{PortalForkRequest, PortalForkTableArena, PortalOperation};
    use carrick_sched_core::spaces::notification::SpaceWaitCause;

    let region = Region::new();
    let zone = region.zone();
    let parent = admit_notified(&region, 77, ROOT, 2, 0);
    let child_mm = ReservationMm::new(78).unwrap();
    let child_base = ROOT + 8 * 4096;
    let child_index = zone
        .spaces
        .publish_closed(child_mm.raw(), child_base, child_base)
        .unwrap();
    let view = nodes(&region);
    let access = crate::sched::object_wait::space_access(zone, SlotId::new(0));
    let parent_index = zone.spaces.find(parent.raw()).unwrap();
    let tables = Tables::new(ROOT, IPA, 1);
    let words = tables.live(&CallerInvalidatesAsid);

    // A sibling on CPU 1 faults before fork publication. Stop at the
    // production policy return, before any lane-to-reply transfer.
    let slots = region.portal_slots();
    assert!(slots.bind_carrier(NonZeroU64::MIN));
    let supply = OwnerFaultSupply::new(slots);
    let tasks = [CurrentTask::new(), CurrentTask::new()];
    tasks[1].mm.key.store(parent.raw(), Ordering::Release);
    let mut frame = carrick_el1_abi::TrapFrame {
        slot: 1,
        far: VA + 4096,
        esr: 0x92000046,
        ..Default::default()
    };
    assert_eq!(
        carrick_el1::fault::dispatch_fault_with_prepared(
            &mut frame,
            &carrick_el1_abi::Counters::default(),
            &tasks,
            crate::sched::object_wait::space_access(zone, SlotId::new(1)),
            carrick_el1::fault::FaultSupply::Owner(&supply),
            Some(carrick_el1::fault::PreparedFaultPath {
                residency: &residency(),
                resolver: &mut SelectionWords(&words),
                roots: Some(region.table()),
                file_slots: Some(slots),
            }),
            &mut carrick_el1::fault::NoopCowResolver,
        ),
        carrick_el1_abi::Action::Forward
    );
    assert_eq!(supply.outcome(), OwnerFaultSupplyOutcome::Selected);
    let lane = slots.grant(1).unwrap();
    let (sequence, _) = lane
        .pending_fault_selection(parent.raw(), frame.far)
        .unwrap();

    let release = carrick_core::mm::reservation::RootReleaseVenue::new(
        region.table(),
        access.venue().unwrap(),
    )
    .unwrap();
    let mut root = release
        .lock_el1_resolved(parent_index.index(), parent, &view, 0)
        .unwrap();
    region
        .table()
        .publish(child_index.index(), child_mm, root.layout())
        .unwrap();
    let request = PortalForkRequest {
        operation: PortalOperation {
            carrier: NonZeroU64::MIN,
            mm: parent,
            incarnation: NonZeroU64::new(root.incarnation().raw()).unwrap(),
            sequence: root.next_transfer_sequence().unwrap(),
        },
        parent_generation: root.generation(),
        child_mm,
        child_tables: PortalForkTableArena::new(child_base, 8 * 4096).unwrap(),
        parent_tables: PortalForkTableArena::new(ROOT + 16 * 4096, 8 * 4096).unwrap(),
        kernel_control_ipa: 0xa000_0000,
    };
    drop(root);
    let portal =
        crate::mm_portal::MmPortal::new(NonZeroU64::MIN, region.table(), &zone.spaces, &view)
            .with_zone(zone)
            .unwrap();
    let pool = carrick_el1_abi::CowGrantPool::new();
    let prepare = || {
        let scratch = portal.census_fork(request, &words, 0).unwrap();
        portal
            .prepare_fork(request, scratch, &words, &pool, 0)
            .unwrap()
    };
    let plan = prepare();

    let original = tables.words[1536].load(Ordering::Acquire);
    let wait = match portal.publish_fork(plan, &words, 0) {
        Err(MmError::Wait(wait)) => wait,
        Err(error) => panic!("a fork over an unbound fault selection returned {error:?}"),
        Ok(_) => panic!("a fork published over an unbound fault selection"),
    };
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Selection);
    assert_eq!(wait.handle().mm(), parent);
    assert_eq!(tables.words[1536].load(Ordering::Acquire), original);
    assert!(portal.admitted_handle(child_mm, 0).is_err());
    let mm = NonZeroU64::new(parent.raw()).unwrap();
    let source = zone.space_entry(mm).unwrap().live_notifications().unwrap();
    assert_eq!(
        source.observe(SpaceWaitCause::Selection).revision(),
        wait.revision()
    );
    assert!(lane.withdraw_native_demand(parent.raw(), sequence));
    zone.release_bound_selection(mm, access.venue().unwrap())
        .unwrap();
    assert!(source.observe(SpaceWaitCause::Selection).revision() > wait.revision());
    let mut fork = portal.publish_fork(prepare(), &words, 0).unwrap();
    fork.commit(&portal, 0).unwrap();
    assert_eq!(portal.admitted_handle(child_mm, 0).unwrap().mm(), child_mm);
}
