#![allow(clippy::unwrap_used)]

use super::*;
use carrick_el1_abi::{ForkStockKind, VforkBorrower, VforkLifecycleKind};
use carrick_hal::fork_stock::crossing::{
    ForkStockCrossing, SettlementKind, serve_fork_stock_crossing,
};

/// The stopped lane every row uses: CPU 3, MM 5 installed under this TTBR0.
const CPU: u32 = 3;
const TTBR0: u64 = (4 << 48) | 0x90000;

/// A carrier whose ISA half is [`StoppedForkCrossing`] and whose custody
/// steps only record that they ran: a refusal row must leave `steps` empty.
struct Recorder<'a> {
    stopped: StoppedForkCrossing<'a>,
    steps: Vec<&'static str>,
}

impl ForkStockCrossing for Recorder<'_> {
    type Error = core::convert::Infallible;
    type Served = ForkStockReply;

    fn execution(&mut self) -> Result<Option<GrantExecution>, Self::Error> {
        Ok(self.stopped.execution())
    }
    fn tag(&mut self) -> Result<Option<u64>, Self::Error> {
        Ok(self.stopped.tag())
    }
    fn unrouted(&mut self, _: Option<u64>) -> Result<ForkStockReply, Self::Error> {
        Ok(self.stopped.unrouted())
    }
    fn unauthenticated(&mut self, route: ForkStockRoute) -> Result<ForkStockReply, Self::Error> {
        Ok(self.stopped.refuse_unauthenticated(route))
    }
    fn loan(&mut self, _: GrantExecution) -> Result<ForkStockReply, Self::Error> {
        self.steps.push("loan");
        Ok(ForkStockReply::SUCCESS)
    }
    fn descriptor(&mut self, _: GrantExecution) -> Result<ForkStockReply, Self::Error> {
        self.steps.push("descriptor");
        Ok(ForkStockReply::SUCCESS)
    }
    fn reserve(&mut self, _: GrantExecution) -> Result<ForkStockReply, Self::Error> {
        self.steps.push("reserve");
        Ok(ForkStockReply::SUCCESS)
    }
    fn settle(
        &mut self,
        _: GrantExecution,
        _: SettlementKind,
    ) -> Result<ForkStockReply, Self::Error> {
        self.steps.push("settle");
        Ok(ForkStockReply::SUCCESS)
    }
    fn vfork_lifecycle(
        &mut self,
        _: GrantExecution,
        _: VforkLifecycleKind,
    ) -> Result<ForkStockReply, Self::Error> {
        self.steps.push("vfork");
        Ok(ForkStockReply::SUCCESS)
    }
    fn publish_settled(
        &mut self,
        _: GrantExecution,
        _: &ForkStockReply,
    ) -> Result<(), Self::Error> {
        self.steps.push("publish");
        Ok(())
    }
}

/// A retained ABI region whose CPU 3 runs MM 5's issued root under
/// [`TTBR0`], as `stopped_abi`'s own root-exit row builds it.
fn stopped_lane(storage: &mut carrick_test_support::TestEl1Region) -> *mut u8 {
    let ptr = storage.as_mut_ptr();
    // SAFETY: the zeroed, aligned EL1 region `storage` owns.
    unsafe { crate::stopped_abi::test_lane::stopped_lane(ptr, CPU, 5, TTBR0) };
    ptr
}

/// The usable base of `cpu`'s EL1 stack, and its offset in the region.
fn stack_record(cpu: u32) -> (carrick_guest_arch::KernelVa, usize) {
    let address = carrick_el1_abi::stack_slot_usable_base(cpu as usize);
    (
        carrick_guest_arch::KernelVa::new(address),
        (address - carrick_el1_abi::EL1_REGION_BASE) as usize,
    )
}

/// `record`'s wire words.
fn words<T: Copy, const N: usize>(record: &T) -> [u64; N] {
    assert_eq!(core::mem::size_of::<T>(), N * 8);
    // SAFETY: `T` is an all-words wire record of exactly `N` words.
    unsafe { core::ptr::read((record as *const T).cast::<[u64; N]>()) }
}

/// Each routed record, pending, and the same record refused as an
/// unauthenticated crossing must refuse it.
fn routed_records() -> Vec<(ForkStockRoute, [u64; 24], [u64; 24])> {
    fn pad<const N: usize>(words: [u64; N]) -> [u64; 24] {
        let mut padded = [0; 24];
        padded[..N].copy_from_slice(&words);
        padded
    }
    let mut rows = Vec::new();

    let mut loan = [0; 24];
    loan[0] = ForkStockKind::Loan.word();
    let mut refused = ForkStockExchange::from_raw_words(loan);
    assert!(refused.refuse(ForkStockRefusal::Stale));
    rows.push((ForkStockRoute::Loan, loan, refused.raw_words()));

    for (route, kind) in [
        (ForkStockRoute::Reserve, ForkStockKind::Reserve),
        (
            ForkStockRoute::Settle(SettlementKind::Commit),
            ForkStockKind::Commit,
        ),
        (
            ForkStockRoute::Settle(SettlementKind::Abort),
            ForkStockKind::Abort,
        ),
    ] {
        let mut settlement = [0; 16];
        settlement[0] = kind.word();
        let mut refused = ForkStockSettlement::from_raw_words(settlement);
        assert!(refused.refuse(ForkStockRefusal::Stale));
        rows.push((route, pad(settlement), pad(refused.raw_words())));
    }

    let descriptor = [ForkStockKind::Descriptor.word(), 1, 5, 1, 1, 0x1000, 0, 0];
    // SAFETY: an all-words wire record of exactly these eight words.
    let mut refused: NativeDescriptorSettlement =
        unsafe { core::mem::transmute::<[u64; 8], NativeDescriptorSettlement>(descriptor) };
    assert!(refused.refuse());
    rows.push((
        ForkStockRoute::Descriptor,
        pad(descriptor),
        pad(words::<_, 8>(&refused)),
    ));

    let borrower = VforkBorrower::from_wire((1 << 32) | 42).unwrap();
    for (kind, record) in [
        (
            VforkLifecycleKind::Lend,
            VforkLifecycleExchange::lend(borrower),
        ),
        (
            VforkLifecycleKind::Return,
            VforkLifecycleExchange::return_loan(core::num::NonZeroU64::new(9).unwrap(), borrower),
        ),
    ] {
        let mut refused = record;
        assert!(refused.refuse(ForkStockRefusal::Stale));
        rows.push((
            ForkStockRoute::Vfork(kind),
            pad(words::<_, 8>(&record)),
            pad(words::<_, 8>(&refused)),
        ));
    }
    for (_, pending, refused) in &rows {
        assert_ne!(pending, refused, "each fixture records its refusal");
    }
    rows
}

/// An unauthenticated crossing (the guest named another CPU, or the lane
/// is not installed under the trapped TTBR0) refuses every routed record
/// with a typed `Stale` in that record, answers `DENIED`, and runs no
/// custody step. The same record on the authenticated lane reaches its
/// custody step: the refusal is the authentication's, not the fixture's.
#[test]
fn unauthenticated_crossing_refuses_every_route_stale_with_no_custody_step() {
    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = stopped_lane(&mut storage);
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    let (address, offset) = stack_record(CPU);
    // SAFETY: the test owns the whole region for its lifetime.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let write = |words: [u64; 24]| {
        // SAFETY: CPU 3's aligned stack record, exclusive to this test.
        unsafe { ptr.add(offset).cast::<[u64; 24]>().write(words) }
    };
    // SAFETY: as above.
    let read = || unsafe { ptr.add(offset).cast::<[u64; 24]>().read() };

    for (route, pending, refused) in routed_records() {
        for (requested_cpu, ttbr0, why) in [
            (2, TTBR0, "the guest named another CPU"),
            (u64::from(CPU), TTBR0 + 4096, "another root is installed"),
        ] {
            write(pending);
            let mut carrier = Recorder {
                stopped: {
                    // SAFETY: the test's stack stands stopped; no view of the
                    // record outlives the crossing step that takes it.
                    unsafe { StoppedForkCrossing::new(region, cpu, address, requested_cpu, ttbr0) }
                },
                steps: Vec::new(),
            };
            let reply = serve_fork_stock_crossing(&mut carrier).unwrap();
            assert_eq!(reply, ForkStockReply::DENIED, "{route:?}: {why}");
            assert_eq!(carrier.steps, Vec::<&str>::new(), "{route:?}: {why}");
            assert_eq!(read(), refused, "{route:?} answers Stale: {why}");
        }

        write(pending);
        let mut carrier = Recorder {
            stopped: {
                // SAFETY: the test's stack stands stopped; no view of the
                // record outlives the crossing step that takes it.
                unsafe { StoppedForkCrossing::new(region, cpu, address, u64::from(CPU), TTBR0) }
            },
            steps: Vec::new(),
        };
        let reply = serve_fork_stock_crossing(&mut carrier).unwrap();
        assert_eq!(reply, ForkStockReply::SUCCESS, "{route:?} authenticated");
        let expected: &[&str] = match route {
            ForkStockRoute::Loan => &["loan"],
            ForkStockRoute::Descriptor => &["descriptor"],
            ForkStockRoute::Reserve => &["reserve"],
            ForkStockRoute::Settle(_) => &["settle", "publish"],
            ForkStockRoute::Vfork(_) => &["vfork"],
        };
        assert_eq!(carrier.steps, expected, "{route:?} reaches its own step");
        assert_eq!(
            read(),
            pending,
            "{route:?}: the custody step owns the answer"
        );
    }
}

/// The crossing reads only its own CPU's stack: a pending loan record at
/// another CPU's stack address is unrouted (`INVALID`) and left untouched.
/// A loan tag on its own stack whose record is not 64-byte aligned routes,
/// but its unauthenticated refusal finds no record: `INVALID`, untouched.
#[test]
fn crossing_reads_only_its_own_cpu_stack() {
    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = stopped_lane(&mut storage);
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: the test owns the whole region for its lifetime.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let mut loan = [0; 24];
    loan[0] = ForkStockKind::Loan.word();
    let (foreign, foreign_offset) = stack_record(2);
    let (own, own_offset) = stack_record(CPU);
    // SAFETY: aligned stack records exclusive to this test.
    unsafe {
        ptr.add(foreign_offset).cast::<[u64; 24]>().write(loan);
        ptr.add(own_offset + 8).cast::<[u64; 24]>().write(loan);
    }
    for (address, why) in [
        (foreign, "CPU 2's stack"),
        (
            carrick_guest_arch::KernelVa::new(own.raw() + 8),
            "misaligned",
        ),
    ] {
        let mut carrier = Recorder {
            stopped: {
                // SAFETY: the test's stack stands stopped; no view of the
                // record outlives the crossing step that takes it.
                unsafe { StoppedForkCrossing::new(region, cpu, address, u64::from(CPU), 0) }
            },
            steps: Vec::new(),
        };
        assert!(carrier.stopped.exchange().is_none(), "{why}");
        let reply = serve_fork_stock_crossing(&mut carrier).unwrap();
        assert_eq!(reply, ForkStockReply::INVALID, "{why}");
        assert!(carrier.steps.is_empty(), "{why}");
    }
    // SAFETY: as above.
    unsafe {
        assert_eq!(ptr.add(foreign_offset).cast::<[u64; 24]>().read(), loan);
        assert_eq!(ptr.add(own_offset + 8).cast::<[u64; 24]>().read(), loan);
    }
}

/// The X0 words are the `METADATA_GRANT_*` ABI, pinned as literals, and
/// only `SUCCESS` owes a settled loan's release.
#[test]
fn reply_words_are_the_metadata_grant_abi() {
    assert_eq!(ForkStockReply::SUCCESS.word(), 0);
    assert_eq!(ForkStockReply::DENIED.word(), 1);
    assert_eq!(ForkStockReply::INVALID.word(), 2);
    assert_eq!(ForkStockReply::answered(true), ForkStockReply::SUCCESS);
    assert_eq!(ForkStockReply::answered(false), ForkStockReply::DENIED);
    assert!(ForkStockReply::SUCCESS.settled());
    assert!(!ForkStockReply::DENIED.settled());
    assert!(!ForkStockReply::INVALID.settled());
}

/// Moved from `carrick-vmm-hvf` `metadata_grant.rs` with the function.
#[test]
fn fork_custody_accepts_retained_bootstrap_metadata_and_rejects_abi_stacks() {
    let bootstrap = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize;
    let heap = carrick_el1_abi::EL1_HEAP_OFFSET as usize;
    let limit = carrick_el1_abi::EL1_REGION_SIZE as usize;
    assert!(fork_custody_in_retained_region(bootstrap, 32));
    assert!(fork_custody_in_retained_region(heap - 32, 32));
    assert!(fork_custody_in_retained_region(heap, 32));
    assert!(fork_custody_in_retained_region(limit - 32, 32));
    assert!(!fork_custody_in_retained_region(bootstrap - 32, 32));
    assert!(!fork_custody_in_retained_region(limit - 16, 32));
    assert!(!fork_custody_in_retained_region(usize::MAX, 32));
}

/// An unauthenticated crossing whose record is misaligned is `INVALID` and
/// leaves the record untouched on every route, not only the loan's: the
/// record views refuse it before any `Stale` refusal is written. (On an
/// authenticated lane the carrier's own custody step reads the record.)
#[test]
fn a_misaligned_record_is_invalid_and_untouched_on_every_route() {
    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = stopped_lane(&mut storage);
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: the test owns the whole region for its lifetime.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (own, own_offset) = stack_record(CPU);
    let address = carrick_guest_arch::KernelVa::new(own.raw() + 8);
    for (route, pending, _) in routed_records() {
        // SAFETY: an aligned-for-words stack range exclusive to this test.
        unsafe { ptr.add(own_offset + 8).cast::<[u64; 24]>().write(pending) };
        for (requested_cpu, ttbr0, why) in [
            (2, TTBR0, "the guest named another CPU"),
            (u64::from(CPU), 0, "another root is installed"),
        ] {
            let mut carrier = Recorder {
                stopped: {
                    // SAFETY: the test's stack stands stopped; no view of the
                    // record outlives the crossing step that takes it.
                    unsafe { StoppedForkCrossing::new(region, cpu, address, requested_cpu, ttbr0) }
                },
                steps: Vec::new(),
            };
            let reply = serve_fork_stock_crossing(&mut carrier).unwrap();
            assert_eq!(reply, ForkStockReply::INVALID, "{route:?}, {why}");
            assert!(carrier.steps.is_empty(), "{route:?}, {why}");
            // SAFETY: as above.
            let after = unsafe { ptr.add(own_offset + 8).cast::<[u64; 24]>().read() };
            assert_eq!(after, pending, "{route:?}, {why}: the record is untouched");
        }
    }
}

/// The shared ARM step a settled loan's release goes through: it publishes
/// only the authenticated parent's `PendingEdit`, in the zone of the
/// crossing's own region, and delivers through the carrier's wake. A parent
/// whose notifications are not admitted has no live source: nothing is
/// published and the step answers `false`. Another MM's `PendingEdit` and
/// the parent's other causes never move.
#[test]
fn publish_settled_releases_only_the_parents_pending_edit_on_a_live_source() {
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = stopped_lane(&mut storage);
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: the test owns the whole region for its lifetime.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let sibling_ttbr = (9 << 48) | 0xb_0000;
    let sibling = zone
        .spaces
        .publish_closed(7, sibling_ttbr, sibling_ttbr)
        .unwrap();
    zone.spaces.open(sibling);
    let execution = crate::stopped_abi::stopped_execution(region, cpu, TTBR0).unwrap();
    let (address, _) = stack_record(CPU);
    // SAFETY: the test's stack stands stopped; this row takes no record view.
    let stopped = unsafe { StoppedForkCrossing::new(region, cpu, address, u64::from(CPU), TTBR0) };
    let delivered = core::cell::Cell::new(0u32);
    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
        delivered.set(delivered.get() + 1);
    };

    assert!(
        !stopped.publish_settled(execution, &deliver),
        "a parent with no live notification source was published"
    );
    assert_eq!(
        delivered.get(),
        0,
        "an unpublished release delivered a wake"
    );

    let admit = |mm: u64| {
        zone.space_entry(core::num::NonZeroU64::new(mm).unwrap())
            .unwrap()
            .admit_notifications(
                core::num::NonZeroU64::MIN,
                &carrick_sched_core::BoundedSpin(0),
                &|effects| {
                    let _ = effects.defer_handbacks();
                },
            )
            .unwrap();
    };
    admit(5);
    admit(7);
    let lease = |mm: u64| {
        zone.space_entry(core::num::NonZeroU64::new(mm).unwrap())
            .and_then(|entry| entry.live_notifications().ok())
            .unwrap()
    };
    let observe = |mm: u64, cause| {
        let source = lease(mm);
        (source.key(cause), source.observe(cause))
    };
    let still = |mm: u64, (key, snapshot)| lease(mm).still_at(key, snapshot);
    let pending = observe(5, SpaceWaitCause::PendingEdit);
    let reservations = observe(5, SpaceWaitCause::Reservations);
    let sibling_pending = observe(7, SpaceWaitCause::PendingEdit);

    assert!(
        stopped.publish_settled(execution, &deliver),
        "the parent's live source was not published"
    );
    assert_eq!(
        delivered.get(),
        1,
        "the release did not deliver through the carrier's wake exactly once"
    );
    assert!(!still(5, pending), "the parent's PendingEdit did not move");
    assert!(still(5, reservations), "the parent's Reservations moved");
    assert!(
        still(7, sibling_pending),
        "a sibling MM's PendingEdit moved"
    );
}
