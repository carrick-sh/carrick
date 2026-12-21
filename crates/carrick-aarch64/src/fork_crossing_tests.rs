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

struct NoVenue;
// SAFETY: returns None for every physical/metadata address, never exposes dangling memory.
unsafe impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue for NoVenue {
    fn frame_host(
        &self,
        _: carrick_guest_arch::FrameGpa,
        _: usize,
    ) -> Option<core::ptr::NonNull<u8>> {
        None
    }
    fn retained_metadata(
        &self,
        _: carrick_guest_arch::KernelVa,
        _: usize,
    ) -> Option<(core::ptr::NonNull<u8>, u64, usize)> {
        None
    }
}

struct MapVenue {
    pages: Vec<(u64, Box<[u8; 4096]>)>,
}
impl MapVenue {
    fn new(bases: &[u64]) -> Self {
        Self {
            pages: bases
                .iter()
                .map(|&base| (base, Box::new([0u8; 4096])))
                .collect(),
        }
    }
    fn write_u64(&mut self, gpa: u64, val: u64) {
        let base = gpa & !4095;
        let off = (gpa & 4095) as usize;
        let page = self
            .pages
            .iter_mut()
            .find(|(b, _)| *b == base)
            .expect("page present");
        page.1[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }
    fn read_u64(&self, gpa: u64) -> u64 {
        let base = gpa & !4095;
        let off = (gpa & 4095) as usize;
        let page = self
            .pages
            .iter()
            .find(|(b, _)| *b == base)
            .expect("page present");
        u64::from_le_bytes(page.1[off..off + 8].try_into().unwrap())
    }
}
// SAFETY: every returned NonNull points into a live Box<[u8; 4096]> owned by `self`
// for `&self`'s lifetime and stays within the 4 KiB page bounds.
unsafe impl carrick_hal::fork_stock::frame_venue::ForkFrameVenue for MapVenue {
    fn frame_host(
        &self,
        gpa: carrick_guest_arch::FrameGpa,
        len: usize,
    ) -> Option<core::ptr::NonNull<u8>> {
        let base = gpa.raw() & !4095;
        let off = (gpa.raw() & 4095) as usize;
        let (_, page) = self.pages.iter().find(|(b, _)| *b == base)?;
        if off.checked_add(len)? > page.len() {
            return None;
        }
        core::ptr::NonNull::new(page.as_ptr().wrapping_add(off).cast_mut())
    }
    fn retained_metadata(
        &self,
        _: carrick_guest_arch::KernelVa,
        _: usize,
    ) -> Option<(core::ptr::NonNull<u8>, u64, usize)> {
        None
    }
}

struct NoopPin;
// SAFETY: never instantiated; `NoopResolver::pin` always returns `Err(InvalidExtent)`.
unsafe impl carrick_core_abi::PinnedMetadataExtent for NoopPin {
    fn extent(&self) -> carrick_core_abi::MetadataExtent {
        unreachable!()
    }
    fn host_base(&self) -> core::ptr::NonNull<u8> {
        unreachable!()
    }
}

struct NoopResolver;
impl carrick_core_abi::MetadataExtentResolver for NoopResolver {
    type Pin = NoopPin;
    fn pin(
        &self,
        _: carrick_core_abi::MetadataExtent,
    ) -> Result<Self::Pin, carrick_core_abi::MetadataResolutionError> {
        Err(carrick_core_abi::MetadataResolutionError::InvalidExtent)
    }
}

struct NoopInventory;
impl carrick_hal::PhysicalFrameInventory for NoopInventory {
    fn bind(
        &self,
        _: carrick_hal::GuestFrameOwner,
    ) -> std::sync::Arc<dyn carrick_hal::FrameCowAuthority> {
        unreachable!()
    }
    fn allocate_backing_ids(
        &self,
    ) -> Result<
        (carrick_hal::FrameId, carrick_hal::MappingId),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        unreachable!()
    }
    fn retire_mm(
        &self,
        _: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, carrick_hal::MmRetireBroken> {
        Ok(0)
    }
    fn frame_is_mapped(&self, _: carrick_hal::FrameId) -> bool {
        false
    }
}

struct TestReservationPolicy;
impl carrick_core::mm::reservation::ReservationPolicy for TestReservationPolicy {
    fn validates_layout(_: carrick_core_abi::Layout) -> bool {
        true
    }
    fn external_anonymous_aperture(
        _: carrick_core_abi::Layout,
        _: carrick_core_abi::ReservationRange,
        _: u64,
        _: carrick_core_abi::AnonymousHintVenue,
    ) -> bool {
        false
    }
    fn active_value(_: carrick_core_abi::ReservationPolicyPayload) -> u64 {
        0
    }
    fn apply_value(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64) {}
    fn admits_charges(
        _: carrick_core_abi::ReservationPolicyPayload,
        _: carrick_core::mm::reservation::Charges,
        _: carrick_core::mm::reservation::Charges,
        _: carrick_core::mm::reservation::Charges,
    ) -> Result<(), carrick_core::mm::reservation::Refusal> {
        Ok(())
    }
    fn update_limits(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64, _: u64) {}
    fn update_external_charges(_: &mut carrick_core_abi::ReservationPolicyPayload, _: u64, _: u64) {
    }
    fn authenticates_maintenance(
        _: carrick_core_abi::Layout,
        _: carrick_core_abi::ReservationRequest,
        _: u64,
    ) -> bool {
        false
    }
    fn validates_attributes(
        _: &carrick_core_abi::ReservationNodeData,
        _: carrick_core_abi::ReservationNodeFlags,
    ) -> bool {
        true
    }
    fn inherits(_: &carrick_core_abi::ReservationNodeData) -> bool {
        true
    }
    fn place<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        placement: carrick_core::mm::reservation::Placement,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<carrick_core_abi::ReservationRange, carrick_core::mm::reservation::Refusal> {
        match placement {
            carrick_core::mm::reservation::Placement::NoReplace(va)
            | carrick_core::mm::reservation::Placement::Fixed(va) => {
                carrick_core_abi::ReservationRange::new(va, va + len.raw())
                    .ok_or(carrick_core::mm::reservation::Refusal::Invalid)
            }
            _ => Err(carrick_core::mm::reservation::Refusal::Invalid),
        }
    }
    fn mmap<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core::mm::reservation::Placement,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core_abi::ReservationProtection,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mmap_private_file<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core::mm::reservation::Placement,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core_abi::ReservationProtection,
        _: carrick_core_abi::HostBackingIdentity,
        _: carrick_core_abi::FileMapSharing,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mremap<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_core_abi::ReservationRange,
        _: carrick_guest_arch::GuestLen,
        _: carrick_core::mm::reservation::MoveTarget,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn brk<M: carrick_core_abi::ReservationPolicyAccess>(
        _: &mut M,
        _: carrick_guest_arch::UserVa,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn root_editable(_: &carrick_core_abi::ReservationNodeData) -> bool {
        true
    }
    fn flags(_: &carrick_core_abi::ReservationNodeData) -> carrick_core_abi::ReservationNodeFlags {
        carrick_core_abi::ReservationNodeFlags::ANONYMOUS_PRIVATE
    }
    fn protection(
        _: &carrick_core_abi::ReservationNodeData,
    ) -> carrick_core_abi::ReservationProtection {
        carrick_core_abi::ReservationProtection::READ_WRITE
    }
    fn protection_ceiling(
        _: &carrick_core_abi::ReservationNodeData,
    ) -> carrick_core_abi::ReservationProtection {
        carrick_core_abi::ReservationProtection::READ_WRITE
    }
    fn charged_data(_: &carrick_core_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charged_locked(_: &carrick_core_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charges_within(
        _: &carrick_core_abi::ReservationNodeData,
        _: u64,
        _: u64,
    ) -> carrick_core::mm::reservation::Charges {
        carrick_core::mm::reservation::Charges::default()
    }
    fn mapping(
        _: &carrick_core_abi::ReservationNodeData,
        _: carrick_core_abi::ReservationGeneration,
    ) -> Result<carrick_core::mm::reservation::Mapping, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn same_mapping(
        _: &carrick_core_abi::ReservationNodeData,
        _: &carrick_core_abi::ReservationNodeData,
    ) -> bool {
        true
    }
    fn charges_data(
        _: carrick_core_abi::ReservationNodeFlags,
        _: carrick_core_abi::ReservationProtection,
    ) -> bool {
        false
    }
}

type TestArmTable = carrick_core::mm::reservation::SharedReservations<
    TestReservationPolicy,
    ArmAbsentSourceGeometry,
>;

fn record_one_owed_return(
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    space_index: carrick_sched_core::SpaceIndex,
    mm: carrick_el1_abi::ReservationMm,
    va: u64,
) {
    use carrick_core::mm::reservation::{Decision, NoRootWait, RootReleaseVenue};
    use carrick_core_abi::{
        Layout, ReservationBackingReceipt, ReservationCompletion, ReservationPolicyPayload,
        ReservationProtection, ReservationRange,
    };
    use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWakeDelivery};

    let table_ptr = region
        .record_ptr::<TestArmTable>(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
        .unwrap();
    // SAFETY: `SharedReservations<TestReservationPolicy, ArmAbsentSourceGeometry>`
    // has the exact `#[repr(C)]` layout of the region's reservation table.
    let table = unsafe { &*table_ptr };
    table
        .publish(
            space_index.index(),
            mm,
            Layout {
                heap: ReservationRange::new(0x0100_0000, 0x0200_0000).unwrap(),
                arena: ReservationRange::new(0x1000_0000, 0x2000_0000).unwrap(),
                policy: ReservationPolicyPayload::new([0x0100_0000, u64::MAX, u64::MAX, 0, 0]),
            },
        )
        .unwrap();
    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    let release = SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: SpaceWakeDelivery::Captured(&deliver),
    };
    let mut model = RootReleaseVenue::new(table, release)
        .unwrap()
        .lock(space_index.index(), mm, &NoRootWait)
        .unwrap();
    let range = ReservationRange::new(va, va + 4096).unwrap();
    model
        .import(range, ReservationProtection::READ_WRITE, true)
        .unwrap();
    model.finish_import().unwrap();
    let Decision::Work(unmap) = model.munmap(range).unwrap() else {
        panic!("expected munmap transaction");
    };
    let slot = model.reserve_return(unmap.range).unwrap();
    // SAFETY: VM-free test models the ring's completed descriptor step.
    let completion = unsafe {
        ReservationCompletion::after_descriptor_and_backing_commit(
            unmap,
            ReservationBackingReceipt {
                receipt: unmap.sequence.raw(),
                granted_bytes: 0,
                returned_bytes: 0,
            },
        )
    }
    .unwrap();
    model.complete_deferring_return(completion, slot).unwrap();
    assert!(model.owed_return_at(va));
}

fn noop_deliver(
    _: &carrick_el1_abi::ZoneTables,
    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
) {
    let _ = effects.defer_handbacks();
}

fn admit_zone_notifications(zone: &carrick_el1_abi::ZoneTables, mm: u64) {
    zone.space_entry(core::num::NonZeroU64::new(mm).unwrap())
        .unwrap()
        .admit_notifications(
            core::num::NonZeroU64::new(77).unwrap(),
            &carrick_sched_core::BoundedSpin(0),
            &|effects| {
                let _ = effects.defer_handbacks();
            },
        )
        .unwrap();
}

fn make_pending_retirement_lane_with_notifications(
    storage: &mut carrick_test_support::TestEl1Region,
    mm: u64,
    ttbr0: u64,
    tid: i32,
    admit_notifications: bool,
) -> (
    *mut u8,
    carrick_el1_abi::ExecutionBinding,
    carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
) {
    let ptr = storage.as_mut_ptr();
    // SAFETY: aligned zeroed TestEl1Region owned by caller.
    unsafe { crate::stopped_abi::test_lane::stopped_lane(ptr, CPU, mm, ttbr0) };
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    let slot = carrick_guest_arch::SlotId::new(CPU as u8);
    // SAFETY: valid retained region for this setup.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (task, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(tid),
        carrick_el1_abi::SnapshotGeneration::from_raw(11),
        1,
    );
    if !admit_notifications {
        // `finish_import` admits space notifications under the reservation
        // table's initial root incarnation (`1`), so align `root_generation`.
        task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::MIN,
        ));
    }
    let binding = carrick_core::entry::binding(&task.execution, &task.mm);
    let context = carrick_guest_arch::AddressContext {
        root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            ttbr0 & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
        ))
        .unwrap(),
        mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(mm).unwrap()),
        generation: task.root_generation().unwrap(),
    };
    let identity = carrick_sched_core::ThreadIdentity {
        tid: binding.task.raw(),
        generation: binding.generation.raw(),
        mm: binding.mm.raw(),
        serial: binding.thread_generation.raw(),
        ..Default::default()
    };
    zone.publish_slot(slot, mm, None, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_terminal(slot, identity);
    if admit_notifications {
        admit_zone_notifications(zone, mm);
    }
    (ptr, binding, context)
}

fn make_pending_retirement_lane(
    storage: &mut carrick_test_support::TestEl1Region,
    mm: u64,
    ttbr0: u64,
    tid: i32,
) -> (
    *mut u8,
    carrick_el1_abi::ExecutionBinding,
    carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
) {
    make_pending_retirement_lane_with_notifications(storage, mm, ttbr0, tid, true)
}

fn admit_live_child_in_stock_with_incarnation(
    stock: &mut carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
    carrier: core::num::NonZeroU64,
    root_mm: u64,
    child_mm: u64,
    child_root: u64,
    incarnation: core::num::NonZeroU64,
) -> carrick_hal::asid::AsidGeneration {
    let asid = stock.tags().allocate().unwrap();
    let root_exec = GrantExecution::new(
        carrick_guest_arch::CpuId::new(CPU),
        carrick_el1_abi::ExecutionBinding {
            task: carrick_core_abi::EntryTaskKey::from_raw(10),
            generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
            mm: carrick_el1_abi::EntryMmKey::from_raw(root_mm),
            thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(1),
        },
        carrick_guest_arch::AddressContext {
            root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                0x4_0000,
            ))
            .unwrap(),
            mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(root_mm).unwrap()),
            generation: carrick_guest_arch::ContextGeneration::new(core::num::NonZeroU64::MIN),
        },
    );
    // SAFETY: test owns this closed child incarnation handle.
    let child_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            carrick_el1_abi::ReservationMm::new(child_mm).unwrap(),
            incarnation,
        )
    };
    let root_gpa =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(child_root))
            .unwrap();
    let _ = stock
        .replace_execution_for_exec_with_tag(
            root_exec,
            child_handle,
            root_gpa,
            asid,
            (),
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .unwrap();
    asid
}

fn admit_live_child_in_stock(
    stock: &mut carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
    carrier: core::num::NonZeroU64,
    root_mm: u64,
    child_mm: u64,
    child_root: u64,
) -> carrick_hal::asid::AsidGeneration {
    admit_live_child_in_stock_with_incarnation(
        stock,
        carrier,
        root_mm,
        child_mm,
        child_root,
        core::num::NonZeroU64::new(77).unwrap(),
    )
}

fn publish_one_ready_grant(pool: &carrick_el1_abi::CowGrantPool, mm: u64, ipa: u64) {
    let nz = core::num::NonZeroU64::MIN;
    let grant = pool.publish(
        mm,
        ipa,
        carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
            frame_id: nz,
            mapping_id: nz,
            owner_generation: nz,
            inventory_revision: nz,
        },
    );
    assert!(grant.is_some(), "publish READY grant into CowGrantPool");
}

/// HVF `guest_cow` isolation witness: `settle_arm_exclusion` MUST run
/// `settle_cow` and `reclaim_retired` even when `zone_state` is `None` (no
/// retained EL1 region or global `ZoneTables`).
#[test]
fn settle_arm_exclusion_runs_cow_and_reclaim_without_zone_state() {
    struct TestSettlement {
        cow_key: Option<u64>,
        reclaim_key: Option<u64>,
        loan_looked_up: bool,
    }
    // SAFETY: test-only settlement recorder verifying settle_arm_exclusion
    // invokes cow and reclaim steps even when zone_state is None.
    unsafe impl ArmExclusionSettlementVenue for TestSettlement {
        fn settle_cow_completions(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            self.cow_key = Some(excluded.key());
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            self.reclaim_key = Some(excluded.key());
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            _: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            self.loan_looked_up = true;
            None
        }
    }

    let spaces = carrick_sched_core::AddressSpaces::new();
    let index = spaces.publish_closed(5, TTBR0, TTBR0).unwrap();
    spaces.open(index);
    let excluded = spaces.raise_and_wait_for_editor(index, || {});
    let lock = carrick_hal::return_settlement::SettlementLock::new();
    let mut settlement = TestSettlement {
        cow_key: None,
        reclaim_key: None,
        loan_looked_up: false,
    };
    let settled = settle_arm_exclusion(
        &excluded,
        None,
        &NoVenue,
        &lock,
        &noop_deliver,
        &mut settlement,
    )
    .unwrap();
    assert!(settled.is_none());
    assert_eq!(
        settlement.cow_key,
        Some(5),
        "COW settlement must run without zone_state"
    );
    assert_eq!(
        settlement.reclaim_key,
        Some(5),
        "quarantine reclaim must run without zone_state"
    );
    assert!(
        !settlement.loan_looked_up,
        "owed-return lookup is skipped when zone_state is None"
    );
}

/// P0-4 runtime negative witness: passing another live child's valid pending
/// `NativeChildRetire` record to op 5 (`serve_child_retire`) is refused with
/// `DENIED`, leaves both children unquarantined, leaves child A's own record
/// untouched, writes `Stale` (never `Ok`) to child B's record, and leaves
/// child A's READY `CowGrantPool` grants intact.
#[test]
fn serve_child_retire_refuses_other_childs_valid_pending_record_leaving_stock_and_pool_intact() {
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let asid_a = admit_live_child_in_stock(&mut stock, carrier, 90, 5, 0x9_0000);
    let asid_b = admit_live_child_in_stock(&mut stock, carrier, 91, 6, 0xa_0000);
    let ttbr_a = (u64::from(asid_a.asid().raw()) << 48) | 0x9_0000;
    let ttbr_b = (u64::from(asid_b.asid().raw()) << 48) | 0xa_0000;

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let (ptr, binding_a, context_a) = make_pending_retirement_lane(&mut storage, 5, ttbr_a, 41);
    let binding_b = carrick_el1_abi::ExecutionBinding {
        task: carrick_core_abi::EntryTaskKey::from_raw(42),
        generation: carrick_el1_abi::SnapshotGeneration::from_raw(12),
        mm: carrick_el1_abi::EntryMmKey::from_raw(6),
        thread_generation: carrick_core_abi::EntryThreadGeneration::from_raw(102),
    };
    let context_b = carrick_guest_arch::AddressContext {
        root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
            ttbr_b & carrick_sched_core::AARCH64_ROOT_ADDRESS_MASK,
        ))
        .unwrap(),
        mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(6).unwrap()),
        generation: carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(78).unwrap(),
        ),
    };
    let mut record_a = carrick_el1_abi::NativeChildRetire::new(binding_a, context_a).unwrap();
    let record_b = carrick_el1_abi::NativeChildRetire::new(binding_b, context_b).unwrap();

    let (address, offset) = stack_record(CPU);
    // SAFETY: CPU 3's aligned stack slot owned by this test.
    unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .write(record_b);
    }
    let pool = carrick_el1_abi::CowGrantPool::new();
    publish_one_ready_grant(&pool, 5, 0x20_0000);
    let lock = carrick_hal::return_settlement::SettlementLock::new();
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    struct TestRetireSettlement<'a, T: carrick_hal::fork_stock::ChildAddressTags, C> {
        stock: &'a core::cell::RefCell<carrick_hal::fork_stock::ForkStock<T, C>>,
        loan_override: Option<bool>,
    }
    // SAFETY: test settlement venue reading child root & loan state from test `ForkStock`.
    unsafe impl<T: carrick_hal::fork_stock::ChildAddressTags, C> ArmExclusionSettlementVenue
        for TestRetireSettlement<'_, T, C>
    {
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            let stock = self.stock.borrow();
            let root = stock.child_root(mm).filter(|_| !stock.is_quarantined(mm))?;
            let pending = self.loan_override.unwrap_or_else(|| stock.loan_names(mm));
            Some((root, pending))
        }
    }

    let stock = core::cell::RefCell::new(stock);
    let mut settlement = TestRetireSettlement {
        stock: &stock,
        loan_override: None,
    };
    // SAFETY: CPU 3 is stopped at op 5 with exclusive stack access.
    let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
    let outcome = serve_child_retire(
        &mut crossing,
        &NoVenue,
        &lock,
        [address.raw(), u64::from(CPU), 0],
        ttbr_a,
        &noop_deliver,
        |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
        &mut settlement,
        |_, _, excluded| {
            let _ = pool.release_mm(excluded);
        },
        |_, _, _| {},
        |_| {},
        |auth| stock.borrow_mut().commit_authenticated_child_retire(auth),
    )
    .unwrap();
    assert_eq!(
        outcome,
        ChildRetireOutcome::Served([METADATA_GRANT_ERR_DENIED, 0, 0, 0]),
        "mismatched child B record must be refused"
    );
    assert!(
        !stock
            .borrow()
            .is_quarantined(carrick_el1_abi::ReservationMm::new(5).unwrap()),
        "child A must stay live"
    );
    assert!(
        !stock
            .borrow()
            .is_quarantined(carrick_el1_abi::ReservationMm::new(6).unwrap()),
        "child B must stay live"
    );
    assert_eq!(
        pool.ready(5).count(),
        1,
        "child A's READY grants must stay intact on auth refusal"
    );
    // SAFETY: exclusive test access after crossing ends.
    let mut after_b = unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .read()
    };
    assert_eq!(
        after_b.take(binding_b, context_b),
        Some(Err(carrick_el1_abi::ChildRetireRefusal::Stale)),
        "mismatched record B must receive Stale, never Ok"
    );
    assert_eq!(
        record_a.take(binding_a, context_a),
        None,
        "child A's own pending record stays untouched"
    );
}

/// P0-1 end-to-end op-5 -> op-10 witness: an active `SpaceEditor` held on
/// child A during `serve_child_retire` (op 5) NEVER polls, NEVER returns
/// `DENIED`, and NEVER forces guest `fatal()`. Op 5 quarantines child A,
/// accepts `PendingRetirement -> Retired`, returns
/// `QuarantinedDeferredPoolRelease` (`wire_reply() == [SUCCESS, 0, 0, 0]`), and
/// leaves `region`'s `CowGrantPool` untouched while the editor is held;
/// `reclaim_fork_stock` defers (`Ok(0)`) until `SpaceEditor` drops and the
/// space entry is unpublished, then observes `spaces.unpublished(5)` to free
/// child A's `CowGrantPool` records (`pool.release_mm(&absent)`) and reclaim
/// child A cleanly.
#[test]
fn serve_child_retire_with_held_editor_quarantines_and_defers_pool_release_until_unpublish_reclaim()
{
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let asid_a = admit_live_child_in_stock(&mut stock, carrier, 90, 5, 0x9_0000);
    let ttbr_a = (u64::from(asid_a.asid().raw()) << 48) | 0x9_0000;

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let (ptr, binding_a, context_a) = make_pending_retirement_lane(&mut storage, 5, ttbr_a, 41);
    let (address, offset) = stack_record(CPU);
    let record_a = carrick_el1_abi::NativeChildRetire::new(binding_a, context_a).unwrap();
    // SAFETY: aligned stack slot owned by this test.
    unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .write(record_a);
    }
    let lock = carrick_hal::return_settlement::SettlementLock::new();
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let pool = region.cow_grant_pool().expect("retained cow grant pool");
    publish_one_ready_grant(pool, 5, 0x20_0000);
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let space_index = zone.spaces.find(5).unwrap();
    let editor_deliver = |_: &carrick_el1_abi::ZoneTables,
                          _: carrick_sched_core::Waker,
                          effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    let held_editor = carrick_sched_core::spaces::notification::SpaceAccess::notified(
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
                &editor_deliver,
            ),
        },
    )
    .try_begin_edit(
        space_index,
        5,
        carrick_sched_core::EditorHolder::from_slot(carrick_guest_arch::SlotId::new(0)),
    )
    .expect("acquire contending editor");

    struct HeldEditorSettlement<'a> {
        stock: &'a core::cell::RefCell<
            carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
        >,
    }
    // SAFETY: test settlement venue delegating live child lookup to `ForkStock`.
    unsafe impl ArmExclusionSettlementVenue for HeldEditorSettlement<'_> {
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            let stock = self.stock.borrow();
            let root = stock.child_root(mm).filter(|_| !stock.is_quarantined(mm))?;
            Some((root, stock.loan_names(mm)))
        }
    }

    let stock = core::cell::RefCell::new(stock);
    let mut settlement = HeldEditorSettlement { stock: &stock };
    let mut immediate_pool_release = false;
    let mut abandoned_mm = None;
    // 1. Op 5 while SpaceEditor is held -> QuarantinedDeferredPoolRelease (wire SUCCESS),
    //    quarantining child A and accepting PendingRetirement -> Retired without polling or fatal.
    {
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
        let outcome = serve_child_retire(
            &mut crossing,
            &NoVenue,
            &lock,
            [address.raw(), u64::from(CPU), 0],
            ttbr_a,
            &noop_deliver,
            |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
            &mut settlement,
            |_, _, excluded| {
                immediate_pool_release = true;
                let _ = pool.release_mm(excluded);
            },
            |_, _, _| {},
            |committed| abandoned_mm = Some(committed.owner().mm().raw()),
            |auth| stock.borrow_mut().commit_authenticated_child_retire(auth),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ChildRetireOutcome::QuarantinedDeferredPoolRelease,
            "held editor at op 5 must quarantine and defer COW pool release without polling or denying"
        );
        assert_eq!(outcome.wire_reply(), [METADATA_GRANT_SUCCESS, 0, 0, 0]);
    }
    assert!(
        !immediate_pool_release,
        "op 5 must not call pool.release_mm without an exclusion proof while editor is held"
    );
    assert_eq!(abandoned_mm, Some(5));
    assert!(
        stock
            .borrow()
            .is_quarantined(carrick_el1_abi::ReservationMm::new(5).unwrap()),
        "child A must be quarantined after op 5"
    );
    assert_eq!(
        pool.ready(5).count(),
        1,
        "READY pool grants must remain intact while SpaceEditor is still held"
    );
    // SAFETY: exclusive test read after crossing ended.
    let mut accepted = unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .read()
    };
    assert_eq!(accepted.take(binding_a, context_a), Some(Ok(())));

    // 2. Guest releases slot space (idle TTBR), then op 10 reclaim runs while
    //    SpaceEditor is still held and space entry is still published -> defers cleanly.
    let slot = carrick_guest_arch::SlotId::new(CPU as u8);
    zone.spaces.close(space_index);
    zone.release_space(slot);
    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
    let mut sink = carrick_hal::fork_stock::DropReleases::new(carrier);
    let maint =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x1_0000))
            .unwrap();
    let reclaim_exec =
        carrick_hal::fork_stock::ReclaimExecution::maintenance_root(maint, maint).unwrap();
    // SAFETY: test stock holds no real table pages to clear.
    let deferred = unsafe {
        reclaim_fork_stock(
            &mut stock.borrow_mut(),
            &mut ledger,
            &NoVenue,
            &NoopResolver,
            Some(&NoopInventory),
            region,
            zone,
            reclaim_exec,
            &mut sink,
        )
    }
    .unwrap();
    assert_eq!(
        deferred, 0,
        "reclaim must defer while space entry is still published"
    );
    assert_eq!(
        pool.ready(5).count(),
        1,
        "deferred reclaim must not release pool before unpublish"
    );

    // 3. Drop SpaceEditor, unpublish closed space entry via `retire_entry`, rerun reclaim ->
    //    `spaces.unpublished(5)` releases the COW pool AND reclaims child A!
    drop(held_editor);
    let release_venue = carrick_sched_core::spaces::notification::SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Captured(
            &editor_deliver,
        ),
    };
    zone.space_entry(core::num::NonZeroU64::new(5).unwrap())
        .unwrap()
        .retire_entry(release_venue);
    // SAFETY: test stock holds no real table pages to clear.
    let reclaimed = unsafe {
        reclaim_fork_stock(
            &mut stock.borrow_mut(),
            &mut ledger,
            &NoVenue,
            &NoopResolver,
            Some(&NoopInventory),
            region,
            zone,
            reclaim_exec,
            &mut sink,
        )
    }
    .unwrap();
    assert_eq!(
        reclaimed, 1,
        "reclaim must finish once space is unpublished"
    );
    assert!(!stock.borrow().has_quarantine());
    assert_eq!(
        pool.ready(5).count(),
        0,
        "deferred COW pool slots must be released under spaces.unpublished(5) on reclaim"
    );
}

/// P0-5b + Round-3 P0-3 witness: `serve_child_retire` propagates the real
/// `loan_pending` boolean into owed-return settlement (suppressing retired-leaf
/// clearing while a vfork loan is pending, and clearing once false), and
/// commits retirement BEFORE releasing `CowGrantPool` READY grants or calling
/// post-commit `abandon_settling` / `settle_predecessor`, so a `commit_retire`
/// refusal leaves BOTH the READY COW pool and `ExecPredecessorCustody`
/// byte-identical (verified without republishing).
#[test]
fn serve_child_retire_propagates_loan_pending_and_defers_pool_release_until_predecessor_clears() {
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let root_gpa: u64 = 0x9_0000;
    let l1_gpa: u64 = 0x9_1000;
    let l2_gpa: u64 = 0x9_2000;
    let l3_gpa: u64 = 0x9_3000;
    let asid_a = admit_live_child_in_stock_with_incarnation(
        &mut stock,
        carrier,
        90,
        5,
        root_gpa,
        core::num::NonZeroU64::MIN,
    );
    let ttbr_a = (u64::from(asid_a.asid().raw()) << 48) | root_gpa;

    let mut venue = MapVenue::new(&[root_gpa, l1_gpa, l2_gpa, l3_gpa]);
    // Wire a 4-level stage-1 tree mapping VA 0x1000_0000 to an untagged retired
    // leaf (`SW_RETIRED` set, VALID clear, `SW_EL1_PRIVATE` clear).
    let va: u64 = 0x1000_0000;
    let i0 = ((va >> 39) & 511) * 8;
    let i1 = ((va >> 30) & 511) * 8;
    let i2 = ((va >> 21) & 511) * 8;
    let i3 = ((va >> 12) & 511) * 8;
    venue.write_u64(root_gpa + i0, l1_gpa | 3);
    venue.write_u64(l1_gpa + i1, l2_gpa | 3);
    venue.write_u64(l2_gpa + i2, l3_gpa | 3);
    let leaf = 0x40_0000u64 | (1u64 << 56) | (1u64 << 55);
    venue.write_u64(l3_gpa + i3, leaf);

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let (ptr, binding_a, context_a) =
        make_pending_retirement_lane_with_notifications(&mut storage, 5, ttbr_a, 41, false);
    let (address, offset) = stack_record(CPU);
    let record_a = carrick_el1_abi::NativeChildRetire::new(binding_a, context_a).unwrap();
    // SAFETY: aligned stack slot owned by this test.
    unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .write(record_a);
    }
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let mm5 = carrick_el1_abi::ReservationMm::new(5).unwrap();
    let space_index = zone.spaces.find(5).unwrap();
    record_one_owed_return(region, zone, space_index, mm5, va);

    let pool = carrick_el1_abi::CowGrantPool::new();
    publish_one_ready_grant(&pool, 5, 0x20_0000);
    let lock = carrick_hal::return_settlement::SettlementLock::new();

    struct LoanSettlement<'a> {
        stock: &'a core::cell::RefCell<
            carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
        >,
        loan_pending: bool,
    }
    // SAFETY: test settlement venue exercising `loan_pending` propagation on owed returns.
    unsafe impl ArmExclusionSettlementVenue for LoanSettlement<'_> {
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            let stock = self.stock.borrow();
            let root = stock.child_root(mm).filter(|_| !stock.is_quarantined(mm))?;
            Some((root, self.loan_pending))
        }
    }

    let stock = core::cell::RefCell::new(stock);
    let mut post_commit_abandon = false;
    let mut post_commit_predecessor = false;
    // Case 1: loan_pending == true AND `commit_retire` refuses -> leaf NOT
    // cleared, READY pool grant NOT released (`pool.ready(5).count() == 1`
    // WITHOUT republishing), post-commit hooks NOT invoked, record refused
    // Stale, stock still live.
    {
        let mut settlement = LoanSettlement {
            stock: &stock,
            loan_pending: true,
        };
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
        let outcome = serve_child_retire(
            &mut crossing,
            &venue,
            &lock,
            [address.raw(), u64::from(CPU), 0],
            ttbr_a,
            &noop_deliver,
            |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
            &mut settlement,
            |_, _, excluded| {
                let _ = pool.release_mm(excluded);
            },
            |_, _, _| {
                post_commit_predecessor = true;
            },
            |_| {
                post_commit_abandon = true;
            },
            |auth| {
                auth.refuse_stale();
                Err(carrick_hal::fork_stock::ForkStockServiceError::StaleExecution)
            },
        )
        .unwrap();
        assert_eq!(
            outcome,
            ChildRetireOutcome::Served([METADATA_GRANT_ERR_DENIED, 0, 0, 0])
        );
    }
    assert_eq!(
        venue.read_u64(l3_gpa + i3),
        leaf,
        "loan_pending == true must suppress clearing the retired L3 leaf"
    );
    assert_eq!(
        pool.ready(5).count(),
        1,
        "refused commit_retire must leave READY COW pool grants intact (no pre-commit release)"
    );
    assert!(
        !post_commit_abandon && !post_commit_predecessor,
        "post-commit hooks must not run when commit_retire refuses"
    );
    assert!(!stock.borrow().is_quarantined(mm5));
    // SAFETY: exclusive test read after crossing ended.
    let mut refused = unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .read()
    };
    assert_eq!(
        refused.take(binding_a, context_a),
        Some(Err(carrick_el1_abi::ChildRetireRefusal::Stale))
    );

    // Case 2: fresh pending wire record WITHOUT republishing the READY grant
    // (the original grant from before Case 1 must still be live!), loan_pending == false,
    // and real `commit_authenticated_child_retire`: retired L3 leaf IS cleared,
    // child A retires cleanly (METADATA_GRANT_SUCCESS), original READY grant is
    // released strictly post-commit, post-commit hooks run once, stock quarantined.
    let fresh_record = carrick_el1_abi::NativeChildRetire::new(binding_a, context_a).unwrap();
    // SAFETY: aligned stack slot owned by this test.
    unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .write(fresh_record);
    }
    assert_eq!(
        pool.ready(5).count(),
        1,
        "original READY grant must still be present before Case 2 commits"
    );
    {
        let mut settlement = LoanSettlement {
            stock: &stock,
            loan_pending: false,
        };
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
        let outcome = serve_child_retire(
            &mut crossing,
            &venue,
            &lock,
            [address.raw(), u64::from(CPU), 0],
            ttbr_a,
            &noop_deliver,
            |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
            &mut settlement,
            |_, _, excluded| {
                let _ = pool.release_mm(excluded);
            },
            |_, _, committed| {
                assert_eq!(committed.owner().mm(), mm5);
                post_commit_predecessor = true;
            },
            |committed| {
                assert_eq!(committed.owner().mm(), mm5);
                post_commit_abandon = true;
            },
            |auth| stock.borrow_mut().commit_authenticated_child_retire(auth),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ChildRetireOutcome::Served([METADATA_GRANT_SUCCESS, 0, 0, 0]),
            "committed retirement must succeed with METADATA_GRANT_SUCCESS"
        );
    }
    assert!(post_commit_abandon && post_commit_predecessor);
    assert_eq!(
        venue.read_u64(l3_gpa + i3),
        0,
        "loan_pending == false must clear the owed retired L3 leaf"
    );
    assert_eq!(
        pool.ready(5).count(),
        0,
        "child A's READY pool grants must be released on committed retirement"
    );
    assert!(stock.borrow().is_quarantined(mm5));
    // SAFETY: exclusive test read after crossing ended.
    let mut accepted = unsafe {
        ptr.add(offset)
            .cast::<carrick_el1_abi::NativeChildRetire>()
            .read()
    };
    assert_eq!(accepted.take(binding_a, context_a), Some(Ok(())));
}

#[derive(Debug)]
struct StubPrepared {
    root: carrick_guest_arch::RootGpa,
    asid: carrick_hal::asid::AsidGeneration,
}
// SAFETY: test staged successor matching test exec manifests.
unsafe impl ArmPreparedExecSuccessor<()> for StubPrepared {
    fn root(&self) -> carrick_guest_arch::RootGpa {
        self.root
    }
    fn entry(&self) -> u64 {
        0x40_0000
    }
    fn stack_pointer(&self) -> u64 {
        0x7f_f000
    }
    fn consume(self) -> ((), carrick_hal::asid::AsidGeneration) {
        ((), self.asid)
    }
}

/// P0-6 witness:
/// (A) A competing binder winning the SAME `(ttbr0, ttbr1)` between
///     `validate_stock` and `try_bind_initial_root` makes `serve_exec_adopt`
///     return `DENIED` while preserving the winner's `(ttbr0, ttbr1)`.
/// (B) A real `ForkStock::replace_execution_for_exec_with_tag` refusal after
///     winning `try_bind_initial_root` unbinds ONLY its own `InitialRootBinding`
///     and leaves stock and ASID ownership intact.
#[test]
fn serve_exec_adopt_competing_same_root_bind_preserves_winner_and_real_stock_refusal_unbinds_own_binding()
 {
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let pred_asid = admit_live_child_in_stock(&mut stock, carrier, 90, 5, 0x9_0000);
    let pred_ttbr = (u64::from(pred_asid.asid().raw()) << 48) | 0x9_0000;

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = storage.as_mut_ptr();
    // SAFETY: aligned zeroed TestEl1Region owned by this test.
    unsafe { crate::stopped_abi::test_lane::stopped_lane(ptr, CPU, 5, pred_ttbr) };
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let execution = crate::stopped_abi::stopped_execution(region, cpu, pred_ttbr).unwrap();
    let (req_va, req_off) = stack_record(CPU);

    let make_manifest = |succ_mm: u64,
                         succ_root: u64,
                         succ_asid: carrick_hal::asid::AsidGeneration,
                         receipt_raw: u64| {
        let receipt = carrick_core_abi::service::ExecAdoptionReceipt::checked(
            core::num::NonZeroU64::new(receipt_raw).unwrap(),
        )
        .unwrap();
        // SAFETY: test owns this closed MM handle.
        let birth_mm = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(
                carrier,
                carrick_el1_abi::ReservationMm::new(5).unwrap(),
                core::num::NonZeroU64::MIN,
            )
        };
        let identity = carrick_core_abi::service::ServiceIdentity {
            birth: carrick_core_abi::service::ServiceBirth {
                origin: carrick_core_abi::service::ServiceOrigin::Descendant,
                process: carrick_sched_core::process::TaskKey {
                    id: carrick_sched_core::process::TaskId::from_registry_allocation(
                        core::num::NonZeroI32::new(execution.binding.task.raw() as i32).unwrap(),
                    ),
                    serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                        execution.binding.thread_generation.raw(),
                    )
                    .unwrap(),
                },
                thread: execution.binding.thread_generation,
                record: carrick_sched_core::RecordRef {
                    id: carrick_sched_core::RecordId::PLACEHOLDER,
                    incarnation: 1,
                },
                mm: birth_mm,
            },
            execution: execution.binding.generation,
            sequence: core::num::NonZeroU64::MIN,
        };
        let root_gpa =
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(succ_root))
                .unwrap();
        let manifest = carrick_core_abi::service::ExecSuccessorManifest::propose(
            identity,
            carrick_el1_abi::ReservationMm::new(succ_mm).unwrap(),
            core::num::NonZeroU64::new(55).unwrap(),
        )
        .seal(
            identity,
            receipt,
            carrick_core_abi::service::ExecSuccessorBacking {
                root: root_gpa,
                asid: succ_asid.asid(),
                asid_generation: core::num::NonZeroU64::new(succ_asid.generation()).unwrap(),
            },
            carrick_core_abi::service::ExecSuccessorEntry {
                entry: carrick_guest_arch::UserVa::new(0x40_0000),
                stack_pointer: carrick_guest_arch::UserVa::new(0x7f_f000),
            },
        )
        .unwrap();
        let view = manifest.open(identity, receipt).unwrap();
        (receipt, manifest, view, root_gpa)
    };

    // Part A: Competing binder wins the SAME `(expected_ttbr, expected_ttbr)`
    // between `validate_stock` and `try_bind_initial_root`.
    let succ_a_asid = stock.tags().allocate().unwrap();
    let succ_a_root = 0xa_0000u64;
    let succ_a_ttbr = (u64::from(succ_a_asid.asid().raw()) << 48) | succ_a_root;
    let succ_a_index = zone.spaces.publish_closed(6, 0, 0).unwrap();
    assert!(zone.spaces.mark_initial_bindable(succ_a_index));
    let mut exec_owner_a = carrick_hal::exec_owner::ExecPreparations::<StubPrepared>::default();
    let succ_a_root_gpa =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(succ_a_root))
            .unwrap();
    // SAFETY: test owns closed predecessor handle for Part A exec owner claim.
    let pred_a_birth_mm = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            carrick_el1_abi::ReservationMm::new(5).unwrap(),
            execution.context.generation.raw(),
        )
    };
    let part_a_identity = carrick_core_abi::service::ServiceIdentity {
        birth: carrick_core_abi::service::ServiceBirth {
            origin: carrick_core_abi::service::ServiceOrigin::Descendant,
            process: carrick_sched_core::process::TaskKey {
                id: carrick_sched_core::process::TaskId::from_registry_allocation(
                    core::num::NonZeroI32::new(execution.binding.task.raw() as i32).unwrap(),
                ),
                serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                    execution.binding.thread_generation.raw(),
                )
                .unwrap(),
            },
            thread: execution.binding.thread_generation,
            record: carrick_sched_core::RecordRef {
                id: carrick_sched_core::RecordId::PLACEHOLDER,
                incarnation: 1,
            },
            mm: pred_a_birth_mm,
        },
        execution: execution.binding.generation,
        sequence: core::num::NonZeroU64::MIN,
    };
    let receipt_a = exec_owner_a
        .claim(
            part_a_identity,
            carrick_el1_abi::ReservationMm::new(6).unwrap(),
            core::num::NonZeroU64::new(55).unwrap(),
        )
        .unwrap()
        .receipt();
    exec_owner_a
        .stage(
            receipt_a,
            StubPrepared {
                root: succ_a_root_gpa,
                asid: succ_a_asid,
            },
        )
        .unwrap();
    exec_owner_a.seal(receipt_a).unwrap();
    let manifest_a = carrick_core_abi::service::ExecSuccessorManifest::propose(
        part_a_identity,
        carrick_el1_abi::ReservationMm::new(6).unwrap(),
        core::num::NonZeroU64::new(55).unwrap(),
    )
    .seal(
        part_a_identity,
        receipt_a,
        carrick_core_abi::service::ExecSuccessorBacking {
            root: succ_a_root_gpa,
            asid: succ_a_asid.asid(),
            asid_generation: core::num::NonZeroU64::new(succ_a_asid.generation()).unwrap(),
        },
        carrick_core_abi::service::ExecSuccessorEntry {
            entry: carrick_guest_arch::UserVa::new(0x40_0000),
            stack_pointer: carrick_guest_arch::UserVa::new(0x7f_f000),
        },
    )
    .unwrap();
    let _ = make_manifest;
    let req_a = carrick_el1_abi::NativeExecAdoption::new(
        receipt_a,
        carrick_guest_arch::KernelVa::new(0xdead_0000),
        carrick_el1_abi::ExecPredecessorCustody::Replace,
    )
    .unwrap();
    // SAFETY: aligned stack slot owned by this test.
    unsafe {
        ptr.add(req_off)
            .cast::<carrick_el1_abi::NativeExecAdoption>()
            .write(req_a);
    }
    let mut took_a = false;
    let reply_a = {
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
        serve_exec_adopt(
            &mut crossing,
            req_va,
            u64::from(CPU),
            pred_ttbr,
            carrier,
            |_| {
                // SAFETY: `manifest_a` lives across this synchronous call.
                unsafe { RetainedRingRead::new(core::ptr::NonNull::from(&manifest_a), Some(())) }
            },
            |r, m, e| arm_validate_exec_preparation(&exec_owner_a, carrier, r, m, e),
            |exec, handle, custody| {
                stock.validate_exec_replacement(exec, handle, custody)?;
                // Racing winner binds the exact same `(succ_a_ttbr, succ_a_ttbr)` now.
                let winner = zone
                    .spaces
                    .try_bind_initial_root(succ_a_index, 6, succ_a_ttbr, succ_a_ttbr)
                    .expect("competing winner acquires bind");
                winner.commit();
                Ok(())
            },
            |_, _, _| {
                took_a = true;
                None::<(StubPrepared, _, carrick_hal::exec_owner::AdoptedExecCustody)>
            },
            |_| {},
            |_, _, _, _, _, _| unreachable!(),
            |_, _| Ok(()),
            |_, _| Ok(()),
            drop,
            |_, _| unreachable!(),
        )
        .unwrap()
    };
    assert_eq!(reply_a, [METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    assert!(!took_a, "losing bind must not take preparation");
    let preserved = zone
        .spaces
        .closed_grant(succ_a_index, 6)
        .expect("winner's same-root bind must survive loser refusal");
    assert_eq!(
        (preserved.ttbr0, preserved.ttbr1),
        (succ_a_ttbr, succ_a_ttbr)
    );

    // Part B: Real `ForkStock::replace_execution_for_exec_with_tag` refusal
    // after winning `try_bind_initial_root` unbinds our own `InitialRootBinding`.
    let succ_b_asid = stock.tags().allocate().unwrap();
    let succ_b_root = 0xb_0000u64;
    let succ_b_index = zone.spaces.publish_closed(7, 0, 0).unwrap();
    assert!(zone.spaces.mark_initial_bindable(succ_b_index));
    let mut exec_owner = carrick_hal::exec_owner::ExecPreparations::<StubPrepared>::default();
    // SAFETY: test owns closed predecessor handle for Part B exec owner claim.
    let pred_birth_mm = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            carrick_el1_abi::ReservationMm::new(5).unwrap(),
            execution.context.generation.raw(),
        )
    };
    let part_b_identity = carrick_core_abi::service::ServiceIdentity {
        birth: carrick_core_abi::service::ServiceBirth {
            origin: carrick_core_abi::service::ServiceOrigin::Descendant,
            process: carrick_sched_core::process::TaskKey {
                id: carrick_sched_core::process::TaskId::from_registry_allocation(
                    core::num::NonZeroI32::new(execution.binding.task.raw() as i32).unwrap(),
                ),
                serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                    execution.binding.thread_generation.raw(),
                )
                .unwrap(),
            },
            thread: execution.binding.thread_generation,
            record: carrick_sched_core::RecordRef {
                id: carrick_sched_core::RecordId::PLACEHOLDER,
                incarnation: 1,
            },
            mm: pred_birth_mm,
        },
        execution: execution.binding.generation,
        sequence: core::num::NonZeroU64::MIN,
    };
    let succ_b_root_gpa =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(succ_b_root))
            .unwrap();
    let receipt_b = exec_owner
        .claim(
            part_b_identity,
            carrick_el1_abi::ReservationMm::new(7).unwrap(),
            core::num::NonZeroU64::new(55).unwrap(),
        )
        .unwrap()
        .receipt();
    exec_owner
        .stage(
            receipt_b,
            StubPrepared {
                root: succ_b_root_gpa,
                asid: succ_b_asid,
            },
        )
        .unwrap();
    exec_owner.seal(receipt_b).unwrap();
    let manifest_b = carrick_core_abi::service::ExecSuccessorManifest::propose(
        part_b_identity,
        carrick_el1_abi::ReservationMm::new(7).unwrap(),
        core::num::NonZeroU64::new(55).unwrap(),
    )
    .seal(
        part_b_identity,
        receipt_b,
        carrick_core_abi::service::ExecSuccessorBacking {
            root: succ_b_root_gpa,
            asid: succ_b_asid.asid(),
            asid_generation: core::num::NonZeroU64::new(succ_b_asid.generation()).unwrap(),
        },
        carrick_core_abi::service::ExecSuccessorEntry {
            entry: carrick_guest_arch::UserVa::new(0x40_0000),
            stack_pointer: carrick_guest_arch::UserVa::new(0x7f_f000),
        },
    )
    .unwrap();
    let req_b = carrick_el1_abi::NativeExecAdoption::new(
        receipt_b,
        carrick_guest_arch::KernelVa::new(0xdead_0000),
        carrick_el1_abi::ExecPredecessorCustody::Replace,
    )
    .unwrap();
    // SAFETY: aligned stack slot owned by this test.
    unsafe {
        ptr.add(req_off)
            .cast::<carrick_el1_abi::NativeExecAdoption>()
            .write(req_b);
    }
    let mut aborted_b = false;
    let mut released_asid_b = None;
    let stock_cell = core::cell::RefCell::new(stock);
    let exec_owner_cell = core::cell::RefCell::new(exec_owner);
    let reply_b = {
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region, cpu) };
        serve_exec_adopt(
            &mut crossing,
            req_va,
            u64::from(CPU),
            pred_ttbr,
            carrier,
            |_| {
                // SAFETY: `manifest_b` lives across this synchronous call.
                unsafe { RetainedRingRead::new(core::ptr::NonNull::from(&manifest_b), Some(())) }
            },
            |r, m, e| arm_validate_exec_preparation(&exec_owner_cell.borrow(), carrier, r, m, e),
            |exec, handle, custody| {
                stock_cell
                    .borrow()
                    .validate_exec_replacement(exec, handle, custody)
            },
            |r, m, e| {
                // Quarantine predecessor right before commit so the REAL
                // `ForkStock::replace_execution_for_exec_with_tag` refuses it.
                let mut retire =
                    carrick_el1_abi::NativeChildRetire::new(execution.binding, execution.context)
                        .unwrap();
                stock_cell
                    .borrow_mut()
                    .retire_child(execution, &mut retire)
                    .unwrap();
                arm_take_exec_preparation(&mut exec_owner_cell.borrow_mut(), carrier, r, m, e)
            },
            |r| {
                aborted_b = exec_owner_cell.borrow_mut().abort_adopted_refusal(r);
            },
            |exec, handle, root, asid, physical, custody| {
                stock_cell
                    .borrow_mut()
                    .replace_execution_for_exec_with_tag(
                        exec, handle, root, asid, physical, custody,
                    )
                    .map_err(|(_err, physical)| Box::new(physical))
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
            drop,
            |_, asid| released_asid_b = Some(asid),
        )
        .unwrap()
    };
    assert_eq!(reply_b, [METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    assert!(aborted_b, "late stock refusal must abort adopted receipt");
    assert_eq!(released_asid_b, Some(succ_b_asid));
    assert!(
        zone.spaces.closed_grant(succ_b_index, 7).is_none(),
        "our own InitialRootBinding must be unbound on late stock refusal"
    );
    assert!(
        stock_cell
            .borrow()
            .child_root(carrick_el1_abi::ReservationMm::new(7).unwrap())
            .is_none(),
        "stock must not admit refused successor"
    );
}

/// P0-7 witness: `serve_exec_settle` + real `ExecPreparations` + real
/// `ForkStock::settle_exec_predecessor` + real `settle_arm_exec_predecessor`
/// preserves the settling entry, census (`settled == 0`), and predecessor
/// receipt across `SpaceStillPublished`, `SlotStillOccupied`, and real
/// `ReleaseNotNow(ReleaseWait::OwedReturns)`, then settles exactly once when
/// the blocking state clears.
#[test]
fn serve_exec_settle_defers_while_slot_or_release_blocks_then_settles_once() {
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let pred_mm = carrick_el1_abi::ReservationMm::new(5).unwrap();
    let succ_mm = carrick_el1_abi::ReservationMm::new(6).unwrap();
    let pred_asid = admit_live_child_in_stock(&mut stock, carrier, 90, 5, 0x9_0000);
    let pred_ttbr = (u64::from(pred_asid.asid().raw()) << 48) | 0x9_0000;

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = storage.as_mut_ptr();
    // SAFETY: aligned zeroed TestEl1Region owned by this test.
    unsafe { crate::stopped_abi::test_lane::stopped_lane(ptr, CPU, 5, pred_ttbr) };
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let pred_exec = crate::stopped_abi::stopped_execution(region, cpu, pred_ttbr).unwrap();

    // Replace predecessor 5 with successor 6 in ForkStock to get a real receipt.
    let succ_asid = stock.tags().allocate().unwrap();
    let succ_root_gpa = 0xa_0000u64;
    let succ_ttbr = (u64::from(succ_asid.asid().raw()) << 48) | succ_root_gpa;
    // SAFETY: test owns successor handle.
    let succ_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            succ_mm,
            core::num::NonZeroU64::new(7).unwrap(),
        )
    };
    let commit = stock
        .replace_execution_for_exec_with_tag(
            pred_exec,
            succ_handle,
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                succ_root_gpa,
            ))
            .unwrap(),
            succ_asid,
            (),
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .unwrap();
    // Prepare real ExecPreparations in `settling` state for (5 -> 6).
    // SAFETY: test owns predecessor handle.
    let pred_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            pred_mm,
            core::num::NonZeroU64::MIN,
        )
    };
    let identity = carrick_core_abi::service::ServiceIdentity {
        birth: carrick_core_abi::service::ServiceBirth {
            origin: carrick_core_abi::service::ServiceOrigin::Descendant,
            process: carrick_sched_core::process::TaskKey {
                id: carrick_sched_core::process::TaskId::from_registry_allocation(
                    core::num::NonZeroI32::new(pred_exec.binding.task.raw() as i32).unwrap(),
                ),
                serial: carrick_sched_core::process::TaskSerial::from_raw_u64(
                    pred_exec.binding.thread_generation.raw(),
                )
                .unwrap(),
            },
            thread: pred_exec.binding.thread_generation,
            record: carrick_sched_core::RecordRef {
                id: carrick_sched_core::RecordId::PLACEHOLDER,
                incarnation: 1,
            },
            mm: pred_handle,
        },
        execution: pred_exec.binding.generation,
        sequence: core::num::NonZeroU64::MIN,
    };
    let mut owner = carrick_hal::exec_owner::ExecPreparations::<()>::default();
    let claim = owner
        .claim(identity, succ_mm, core::num::NonZeroU64::new(7).unwrap())
        .unwrap();
    let adoption_receipt = claim.receipt();
    owner.stage(adoption_receipt, ()).unwrap();
    owner.seal(adoption_receipt).unwrap();
    let adopted_custody = owner.adopt(adoption_receipt, pred_mm).unwrap().custody;
    assert_eq!(owner.settling(), 1);
    assert_eq!(owner.census().settled, 0);

    let mut predecessors = carrick_hal::fork_stock::ExecPredecessorCustody::<
        carrick_hal::asid::AsidGeneration,
    >::new(owner.owner_id(), stock.stock_id());
    match commit {
        carrick_hal::fork_stock::ExecCommit::Replaced(receipt) => {
            predecessors.adopt(adopted_custody, receipt).unwrap()
        }
        _ => panic!("expected Replaced exec commit"),
    }
    assert_eq!(predecessors.adopted_len(), 1);
    assert_eq!(predecessors.release_permitted_len(), 0);

    // Switch CPU 3 onto successor 6 while keeping predecessor 5 published.
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let pred_space = zone.spaces.find(5).unwrap();
    let succ_space = zone.spaces.publish_closed(6, succ_ttbr, succ_ttbr).unwrap();
    zone.spaces.open(succ_space);
    let slot = carrick_guest_arch::SlotId::new(CPU as u8);
    zone.release_space(slot);
    zone.drive(slot, 6, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot(slot, 6, Some(3), 1, &carrick_sched_core::OwedPasses::new());
    zone.enter_guest(slot);
    zone.install_space(slot, 6).unwrap();
    let task_offset = carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
        + (CPU as usize) * core::mem::size_of::<carrick_el1_abi::CurrentTask>();
    // SAFETY: slot 3 CurrentTask in test region.
    let task = unsafe { &*ptr.add(task_offset).cast::<carrick_el1_abi::CurrentTask>() };
    task.mm.key.store(6, core::sync::atomic::Ordering::Release);

    // Also keep slot 1 occupying predecessor 5 for Step 2, and hold a REAL
    // transfer pin in `region`'s `FrameGrantResidencyTable` on MM 5 for Step 3
    // (`ReleaseNotNow(ReleaseWait::NextDrain)`).
    let peer_slot = carrick_guest_arch::SlotId::new(1);
    zone.install_space(peer_slot, 5).unwrap();
    let residency_holder = resolve_custody_residency(region, &NoopResolver).unwrap();
    let residency = residency_holder.view().unwrap();
    let row = carrick_core_abi::FrameGrantResidencyIdentity {
        mm_key: 5,
        semantic_base: 0x1000_0000,
        physical_ipa: 0x40_0000,
        len: 4096,
        mapping_id: 1,
        frame_id: 1,
        owner_generation: 1,
        inventory_revision: 1,
    };
    assert!(residency.publish(row).is_some());
    let page = residency.lookup(5, 0x1000_0000).unwrap();
    let transfer_pin = residency
        .pin_transfer(page)
        .expect("acquire real transfer pin");

    let effects = carrick_el1_abi::ExecCommitEffects::COMPLETE;
    let run_op12 =
        |owner: &mut carrick_hal::exec_owner::ExecPreparations<()>,
         stock: &mut carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
         predecessors: &mut carrick_hal::fork_stock::ExecPredecessorCustody<
            carrick_hal::asid::AsidGeneration,
        >| {
            let owner = core::cell::RefCell::new(owner);
            let pred_cell = core::cell::RefCell::new(predecessors);
            serve_exec_settle(
                region,
                cpu,
                5,
                6,
                u64::from(CPU),
                effects.bits(),
                succ_ttbr,
                |p, s| {
                    let pred = pred_cell.borrow();
                    pred.has_adopted(p, s) || pred.has_borrowed(p, s)
                },
                |p, s, e| arm_route_exec_settlement(&mut owner.borrow_mut(), p, s, e),
                |_, _, settled, _| {
                    Ok(pred_cell
                        .borrow_mut()
                        .settle_borrowed(settled)
                        .map(|_| true))
                },
                |settled| pred_cell.borrow_mut().permit_release(settled),
                |zone, permitted| {
                    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
                    let mut sink = carrick_hal::fork_stock::DropReleases::new(carrier);
                    // SAFETY: test stock holds no real table pages to clear.
                    unsafe {
                        settle_arm_exec_predecessor(
                            stock,
                            &mut ledger,
                            &NoVenue,
                            &mut sink,
                            &NoopResolver,
                            &NoopInventory,
                            region,
                            zone,
                            permitted,
                        )
                    }
                    .unwrap()
                },
                |permitted| pred_cell.borrow_mut().defer_permitted(permitted),
            )
            .unwrap()
        };
    let run_drain =
        |stock: &mut carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
         predecessors: &mut carrick_hal::fork_stock::ExecPredecessorCustody<
            carrick_hal::asid::AsidGeneration,
        >| {
            let permitted = predecessors.take_permitted();
            drain_arm_exec_predecessors(
                permitted,
                |receipt| {
                    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
                    let mut sink = carrick_hal::fork_stock::DropReleases::new(carrier);
                    // SAFETY: test stock holds no real table pages to clear.
                    unsafe {
                        settle_arm_exec_predecessor(
                            stock,
                            &mut ledger,
                            &NoVenue,
                            &mut sink,
                            &NoopResolver,
                            &NoopInventory,
                            region,
                            zone,
                            receipt,
                        )
                    }
                    .unwrap()
                },
                |receipt| predecessors.defer_permitted(receipt),
            )
        };

    // 1. Predecessor 5 still published -> op 12 commits exec settlement ONCE,
    //    moves receipt into `release_permitted`, and answers Deferred(SpaceStillPublished)
    //    with wire reply `[METADATA_GRANT_SUCCESS, 1, 0, 0]` (never DENIED, #4170 P0-2).
    let outcome = run_op12(&mut owner, &mut stock, &mut predecessors);
    assert_eq!(
        outcome,
        ExecSettleOutcome::Deferred(ExecPredecessorWait::SpaceStillPublished)
    );
    assert_eq!(
        outcome.wire_reply(),
        [METADATA_GRANT_SUCCESS, 1, 0, 0],
        "Deferred op 12 must answer SUCCESS+deferred=1, never DENIED"
    );
    assert_eq!(owner.settling(), 0);
    assert_eq!(owner.census().settled, 1);
    assert_eq!(predecessors.adopted_len(), 0);
    assert_eq!(predecessors.release_permitted_len(), 1);

    // 2. Unpublish 5, keep peer slot 1 occupying 5 -> drain still defers
    //    (SlotStillOccupied), keeping receipt queued and unreleased.
    zone.spaces.close(pred_space);
    zone.spaces.free(pred_space);
    assert_eq!(run_drain(&mut stock, &mut predecessors), (0, 1));
    assert_eq!(predecessors.release_permitted_len(), 1);

    // 3. Release peer slot 1 while a REAL transfer pin blocks `release_mm_memory`
    //    -> real `ForkStock::settle_exec_predecessor` returns `ReleaseNotNow(NextDrain)`,
    //    so drain still defers without dropping the receipt.
    zone.release_space(peer_slot);
    assert_eq!(run_drain(&mut stock, &mut predecessors), (0, 1));
    assert_eq!(predecessors.release_permitted_len(), 1);

    // 4. Release the real transfer pin -> drain releases predecessor EXACTLY ONCE!
    drop(transfer_pin);
    assert_eq!(run_drain(&mut stock, &mut predecessors), (1, 0));
    assert_eq!(predecessors.release_permitted_len(), 0);

    // 5. Second drain is a clean no-op, and duplicate op 12 is Denied while
    //    census stays 1 (no double settlement, no double predecessor release).
    assert_eq!(run_drain(&mut stock, &mut predecessors), (0, 0));
    let dup = run_op12(&mut owner, &mut stock, &mut predecessors);
    assert_eq!(dup, ExecSettleOutcome::Denied);
    assert_eq!(dup.wire_reply(), [METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    assert_eq!(owner.census().settled, 1);
}

struct SupplyTestBacking {
    released: std::sync::Arc<core::sync::atomic::AtomicUsize>,
}

struct SupplyTestChild {
    grants: Option<carrick_hal::physical_grants::NativePhysicalGrants<SupplyTestBacking>>,
    rollback: std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
}

impl core::fmt::Debug for SupplyTestChild {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SupplyTestChild").finish_non_exhaustive()
    }
}

impl carrick_hal::fork_stock::ReleasesOnDrop for SupplyTestChild {}

impl carrick_hal::physical_grants::NativeSupplyCustody for SupplyTestChild {
    type Backing = SupplyTestBacking;
    fn supplied(
        &mut self,
    ) -> Option<&mut carrick_hal::physical_grants::NativePhysicalGrants<Self::Backing>> {
        self.grants.as_mut()
    }
}

impl carrick_hal::physical_grants::NativePreparedSupplyCustody for SupplyTestChild {
    fn retained_prepared_frame(
        &self,
        _: carrick_guest_arch::UserVa,
    ) -> Option<carrick_el1_abi::PortalForkCustody> {
        None
    }

    fn prepared_supply(
        &mut self,
        owner: carrick_hal::GuestFrameOwner,
    ) -> (
        &mut carrick_hal::physical_grants::NativePhysicalGrants<Self::Backing>,
        std::sync::Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
    ) {
        let grants = self
            .grants
            .get_or_insert_with(|| carrick_hal::physical_grants::NativePhysicalGrants::new(owner));
        (grants, std::sync::Arc::clone(&self.rollback))
    }
}

fn test_guest_grant_admission() -> carrick_el1_abi::CowSupplyAdmission {
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    // SAFETY: test constructs a valid stamped capability record advertising GuestGrant.
    let record = unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::Siblings,
            cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
            vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::MIN,
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::GuestGrant,
            private_file_venue: PrivateFileVenue::OwnerGrant,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    };
    carrick_el1_abi::CowSupplyAdmission::of_record(Some(record))
        .expect("GuestGrant record must admit COW supply")
}

struct SupplyTestAuthority {
    next_id: core::sync::atomic::AtomicU64,
    mappings: std::sync::Mutex<
        std::collections::BTreeMap<
            carrick_hal::MappingId,
            (
                carrick_hal::FrameId,
                carrick_hal::MappingGeneration,
                carrick_guest_mem::Gpa,
                carrick_hal::FrameLength,
            ),
        >,
    >,
}

impl SupplyTestAuthority {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            next_id: core::sync::atomic::AtomicU64::new(1),
            mappings: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    fn next(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::new(
            self.next_id
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed),
        )
        .unwrap()
    }

    fn live_count(&self) -> usize {
        self.mappings.lock().unwrap().len()
    }
}

impl carrick_hal::FrameCowAuthority for SupplyTestAuthority {
    fn quiesce(
        &self,
    ) -> Result<Box<dyn carrick_hal::FrameCowQuiesce>, Box<dyn std::error::Error + Send + Sync>>
    {
        Ok(Box::new(()))
    }

    fn reserve(
        &self,
        frame_candidates: usize,
        mapping_candidates: usize,
        event_count: usize,
    ) -> Result<carrick_hal::FrameInventoryReservation, Box<dyn std::error::Error + Send + Sync>>
    {
        let tx = carrick_hal::KernelTransactionId::from_kernel_allocation(self.next());
        let frames = (0..frame_candidates)
            .map(|_| carrick_hal::FrameId::from_kernel_allocation(self.next()))
            .collect();
        let mappings = (0..mapping_candidates)
            .map(|_| carrick_hal::MappingId::from_kernel_allocation(self.next()))
            .collect();
        Ok(
            carrick_hal::FrameInventoryReservation::from_kernel_candidates(
                carrick_hal::FrameInventoryProvenance::from_kernel_entropy([0x5a; 32]),
                carrick_hal::FrameInventoryBatch::prepare(
                    tx,
                    carrick_hal::FrameEventCapacity::for_event_count(event_count)?,
                )?,
                frames,
                mappings,
            ),
        )
    }

    fn apply(
        &self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut map = self.mappings.lock().unwrap();
        for event in commit.batch().events() {
            match *event {
                carrick_hal::FrameInventoryEvent::PrepareMapping {
                    frame,
                    mapping,
                    gpa,
                    length,
                    ..
                } => {
                    map.insert(
                        mapping,
                        (
                            frame,
                            carrick_hal::MappingGeneration::from_backend_counter(
                                core::num::NonZeroU64::MIN,
                            ),
                            gpa,
                            length,
                        ),
                    );
                }
                carrick_hal::FrameInventoryEvent::UnmapMapping { mapping, .. } => {
                    map.remove(&mapping);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_with_receipt(
        &self,
        commit: carrick_hal::FrameInventoryCommit<()>,
    ) -> Result<carrick_hal::FrameInventoryApplyReceipt, Box<dyn std::error::Error + Send + Sync>>
    {
        let transaction = commit.batch().transaction();
        let mappings = commit
            .batch()
            .events()
            .iter()
            .filter_map(|event| match *event {
                carrick_hal::FrameInventoryEvent::PrepareMapping { mapping, frame, .. } => {
                    Some((mapping, frame))
                }
                _ => None,
            })
            .collect();
        self.apply(commit)?;
        Ok(
            carrick_hal::FrameInventoryApplyReceipt::from_kernel_authority(
                Default::default(),
                carrick_hal::FrameInventoryProvenance::from_kernel_entropy([0x5a; 32]),
                transaction,
                core::num::NonZeroU64::new(5).unwrap(),
                1u64,
                mappings,
            ),
        )
    }

    fn mapping_is_live(
        &self,
        mapping: carrick_hal::MappingId,
        frame: carrick_hal::FrameId,
        gpa: carrick_guest_mem::Gpa,
        length: carrick_hal::FrameLength,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let map = self.mappings.lock().unwrap();
        Ok(map
            .get(&mapping)
            .is_some_and(|&(f, _, g, l)| f == frame && g == gpa && l == length))
    }

    fn frame_mapping_count(
        &self,
        frame: carrick_hal::FrameId,
    ) -> Result<Option<usize>, Box<dyn std::error::Error + Send + Sync>> {
        let map = self.mappings.lock().unwrap();
        Ok(Some(
            map.values().filter(|&&(f, _, _, _)| f == frame).count(),
        ))
    }

    fn mapping_is_live_exact_generation(
        &self,
        mapping: carrick_hal::MappingId,
        frame: carrick_hal::FrameId,
        generation: carrick_hal::MappingGeneration,
        gpa: carrick_guest_mem::Gpa,
        length: carrick_hal::FrameLength,
    ) -> bool {
        let map = self.mappings.lock().unwrap();
        map.get(&mapping).is_some_and(|&(f, g_gen, g, l)| {
            f == frame && g_gen == generation && g == gpa && l == length
        })
    }
}

struct SupplyTestInventory(std::sync::Arc<SupplyTestAuthority>);

impl carrick_hal::PhysicalFrameInventory for SupplyTestInventory {
    fn bind(
        &self,
        _: carrick_hal::GuestFrameOwner,
    ) -> std::sync::Arc<dyn carrick_hal::FrameCowAuthority> {
        let auth: std::sync::Arc<SupplyTestAuthority> = std::sync::Arc::clone(&self.0);
        auth
    }

    fn allocate_backing_ids(
        &self,
    ) -> Result<
        (carrick_hal::FrameId, carrick_hal::MappingId),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok((
            carrick_hal::FrameId::from_kernel_allocation(self.0.next()),
            carrick_hal::MappingId::from_kernel_allocation(self.0.next()),
        ))
    }

    fn retire_mm(
        &self,
        _: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, carrick_hal::MmRetireBroken> {
        let mut map = self.0.mappings.lock().unwrap();
        let count = map.len();
        map.clear();
        Ok(count)
    }

    fn frame_is_mapped(&self, frame: carrick_hal::FrameId) -> bool {
        self.0
            .mappings
            .lock()
            .unwrap()
            .values()
            .any(|&(f, _, _, _)| f == frame)
    }
}

/// P0-4 production-entry witness for `supply_arm_child_cow_grants`:
/// exercises the shared ARM COW refill orchestration across:
/// 1. 4 KiB page fault (`split_tables == 0`) -> refills `REFILL_GRANTS` (4)
///    table-less grants via `cow_refill_count` + `publish_native_cow_grant`;
/// 2. settling a guest-completed `USED` COW grant via `settle_native_cow_grants`
///    on the next supply call;
/// 3. armed 2 MiB block fault (`split_tables == 1`) -> computes `split_tables = 1`
///    from `arm_cow_fault_split`, refills a split-table grant via
///    `publish_native_cow_grant` carrying a real reserved fork-stock table page;
/// 4. quarantined child -> returns `Ok(None)` without allocating.
#[test]
fn supply_arm_child_cow_grants_refills_page_and_block_splits_and_settles_completions() {
    const DESC_VALID: u64 = 1 << 0;
    const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
    const AP_RO: u64 = 0b11 << 6;
    const SW_EL1_COW: u64 = 1 << 55;
    const SW_EL1_PRIVATE: u64 = 1 << 56;
    const SW_EL1_MAY_WRITE: u64 = 1 << 57;

    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::<
        carrick_hal::asid::AsidAllocator,
        SupplyTestChild,
    >::new(carrier, None, carrick_hal::asid::AsidAllocator::new());
    // Seed fork-stock table pages so `publish_native_cow_grant` can reserve split tables.
    let split_pages: Vec<_> = (0..8u64)
        .map(|i| {
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                0x50_0000 + i * 4096,
            ))
            .unwrap()
        })
        .collect();
    stock
        .install(
            split_pages,
            carrick_hal::fork_stock::TableReserve::EMPTY,
            Vec::new(),
        )
        .unwrap();

    let child_mm = carrick_el1_abi::ReservationMm::new(5).unwrap();
    let child_root =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x9_0000))
            .unwrap();
    let l1_gpa = 0x9_1000u64;
    let l2_gpa = 0x9_2000u64;
    let l3_gpa = 0x9_3000u64;
    let page_va = 0x0000_0000_0040_1000u64;
    let block_va = 0x0000_0000_0060_0000u64;
    let mut venue = MapVenue::new(&[0x9_0000, l1_gpa, l2_gpa, l3_gpa]);
    // L0[0] -> L1 -> L2
    venue.write_u64(0x9_0000, l1_gpa | DESC_VALID | DESC_TABLE_OR_PAGE);
    venue.write_u64(l1_gpa, l2_gpa | DESC_VALID | DESC_TABLE_OR_PAGE);
    // L2[2] (0x40_0000) -> L3 table; L3[1] (0x40_1000) -> 4 KiB RO page leaf (split_tables = 0)
    venue.write_u64(l2_gpa + 2 * 8, l3_gpa | DESC_VALID | DESC_TABLE_OR_PAGE);
    venue.write_u64(l3_gpa + 8, 0x20_0000 | DESC_VALID | DESC_TABLE_OR_PAGE);
    // L2[3] (0x60_0000) -> armed 2 MiB block descriptor (valid bit 0, table bit 0,
    // RO, EL1-private, COW-armed, write-intent -> split_tables = 1).
    let armed_l2_block =
        0x40_0000 | DESC_VALID | AP_RO | SW_EL1_COW | SW_EL1_PRIVATE | SW_EL1_MAY_WRITE;
    assert!(
        carrick_mmu_core::aarch64::descriptor_txn::guest_cow::is_guest_cow_write_leaf(
            2,
            armed_l2_block
        )
    );
    venue.write_u64(l2_gpa + 3 * 8, armed_l2_block);
    assert_eq!(arm_cow_fault_split(&venue, child_root, block_va), Some(1));

    let authority = SupplyTestAuthority::new();
    let inventory: std::sync::Arc<dyn carrick_hal::PhysicalFrameInventory> =
        std::sync::Arc::new(SupplyTestInventory(std::sync::Arc::clone(&authority)));
    let owner = carrick_hal::GuestFrameOwner {
        native_mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(5).unwrap()),
        root_generation: carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(77).unwrap(),
        ),
    };
    let asid = stock.tags().allocate().unwrap();
    // SAFETY: test owns closed child handle.
    let handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            child_mm,
            core::num::NonZeroU64::new(77).unwrap(),
        )
    };
    let root_exec = GrantExecution::new(
        carrick_guest_arch::CpuId::new(CPU),
        carrick_el1_abi::ExecutionBinding {
            task: carrick_el1_abi::EntryTaskKey::from_raw(1),
            generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
            mm: carrick_el1_abi::EntryMmKey::from_raw(90),
            thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(1),
        },
        carrick_guest_arch::AddressContext {
            root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                0x4_0000,
            ))
            .unwrap(),
            mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(90).unwrap()),
            generation: carrick_guest_arch::ContextGeneration::new(core::num::NonZeroU64::MIN),
        },
    );
    let _ = stock
        .replace_execution_for_exec_with_tag(
            root_exec,
            handle,
            child_root,
            asid,
            SupplyTestChild {
                grants: Some(carrick_hal::physical_grants::NativePhysicalGrants::new(
                    owner,
                )),
                rollback: std::sync::Arc::default(),
            },
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .unwrap();

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = storage.as_mut_ptr();
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let pool = region.cow_grant_pool().unwrap();
    let (_, zone) =
        crate::stopped_abi::stopped_records(region, carrick_guest_arch::CpuId::new(0)).unwrap();
    let space_idx = zone.spaces.publish_closed(5, 0x9_0000, 0x9_0000).unwrap();
    zone.spaces.open(space_idx);
    let exclusion = zone.spaces.raise_and_wait_for_editor(space_idx, || {});

    let admission = test_guest_grant_admission();
    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
    let released = std::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));
    let mut next_ipa = 0x80_0000u64;

    // 1. Page fault (split_tables == 0) -> refills REFILL_GRANTS (4) table-less grants.
    let supplied = supply_arm_child_cow_grants(
        &mut stock,
        &mut ledger,
        &venue,
        handle,
        pool,
        admission,
        &exclusion,
        page_va,
        |owner, rollback| {
            let ipa = next_ipa;
            next_ipa += carrick_el1_abi::COW_GRANT_SIZE;
            let staged =
                carrick_hal::physical_grants::StagedPhysicalGrants::stage_with_permissions(
                    rollback,
                    std::sync::Arc::clone(&inventory),
                    [carrick_guest_arch::FrameGpa::new(ipa)],
                    0,
                    carrick_el1_abi::COW_GRANT_SIZE,
                    owner,
                    carrick_hal::physical_grants::COW_GRANT_PERMISSIONS,
                )?;
            Ok((
                ipa,
                staged.with_backing(SupplyTestBacking {
                    released: std::sync::Arc::clone(&released),
                }),
            ))
        },
        |b| {
            b.released
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released)
        },
    )
    .unwrap();
    assert_eq!(supplied, Some(true));
    assert_eq!(
        pool.ready(5).filter(|g| g.tables.is_empty()).count(),
        carrick_hal::physical_grants::NativePhysicalGrants::<SupplyTestBacking>::REFILL_GRANTS,
        "4 KiB COW fault must refill REFILL_GRANTS table-less grants"
    );

    // 2. Consume ALL READY grants (simulating EL1 COW completions) and call
    //    `supply_arm_child_cow_grants` again -> settles USED completions AND refills to REFILL_GRANTS.
    let mut completed_count = 0usize;
    while let Some(claimed) = pool.claim(5, 0) {
        let completion = carrick_el1_abi::CowGrantCompletion {
            grant: claimed,
            purpose: carrick_el1_abi::CowGrantPurpose::UserWrite,
            span_va: page_va,
            span_len: carrick_el1_abi::COW_GRANT_SIZE,
            old_ipa: 0x20_0000,
            new_ipa: claimed.physical_ipa,
            tables_linked: 0,
        };
        assert!(pool.complete(&completion));
        completed_count += 1;
    }
    assert_eq!(
        completed_count,
        carrick_hal::physical_grants::NativePhysicalGrants::<SupplyTestBacking>::REFILL_GRANTS
    );
    let exclusion = zone.spaces.raise_and_wait_for_editor(space_idx, || {});
    assert_eq!(pool.completions(&exclusion).count(), completed_count);

    let supplied2 = supply_arm_child_cow_grants(
        &mut stock,
        &mut ledger,
        &venue,
        handle,
        pool,
        admission,
        &exclusion,
        page_va,
        |owner, rollback| {
            let ipa = next_ipa;
            next_ipa += carrick_el1_abi::COW_GRANT_SIZE;
            let staged =
                carrick_hal::physical_grants::StagedPhysicalGrants::stage_with_permissions(
                    rollback,
                    std::sync::Arc::clone(&inventory),
                    [carrick_guest_arch::FrameGpa::new(ipa)],
                    0,
                    carrick_el1_abi::COW_GRANT_SIZE,
                    owner,
                    carrick_hal::physical_grants::COW_GRANT_PERMISSIONS,
                )?;
            Ok((
                ipa,
                staged.with_backing(SupplyTestBacking {
                    released: std::sync::Arc::clone(&released),
                }),
            ))
        },
        |_| Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released),
    )
    .unwrap();
    assert_eq!(supplied2, Some(true));
    assert_eq!(
        pool.completions(&exclusion).count(),
        0,
        "supply_arm_child_cow_grants must settle USED completions"
    );
    assert_eq!(
        pool.ready(5).filter(|g| g.tables.is_empty()).count(),
        carrick_hal::physical_grants::NativePhysicalGrants::<SupplyTestBacking>::REFILL_GRANTS
    );

    // 3. Armed 2 MiB block fault (split_tables == 1) -> publishes 1 split-table grant.
    let supplied_block = supply_arm_child_cow_grants(
        &mut stock,
        &mut ledger,
        &venue,
        handle,
        pool,
        admission,
        &exclusion,
        block_va,
        |owner, rollback| {
            let ipa = next_ipa;
            next_ipa += carrick_el1_abi::COW_GRANT_SIZE;
            let staged =
                carrick_hal::physical_grants::StagedPhysicalGrants::stage_with_permissions(
                    rollback,
                    std::sync::Arc::clone(&inventory),
                    [carrick_guest_arch::FrameGpa::new(ipa)],
                    0,
                    carrick_el1_abi::COW_GRANT_SIZE,
                    owner,
                    carrick_hal::physical_grants::COW_GRANT_PERMISSIONS,
                )?;
            Ok((
                ipa,
                staged.with_backing(SupplyTestBacking {
                    released: std::sync::Arc::clone(&released),
                }),
            ))
        },
        |_| Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released),
    )
    .unwrap();
    assert_eq!(supplied_block, Some(true));
    assert_eq!(
        pool.ready(5)
            .filter(|g| g.serves(1) && !g.tables.is_empty())
            .count(),
        1,
        "armed 2 MiB block fault must publish one split-table COW grant"
    );

    // 4. Stale handle is refused with Ok(None) and zero new allocations.
    // SAFETY: test constructs a mismatched incarnation handle for negative witness.
    let stale_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            child_mm,
            core::num::NonZeroU64::new(78).unwrap(),
        )
    };
    let live_before = authority.live_count();
    assert_eq!(
        supply_arm_child_cow_grants(
            &mut stock,
            &mut ledger,
            &venue,
            stale_handle,
            pool,
            admission,
            &exclusion,
            page_va,
            |_, _| panic!("stale handle must not allocate"),
            |_| unreachable!(),
        )
        .unwrap(),
        None
    );
    assert_eq!(authority.live_count(), live_before);
}

/// P0-4 production-entry witness for `stage_arm_child_backing_reply`:
/// exercises live child backing staging (verifying permissions & `DescriptorTxn`),
/// EOF beyond truncated file bytes -> `ArmChildBackingStage::Eof` without
/// allocation, and stale handle -> `ArmChildBackingStage::Refused` without
/// allocation.
#[test]
fn stage_arm_child_backing_reply_stages_eof_and_refuses_stale_handle() {
    let carrier = core::num::NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::<
        carrick_hal::asid::AsidAllocator,
        SupplyTestChild,
    >::new(carrier, None, carrick_hal::asid::AsidAllocator::new());
    let split_pages: Vec<_> = (0..8u64)
        .map(|i| {
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                0x60_0000 + i * 4096,
            ))
            .unwrap()
        })
        .collect();
    stock
        .install(
            split_pages,
            carrick_hal::fork_stock::TableReserve::EMPTY,
            Vec::new(),
        )
        .unwrap();

    let child_mm = carrick_el1_abi::ReservationMm::new(5).unwrap();
    let child_root =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0x9_0000))
            .unwrap();
    let authority = SupplyTestAuthority::new();
    let inventory: std::sync::Arc<dyn carrick_hal::PhysicalFrameInventory> =
        std::sync::Arc::new(SupplyTestInventory(std::sync::Arc::clone(&authority)));
    let owner = carrick_hal::GuestFrameOwner {
        native_mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(5).unwrap()),
        root_generation: carrick_guest_arch::ContextGeneration::new(
            core::num::NonZeroU64::new(77).unwrap(),
        ),
    };
    let asid = stock.tags().allocate().unwrap();
    // SAFETY: test owns closed child handle.
    let handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            child_mm,
            core::num::NonZeroU64::new(77).unwrap(),
        )
    };
    let root_exec = GrantExecution::new(
        carrick_guest_arch::CpuId::new(CPU),
        carrick_el1_abi::ExecutionBinding {
            task: carrick_el1_abi::EntryTaskKey::from_raw(1),
            generation: carrick_el1_abi::SnapshotGeneration::from_raw(1),
            mm: carrick_el1_abi::EntryMmKey::from_raw(90),
            thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(1),
        },
        carrick_guest_arch::AddressContext {
            root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                0x4_0000,
            ))
            .unwrap(),
            mm: carrick_guest_arch::MmGeneration::new(core::num::NonZeroU64::new(90).unwrap()),
            generation: carrick_guest_arch::ContextGeneration::new(core::num::NonZeroU64::MIN),
        },
    );
    let _ = stock
        .replace_execution_for_exec_with_tag(
            root_exec,
            handle,
            child_root,
            asid,
            SupplyTestChild {
                grants: Some(carrick_hal::physical_grants::NativePhysicalGrants::new(
                    owner,
                )),
                rollback: std::sync::Arc::default(),
            },
            carrick_el1_abi::ExecPredecessorCustody::Replace,
        )
        .unwrap();

    let reply_slot = carrick_el1_abi::PortalGrantSlot::new();
    let window = carrick_el1_abi::PortalGrantWindow {
        operation: carrick_el1_abi::PortalOperation {
            carrier,
            mm: child_mm,
            incarnation: core::num::NonZeroU64::new(77).unwrap(),
            sequence: core::num::NonZeroU64::MIN,
        },
        mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
        range: carrick_el1_abi::ReservationRange::new(0x2000_0000, 0x2000_2000).unwrap(),
        protection: carrick_el1_abi::ReservationProtection::from_bits(5).unwrap(), // READ | EXEC
        fault_page: 0x2000_1000,
        host_backing: None,
        fork_sequence: None,
    };
    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
    let released = std::sync::Arc::new(core::sync::atomic::AtomicUsize::new(0));

    // 1. Stale handle -> Refused without allocating.
    // SAFETY: mismatched incarnation handle for negative witness.
    let stale_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            child_mm,
            core::num::NonZeroU64::new(78).unwrap(),
        )
    };
    assert!(matches!(
        stage_arm_child_backing_reply(
            &mut stock,
            &mut ledger,
            stale_handle,
            child_root,
            &reply_slot,
            window,
            None,
            |_, _, _, _, _| panic!("stale handle must not allocate"),
            |_| unreachable!(),
        )
        .unwrap(),
        ArmChildBackingStage::Refused
    ));

    // 2. Truncated file bytes (only 4 KiB while fault_page is at +4 KiB) -> Eof without allocating.
    let short_bytes = vec![0xabu8; 4096];
    assert!(matches!(
        stage_arm_child_backing_reply(
            &mut stock,
            &mut ledger,
            handle,
            child_root,
            &reply_slot,
            window,
            Some(&short_bytes),
            |_, _, _, _, _| panic!("EOF fault must not allocate"),
            |_| unreachable!(),
        )
        .unwrap(),
        ArmChildBackingStage::Eof
    ));

    // 3. Full 8 KiB backing -> stages reply with READ|EXEC perms and returns DescriptorTxn.
    let full_bytes = vec![0x55u8; 8192];
    let mut observed_perms = None;
    let mut observed_len = 0u64;
    let staged = stage_arm_child_backing_reply(
        &mut stock,
        &mut ledger,
        handle,
        child_root,
        &reply_slot,
        window,
        Some(&full_bytes),
        |owner, rollback, data_len, perms, bytes| {
            observed_perms = Some(perms);
            observed_len = data_len;
            assert_eq!(bytes.map(<[u8]>::len), Some(8192));
            let staged =
                carrick_hal::physical_grants::StagedPhysicalGrants::stage_with_permissions(
                    rollback,
                    std::sync::Arc::clone(&inventory),
                    [carrick_guest_arch::FrameGpa::new(0x90_0000)],
                    0,
                    data_len,
                    owner,
                    perms,
                )?;
            Ok(staged.with_backing(SupplyTestBacking {
                released: std::sync::Arc::clone(&released),
            }))
        },
        |b| {
            b.released
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released)
        },
    )
    .unwrap();
    let txn = match staged {
        ArmChildBackingStage::Staged(Some(txn)) => {
            assert_eq!(txn.root.raw(), child_root.address().raw());
            txn
        }
        other => panic!("expected Staged(Some(txn)), got {other:?}"),
    };
    assert_eq!(observed_len, carrick_el1_abi::COW_GRANT_SIZE);
    assert_eq!(
        observed_perms,
        Some(carrick_hal::MemPerms {
            read: true,
            write: false,
            exec: true,
        })
    );
    assert_eq!(authority.live_count(), 1);
    assert!(
        stock.offer_native_backing_reply(handle, child_root, &reply_slot, &txn),
        "staged backing reply must be offerable into reply_slot"
    );

    // 4. Mismatched root -> Refused without allocating.
    let wrong_root =
        carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(0xa_0000))
            .unwrap();
    assert!(matches!(
        stage_arm_child_backing_reply(
            &mut stock,
            &mut ledger,
            handle,
            wrong_root,
            &reply_slot,
            window,
            None,
            |_, _, _, _, _| panic!("mismatched root must not allocate"),
            |_| unreachable!(),
        )
        .unwrap(),
        ArmChildBackingStage::Refused
    ));
}

/// Round-4 P0-3 shared witness: after `serve_child_retire` commits retirement
/// and promotes an adopted exec predecessor via `permit_for_retiring_child`,
/// `settle_or_defer_arm_exec_predecessor` MUST re-park the linear token on
/// BOTH `ExecPredecessorRelease::Refused` AND `ExecPredecessorRelease::NotNow`
/// so op 5 returns `METADATA_GRANT_SUCCESS` and a later drain releases the
/// predecessor exactly once.
#[test]
fn serve_child_retire_requeues_post_commit_refused_and_not_now_exec_predecessors_for_later_drain() {
    use core::num::NonZeroU64;

    struct RecordingInventory(std::sync::Mutex<Vec<u64>>);
    impl carrick_hal::PhysicalFrameInventory for RecordingInventory {
        fn bind(
            &self,
            _: carrick_hal::GuestFrameOwner,
        ) -> std::sync::Arc<dyn carrick_hal::FrameCowAuthority> {
            unreachable!()
        }
        fn allocate_backing_ids(
            &self,
        ) -> Result<
            (carrick_hal::FrameId, carrick_hal::MappingId),
            Box<dyn std::error::Error + Send + Sync>,
        > {
            unreachable!()
        }
        fn retire_mm(
            &self,
            mm: carrick_guest_arch::MmGeneration,
        ) -> Result<usize, carrick_hal::MmRetireBroken> {
            self.0.lock().unwrap().push(mm.raw().get());
            Ok(0)
        }
        fn frame_is_mapped(&self, _: carrick_hal::FrameId) -> bool {
            false
        }
    }

    let carrier = NonZeroU64::new(1).unwrap();
    let mut stock = carrick_hal::fork_stock::ForkStock::new(
        carrier,
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let mut owner = carrick_hal::exec_owner::ExecPreparations::<()>::default();
    let predecessors = core::cell::RefCell::new(carrick_hal::fork_stock::ExecPredecessorCustody::<
        carrick_hal::asid::AsidGeneration,
    >::new(owner.owner_id(), stock.stock_id()));
    let inventory = RecordingInventory(std::sync::Mutex::new(Vec::new()));
    let lock = carrick_hal::return_settlement::SettlementLock::new();
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    let (address, offset) = stack_record(CPU);

    // Helper: admit predecessor child, replace with exec successor, adopt
    // predecessor custody, and prepare a pending-retirement lane for the successor.
    let setup_case = |stock: &mut carrick_hal::fork_stock::ForkStock<
        carrick_hal::asid::AsidAllocator,
        (),
    >,
                      owner: &mut carrick_hal::exec_owner::ExecPreparations<()>,
                      predecessors: &mut carrick_hal::fork_stock::ExecPredecessorCustody<
        carrick_hal::asid::AsidGeneration,
    >,
                      storage: &mut carrick_test_support::TestEl1Region,
                      root_mm_raw: u64,
                      pred_mm_raw: u64,
                      succ_mm_raw: u64,
                      pred_root: u64,
                      succ_root: u64,
                      tid: i32| {
        let pred_mm = carrick_el1_abi::ReservationMm::new(pred_mm_raw).unwrap();
        let succ_mm = carrick_el1_abi::ReservationMm::new(succ_mm_raw).unwrap();
        let succ_inc = NonZeroU64::new(77).unwrap();
        let pred_asid = admit_live_child_in_stock_with_incarnation(
            stock,
            carrier,
            root_mm_raw,
            pred_mm_raw,
            pred_root,
            NonZeroU64::MIN,
        );
        let pred_ttbr = (u64::from(pred_asid.asid().raw()) << 48) | pred_root;
        let pred_exec = carrick_hal::fork_stock::GrantExecution::new(
            cpu,
            carrick_el1_abi::ExecutionBinding {
                task: carrick_el1_abi::EntryTaskKey::from_raw(tid as u64),
                generation: carrick_el1_abi::SnapshotGeneration::from_raw(11),
                mm: carrick_el1_abi::EntryMmKey::from_raw(pred_mm_raw),
                thread_generation: carrick_el1_abi::EntryThreadGeneration::from_raw(101),
            },
            carrick_guest_arch::AddressContext {
                root: carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                    pred_root,
                ))
                .unwrap(),
                mm: carrick_guest_arch::MmGeneration::new(NonZeroU64::new(pred_mm_raw).unwrap()),
                generation: carrick_guest_arch::ContextGeneration::new(NonZeroU64::MIN),
            },
        );
        let succ_asid = stock.tags().allocate().unwrap();
        let succ_ttbr = (u64::from(succ_asid.asid().raw()) << 48) | succ_root;
        // SAFETY: fixture owns the successor MM handle.
        let succ_handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(carrier, succ_mm, succ_inc)
        };
        let commit = stock
            .replace_execution_for_exec_with_tag(
                pred_exec,
                succ_handle,
                carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
                    succ_root,
                ))
                .unwrap(),
                succ_asid,
                (),
                carrick_el1_abi::ExecPredecessorCustody::Replace,
            )
            .unwrap();
        // SAFETY: fixture owns the predecessor MM handle.
        let pred_handle = unsafe {
            carrick_el1_abi::El1MmHandle::from_admitted_owner(carrier, pred_mm, NonZeroU64::MIN)
        };
        let identity = carrick_core_abi::service::ServiceIdentity {
            birth: carrick_core_abi::service::ServiceBirth {
                origin: carrick_core_abi::service::ServiceOrigin::Descendant,
                process: carrick_sched_core::process::TaskKey {
                    id: carrick_sched_core::process::TaskId::from_registry_allocation(
                        core::num::NonZeroI32::new(tid).unwrap(),
                    ),
                    serial: carrick_sched_core::process::TaskSerial::from_raw_u64(101).unwrap(),
                },
                thread: carrick_el1_abi::EntryThreadGeneration::from_raw(101),
                record: carrick_sched_core::RecordRef {
                    id: carrick_sched_core::RecordId::PLACEHOLDER,
                    incarnation: 1,
                },
                mm: pred_handle,
            },
            execution: carrick_el1_abi::SnapshotGeneration::from_raw(11),
            sequence: NonZeroU64::MIN,
        };
        let claim_receipt = owner.claim(identity, succ_mm, succ_inc).unwrap().receipt();
        owner.stage(claim_receipt, ()).unwrap();
        owner.seal(claim_receipt).unwrap();
        let adopted = owner.adopt(claim_receipt, pred_mm).unwrap().custody;
        match commit {
            carrick_hal::fork_stock::ExecCommit::Replaced(receipt) => {
                predecessors.adopt(adopted, receipt).unwrap();
            }
            _ => panic!("expected Replaced exec commit"),
        }
        let (ptr, binding, context) = make_pending_retirement_lane_with_notifications(
            storage,
            succ_mm_raw,
            succ_ttbr,
            tid,
            true,
        );
        let record = carrick_el1_abi::NativeChildRetire::new(binding, context).unwrap();
        // SAFETY: aligned stack slot owned by this test.
        unsafe {
            ptr.add(offset)
                .cast::<carrick_el1_abi::NativeChildRetire>()
                .write(record);
        }
        (ptr, pred_ttbr, succ_ttbr)
    };

    // Case 1: post-commit `ExecPredecessorRelease::Refused` requeues the token;
    // op 5 still returns SUCCESS and a later drain releases predecessor MM 5 once.
    let mut storage_a = carrick_test_support::TestEl1Region::zeroed();
    let (ptr_a, _, succ_ttbr_a) = setup_case(
        &mut stock,
        &mut owner,
        &mut predecessors.borrow_mut(),
        &mut storage_a,
        90,
        5,
        6,
        0x9_0000,
        0xa_0000,
        41,
    );
    struct RequeueSettlement<'a> {
        stock: &'a core::cell::RefCell<
            carrick_hal::fork_stock::ForkStock<carrick_hal::asid::AsidAllocator, ()>,
        >,
    }
    // SAFETY: test settlement venue delegating live child lookup to `ForkStock`.
    unsafe impl ArmExclusionSettlementVenue for RequeueSettlement<'_> {
        fn settle_cow_completions(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            _: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            let stock = self.stock.borrow();
            let root = stock.child_root(mm).filter(|_| !stock.is_quarantined(mm))?;
            Some((root, false))
        }
    }

    let venue_a = MapVenue::new(&[0x9_0000, 0xa_0000]);
    let stock = core::cell::RefCell::new(stock);
    // SAFETY: test owns `storage_a` exclusively.
    let region_a = unsafe {
        RetainedAbiRegion::new(ptr_a, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
    };
    {
        let mut settlement = RequeueSettlement { stock: &stock };
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region_a, cpu) };
        let outcome = serve_child_retire(
            &mut crossing,
            &venue_a,
            &lock,
            [address.raw(), u64::from(CPU), 0],
            succ_ttbr_a,
            &noop_deliver,
            |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
            &mut settlement,
            |_, _, _| {},
            |_region, _zone, committed| {
                let adopted = predecessors
                    .borrow_mut()
                    .permit_for_retiring_child(committed);
                let permitted = adopted.expect("committed child must permit its exec predecessor");
                let released = settle_or_defer_arm_exec_predecessor(
                    permitted,
                    ExecPredecessorRelease::Refused,
                    |permitted| predecessors.borrow_mut().defer_permitted(permitted),
                );
                assert!(!released, "Refused must not report immediate release");
            },
            |_| {},
            |auth| stock.borrow_mut().commit_authenticated_child_retire(auth),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ChildRetireOutcome::Served([METADATA_GRANT_SUCCESS, 0, 0, 0]),
            "post-commit Refused predecessor release must not fail op 5"
        );
    }
    assert!(
        stock
            .borrow()
            .is_quarantined(carrick_el1_abi::ReservationMm::new(6).unwrap())
    );
    assert_eq!(predecessors.borrow().adopted_len(), 0);
    assert_eq!(
        predecessors.borrow().release_permitted_len(),
        1,
        "Refused predecessor must be re-parked in ExecPredecessorCustody"
    );
    let (_, zone_a) = crate::stopped_abi::stopped_records(region_a, cpu).unwrap();
    let mut ledger = carrick_hal::fork_stock::NoTableLedger;
    let mut sink = carrick_hal::fork_stock::DropReleases::new(carrier);
    let taken = predecessors.borrow_mut().take_permitted();
    assert_eq!(taken.len(), 1);
    let (released, deferred) = drain_arm_exec_predecessors(
        taken,
        |permitted| {
            // SAFETY: fixture venue retains `0x9_0000`.
            unsafe {
                settle_arm_exec_predecessor(
                    &mut stock.borrow_mut(),
                    &mut ledger,
                    &venue_a,
                    &mut sink,
                    &NoopResolver,
                    &inventory,
                    region_a,
                    zone_a,
                    permitted,
                )
            }
            .unwrap()
        },
        |permitted| predecessors.borrow_mut().defer_permitted(permitted),
    );
    assert_eq!((released, deferred), (1, 0));
    assert_eq!(predecessors.borrow().release_permitted_len(), 0);
    assert_eq!(*inventory.0.lock().unwrap(), vec![5]);

    // Case 2: post-commit `ExecPredecessorRelease::NotNow` (predecessor space still
    // published) requeues the token; unpublishing and draining releases MM 7 once.
    let mut storage_b = carrick_test_support::TestEl1Region::zeroed();
    let (ptr_b, pred_ttbr_b, succ_ttbr_b) = setup_case(
        &mut stock.borrow_mut(),
        &mut owner,
        &mut predecessors.borrow_mut(),
        &mut storage_b,
        91,
        7,
        8,
        0xb_0000,
        0xc_0000,
        42,
    );
    let venue_b = MapVenue::new(&[0xb_0000, 0xc_0000]);
    // SAFETY: test owns `storage_b` exclusively.
    let region_b = unsafe {
        RetainedAbiRegion::new(ptr_b, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap()
    };
    let (_, zone_b) = crate::stopped_abi::stopped_records(region_b, cpu).unwrap();
    let pred_space_b = zone_b
        .spaces
        .publish_closed(7, pred_ttbr_b, pred_ttbr_b)
        .unwrap();
    zone_b.spaces.open(pred_space_b);
    {
        let mut settlement = RequeueSettlement { stock: &stock };
        // SAFETY: stopped crossing on CPU 3.
        let mut crossing = unsafe { crate::stopped_abi::StoppedAbiCrossing::new(region_b, cpu) };
        let outcome = serve_child_retire(
            &mut crossing,
            &venue_b,
            &lock,
            [address.raw(), u64::from(CPU), 0],
            succ_ttbr_b,
            &noop_deliver,
            |exec, retire| stock.borrow_mut().authenticate_child_retire(exec, retire),
            &mut settlement,
            |_, _, _| {},
            |region, zone, committed| {
                let adopted = predecessors
                    .borrow_mut()
                    .permit_for_retiring_child(committed);
                let permitted = adopted.expect("committed child must permit its exec predecessor");
                let released = settle_or_defer_arm_exec_predecessor(
                    permitted,
                    |permitted| {
                        // SAFETY: fixture venue retains `0xb_0000`.
                        unsafe {
                            settle_arm_exec_predecessor(
                                &mut stock.borrow_mut(),
                                &mut ledger,
                                &venue_b,
                                &mut sink,
                                &NoopResolver,
                                &inventory,
                                region,
                                zone,
                                permitted,
                            )
                        }
                        .unwrap()
                    },
                    |permitted| predecessors.borrow_mut().defer_permitted(permitted),
                );
                assert!(!released, "NotNow must not report immediate release");
            },
            |_| {},
            |auth| stock.borrow_mut().commit_authenticated_child_retire(auth),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ChildRetireOutcome::Served([METADATA_GRANT_SUCCESS, 0, 0, 0]),
            "post-commit NotNow predecessor release must not fail op 5"
        );
    }
    assert_eq!(predecessors.borrow().release_permitted_len(), 1);
    assert_eq!(*inventory.0.lock().unwrap(), vec![5]);
    zone_b.spaces.free(pred_space_b);
    let taken = predecessors.borrow_mut().take_permitted();
    assert_eq!(taken.len(), 1);
    let (released, deferred) = drain_arm_exec_predecessors(
        taken,
        |permitted| {
            // SAFETY: fixture venue retains `0xb_0000`.
            unsafe {
                settle_arm_exec_predecessor(
                    &mut stock.borrow_mut(),
                    &mut ledger,
                    &venue_b,
                    &mut sink,
                    &NoopResolver,
                    &inventory,
                    region_b,
                    zone_b,
                    permitted,
                )
            }
            .unwrap()
        },
        |permitted| predecessors.borrow_mut().defer_permitted(permitted),
    );
    assert_eq!((released, deferred), (1, 0));
    assert_eq!(predecessors.borrow().release_permitted_len(), 0);
    assert_eq!(*inventory.0.lock().unwrap(), vec![5, 7]);
}

/// Round-5 P0-2 witness: the module-private `try_settled_arm_exclusion` over
/// concrete `ArmExclusion` runs COW -> reclaim -> returns before exposing
/// `SettledArmExclusion::proof`, runs zero settlement steps on `Busy`/`Stale`
/// refusal, lowers the exclusion gate on settlement error, and keeps the gate
/// raised until `SettledArmExclusion` drops.
#[test]
fn try_settled_arm_exclusion_settles_before_exposing_proof_and_releases_on_error() {
    use carrick_sched_core::spaces::notification::{
        ExclusionRefusal, SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };
    use carrick_sched_core::{EditorHolder, SlotId, Waker};

    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = storage.as_mut_ptr();
    // SAFETY: test owns `storage` exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (_, zone) =
        crate::stopped_abi::stopped_records(region, carrick_guest_arch::CpuId::new(CPU)).unwrap();
    let index = zone.spaces.publish_closed(42, 0x1000, 0x1000).unwrap();
    zone.spaces.open(index);
    let forward = |zone: &carrick_el1_abi::ZoneTables,
                   _: Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| noop_deliver(zone, effects);
    let access = SpaceAccess::notified(SpaceReleaseVenue {
        zone,
        waker: Waker::Host,
        deliver: SpaceWakeDelivery::Captured(&forward),
    });
    let holder = EditorHolder::from_slot(SlotId::new(0));
    let lock = carrick_hal::return_settlement::SettlementLock::new();

    struct StepRecorder<'a> {
        steps: &'a core::cell::RefCell<Vec<&'static str>>,
        expected_key: Option<u64>,
        fail_reclaim: bool,
    }
    // SAFETY: test-only settlement recorder verifying exclusion step ordering
    // and gate release on failure/drop.
    unsafe impl ArmExclusionSettlementVenue for StepRecorder<'_> {
        fn settle_cow_completions(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            if let Some(key) = self.expected_key {
                assert_eq!(excluded.key(), key);
            }
            self.steps.borrow_mut().push("cow");
            Ok(())
        }
        fn reclaim_retired_holders(
            &mut self,
            excluded: &carrick_sched_core::ExcludedEditor<'_>,
        ) -> Result<(), carrick_hal::TrapError> {
            if let Some(key) = self.expected_key {
                assert_eq!(excluded.key(), key);
            }
            self.steps.borrow_mut().push("reclaim");
            if self.fail_reclaim {
                return Err(carrick_hal::TrapError::Hypervisor("reclaim failed".into()));
            }
            Ok(())
        }
        fn child_root_and_loan(
            &mut self,
            mm: carrick_el1_abi::ReservationMm,
        ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
            if let Some(key) = self.expected_key {
                assert_eq!(mm.raw(), key);
            }
            self.steps.borrow_mut().push("returns");
            None
        }
    }

    // 1. Busy refusal: active editor blocks exclusion; zero settlement steps run.
    let editor = zone.spaces.try_begin_edit(index, 42, holder).unwrap();
    let steps = core::cell::RefCell::new(Vec::<&'static str>::new());
    let mut busy_rec = StepRecorder {
        steps: &steps,
        expected_key: None,
        fail_reclaim: false,
    };
    let mut busy_venue = ArmExclusion {
        zone_state: Some((region, zone)),
        venue: &NoVenue,
        lock: &lock,
        deliver: &noop_deliver,
        settlement: &mut busy_rec,
    };
    assert!(matches!(
        try_settled_arm_exclusion(access, index, 42, &mut busy_venue),
        Err(ArmExclusionError::Refused(ExclusionRefusal::Busy))
    ));
    assert!(
        steps.borrow().is_empty(),
        "Busy refusal must run no settlement step"
    );
    drop(editor);

    // 2. Stale refusal: wrong key runs zero settlement steps.
    let mut stale_rec = StepRecorder {
        steps: &steps,
        expected_key: None,
        fail_reclaim: false,
    };
    let mut stale_venue = ArmExclusion {
        zone_state: Some((region, zone)),
        venue: &NoVenue,
        lock: &lock,
        deliver: &noop_deliver,
        settlement: &mut stale_rec,
    };
    assert!(matches!(
        try_settled_arm_exclusion(access, index, 99, &mut stale_venue),
        Err(ArmExclusionError::Refused(ExclusionRefusal::Stale))
    ));
    assert!(steps.borrow().is_empty());

    // 3. Settlement error lowers the exclusion gate before returning.
    let mut failing_rec = StepRecorder {
        steps: &steps,
        expected_key: Some(42),
        fail_reclaim: true,
    };
    let mut failing_venue = ArmExclusion {
        zone_state: Some((region, zone)),
        venue: &NoVenue,
        lock: &lock,
        deliver: &noop_deliver,
        settlement: &mut failing_rec,
    };
    assert!(matches!(
        try_settled_arm_exclusion(access, index, 42, &mut failing_venue),
        Err(ArmExclusionError::Settlement(_))
    ));
    assert_eq!(*steps.borrow(), vec!["cow", "reclaim"]);
    let editor_after_err = zone
        .spaces
        .try_begin_edit(index, 42, holder)
        .expect("failed settlement must lower the exclusion gate before returning");
    drop(editor_after_err);

    // 4. Success settles COW -> reclaim -> returns BEFORE returning `SettledArmExclusion`,
    //    holds the exclusion gate raised while live, and lowers it on drop.
    steps.borrow_mut().clear();
    let mut ok_rec = StepRecorder {
        steps: &steps,
        expected_key: Some(42),
        fail_reclaim: false,
    };
    let mut ok_venue = ArmExclusion {
        zone_state: Some((region, zone)),
        venue: &NoVenue,
        lock: &lock,
        deliver: &noop_deliver,
        settlement: &mut ok_rec,
    };
    let (settled, _) = try_settled_arm_exclusion(access, index, 42, &mut ok_venue).unwrap();
    assert_eq!(*steps.borrow(), vec!["cow", "reclaim", "returns"]);
    assert_eq!(settled.proof().key(), 42);
    assert!(
        zone.spaces.try_begin_edit(index, 42, holder).is_none(),
        "SettledArmExclusion must keep the editor excluded while held"
    );
    drop(settled);
    let editor_after_drop = zone
        .spaces
        .try_begin_edit(index, 42, holder)
        .expect("dropping SettledArmExclusion must lower the gate");
    drop(editor_after_drop);
}

/// #4170 Round-6 P0-2 witness: `classify_native_cow_supply` with
/// `RegisteredStockRootAuthenticator` accepts ONLY a positively registered
/// live root (exact carrier, MM, root GPA, and incarnation) and denies an
/// unregistered MM, mismatched root GPA, and stale incarnation.
#[test]
fn classify_native_cow_supply_registered_root_authenticator_rejects_unregistered_and_stale() {
    let mut storage = carrick_test_support::TestEl1Region::zeroed();
    let ptr = storage.as_mut_ptr();
    let cpu = carrick_guest_arch::CpuId::new(CPU);
    let carrier = core::num::NonZeroU64::new(11).unwrap();
    let root_mm = carrick_el1_abi::ReservationMm::new(5).unwrap();
    let root_gpa = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
        TTBR0 & AARCH64_ROOT_ADDRESS_MASK,
    ))
    .unwrap();
    let other_root_gpa = carrick_guest_arch::RootGpa::page_aligned(
        carrick_guest_arch::FrameGpa::new((TTBR0 & AARCH64_ROOT_ADDRESS_MASK) + 0x20_0000),
    )
    .unwrap();
    let fault_va = 0x10_0000u64;

    // SAFETY: aligned zeroed TestEl1Region owned by this test.
    unsafe { crate::stopped_abi::test_lane::stopped_lane(ptr, CPU, root_mm.raw(), TTBR0) };
    // SAFETY: test owns the region exclusively.
    let region =
        unsafe { RetainedAbiRegion::new(ptr, carrick_el1_abi::EL1_REGION_SIZE as usize).unwrap() };
    let (_, zone) = crate::stopped_abi::stopped_records(region, cpu).unwrap();
    let entry = zone
        .space_entry(core::num::NonZeroU64::new(root_mm.raw()).unwrap())
        .unwrap();
    let incarnation =
        core::num::NonZeroU64::new(crate::stopped_abi::test_lane::ROOT_GENERATION).unwrap();
    entry
        .admit_notifications(incarnation, &carrick_sched_core::ShortLockSpin, &|owned| {
            let _ = owned.into_parts();
        })
        .unwrap();
    // SAFETY: test owns this root MM handle.
    let root_handle =
        unsafe { carrick_el1_abi::El1MmHandle::from_admitted_owner(carrier, root_mm, incarnation) };
    // SAFETY: stale incarnation handle for negative witness.
    let stale_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            root_mm,
            incarnation.checked_add(1).unwrap(),
        )
    };

    // Publish pending COW fault selection on CPU's portal slot.
    // SAFETY: retained ABI mapping owns the atomic portal slots record.
    let slots = unsafe {
        &*region
            .record_ptr::<carrick_el1_abi::MmPortalSlots>(
                carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize,
            )
            .unwrap()
    };
    assert!(slots.bind_carrier(carrier));
    let slot = slots.grant(CPU as usize).unwrap();
    let window = carrick_el1_abi::PortalGrantWindow {
        operation: carrick_el1_abi::PortalOperation {
            carrier,
            mm: root_mm,
            incarnation,
            sequence: core::num::NonZeroU64::MIN,
        },
        mapping_incarnation: carrick_el1_abi::ReservationIncarnation::new(1).unwrap(),
        range: carrick_el1_abi::ReservationRange::new(fault_va, fault_va + 4096).unwrap(),
        protection: carrick_el1_abi::ReservationProtection::from_bits(3).unwrap(),
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };
    assert!(slot.publish_cow_fault_selection(1, window));

    let mut auth = RegisteredStockRootAuthenticator;

    // 1. Unregistered root MM is strictly Denied.
    let stock_empty =
        carrick_hal::fork_stock::ForkStock::<carrick_hal::asid::AsidAllocator, ()>::new(
            carrier,
            None,
            carrick_hal::asid::AsidAllocator::new(),
        );
    assert!(
        matches!(
            classify_native_cow_supply(
                &stock_empty,
                region,
                cpu,
                TTBR0,
                fault_va,
                u64::from(CPU),
                &mut auth,
            ),
            CowSupplyDecision::Denied
        ),
        "unregistered root MM must be Denied"
    );

    // 2. Registered root at a DIFFERENT root GPA -> strictly Denied.
    let mut stock_wrong_root = carrick_hal::fork_stock::ForkStock::<
        carrick_hal::asid::AsidAllocator,
        (),
    >::new(carrier, None, carrick_hal::asid::AsidAllocator::new());
    stock_wrong_root
        .register_root(root_handle, other_root_gpa)
        .unwrap();
    assert!(
        matches!(
            classify_native_cow_supply(
                &stock_wrong_root,
                region,
                cpu,
                TTBR0,
                fault_va,
                u64::from(CPU),
                &mut auth,
            ),
            CowSupplyDecision::Denied
        ),
        "mismatched root GPA must be Denied"
    );

    // 3. Registered root with a DIFFERENT incarnation -> strictly Denied.
    let mut stock_stale =
        carrick_hal::fork_stock::ForkStock::<carrick_hal::asid::AsidAllocator, ()>::new(
            carrier,
            None,
            carrick_hal::asid::AsidAllocator::new(),
        );
    stock_stale.register_root(stale_handle, root_gpa).unwrap();
    assert!(
        matches!(
            classify_native_cow_supply(
                &stock_stale,
                region,
                cpu,
                TTBR0,
                fault_va,
                u64::from(CPU),
                &mut auth,
            ),
            CowSupplyDecision::Denied
        ),
        "stale registered root incarnation must be Denied"
    );

    // 4. Exact registered (carrier, root_mm, incarnation, root_gpa) -> Root(AuthenticatedRootCow).
    let mut stock_ok =
        carrick_hal::fork_stock::ForkStock::<carrick_hal::asid::AsidAllocator, ()>::new(
            carrier,
            None,
            carrick_hal::asid::AsidAllocator::new(),
        );
    stock_ok.register_root(root_handle, root_gpa).unwrap();
    match classify_native_cow_supply(
        &stock_ok,
        region,
        cpu,
        TTBR0,
        fault_va,
        u64::from(CPU),
        &mut auth,
    ) {
        CowSupplyDecision::Root(token) => {
            let (exec, handle, got_window, ()) = token.into_parts();
            assert_eq!(exec.binding.mm.raw(), root_mm.raw());
            assert_eq!(handle.mm(), root_mm);
            assert_eq!(handle.incarnation(), incarnation);
            assert_eq!(got_window.fault_page, fault_va);
        }
        other => panic!("expected authenticated Root decision, got {other:?}"),
    }
}
