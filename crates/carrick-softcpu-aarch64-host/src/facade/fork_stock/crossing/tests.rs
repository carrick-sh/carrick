//! Soft op 3 on its production crossing entry, `service_soft_fork_stock`
//! (the function the run loop's `GRANT_OP_FORK_STOCK` arm calls), over a
//! real `SoftStage2` whose EL1 region shows one stopped lane and a stock the
//! boot install filled. Every row reads the guest-visible X0 word and the
//! record EL1 reads back, and the parent frame's pin count in the core.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::num::NonZeroU64;
use std::sync::Arc;

use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_execution, test_lane};
use carrick_el1_abi::{
    EL1_BOOTSTRAP_METADATA_OFFSET, EL1_REGION_BASE, El1MmHandle, ForkStockExchange,
    ForkStockRefusal, ForkStockRequest, ForkStockSettlement, METADATA_GRANT_ERR_DENIED,
    METADATA_GRANT_SUCCESS, PortalForkCompletion, PortalForkCustody, PortalOperation,
    ReservationGeneration, ReservationMm, VforkBorrower, VforkLifecycleExchange,
};
use carrick_guest_arch::{CpuId, KernelVa};
use carrick_hal::MemPerms;
use carrick_hal::fork_stock::GrantExecution;
use carrick_sched_core::object_wait::{ObjectWaitKey, ObjectWaitSnapshot};
use carrick_sched_core::spaces::notification::SpaceWaitCause;

use super::super::tests::{UnusedInventory, resources};
use super::super::{SoftForkStock, SoftForkTables};
use super::service_soft_fork_stock;
use crate::facade::{GUEST_PAGE_BYTES, SoftAperture, SoftStage2};

/// The stopped lane: CPU 0 runs MM 5 under this TTBR0.
const CPU: u32 = 0;
const PARENT_MM: u64 = 5;
const CHILD_MM: u64 = 6;
const TTBR0: u64 = (4 << 48) | 0x9_0000;
/// Two parent frames with distinct high-bit tags; only `FRAME` is mapped.
const FRAME: u64 = 0x4_8000_5000;
const UNMAPPED: u64 = 0x4_8000_b000;
const FRAME_BYTES: [u8; 8] = 0xc3a5_9e37_0f1e_2d4b_u64.to_le_bytes();

struct Carrier {
    stage2: SoftStage2,
    aperture: SoftAperture,
    stock: SoftForkStock,
    region: *mut u8,
}

/// A soft carrier as boot leaves it for a forking root: the EL1 region shows
/// the stopped lane, the stock is installed through the production install
/// (one table arena and its lifecycle extent) and has no control window yet,
/// and the parent's frame is mapped and tagged.
fn carrier() -> Carrier {
    carrier_with_inventory(Arc::new(UnusedInventory))
}

fn carrier_with_inventory(inventory: Arc<dyn carrick_hal::PhysicalFrameInventory>) -> Carrier {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let aperture = SoftAperture::new().expect("allocate the aperture");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let len = carrick_el1_abi::EL1_REGION_SIZE;
    stage2
        .map_owned_anonymous(EL1_REGION_BASE, len, rw, false)
        .expect("map the EL1 region");
    let region = stage2
        .host_ptr(EL1_REGION_BASE, len as usize)
        .expect("the EL1 region's host bytes");
    // SAFETY: the zeroed EL1 region this test's stage 2 owns.
    unsafe { test_lane::stopped_lane(region, CPU, PARENT_MM, TTBR0) };
    let stock = SoftForkStock::new(stage2.core.carrier().raw());
    let tables = SoftForkTables::first_pool_slots(1).expect("one pool slot");
    stock
        .install(&mut stage2, &aperture, resources(&tables, &inventory))
        .expect("the boot install");
    stage2
        .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
        .expect("map the parent frame");
    stage2
        .write_gpa_bytes(FRAME, &FRAME_BYTES)
        .expect("tag the parent frame");
    Carrier {
        stage2,
        aperture,
        stock,
        region,
    }
}

impl Carrier {
    fn execution(&self) -> GrantExecution {
        // SAFETY: the EL1 region this carrier's stage 2 keeps mapped.
        let region = unsafe {
            RetainedAbiRegion::new(self.region, carrick_el1_abi::EL1_REGION_SIZE as usize)
        }
        .unwrap();
        stopped_execution(region, CpuId::new(CPU), TTBR0).expect("the stopped lane")
    }

    fn request(&self) -> ForkStockRequest {
        let exec = self.execution();
        ForkStockRequest {
            binding: exec.binding,
            context: exec.context,
            operation: PortalOperation {
                carrier: self.stage2.core.carrier().raw(),
                mm: ReservationMm::new(PARENT_MM).unwrap(),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(2).unwrap(),
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_mm: ReservationMm::new(CHILD_MM).unwrap(),
            child_bytes: 4096,
            parent_bytes: 4096,
        }
    }

    /// The crossing record's kernel VA: the usable base of the CPU's stack.
    fn record_va() -> u64 {
        carrick_el1_abi::stack_slot_usable_base(CPU as usize)
    }

    fn at<T>(&self, va: u64) -> *mut T {
        // SAFETY: `va` lies inside the mapped EL1 region.
        unsafe { self.region.add((va - EL1_REGION_BASE) as usize).cast::<T>() }
    }

    /// Ring the crossing with `record` on the stopped CPU's stack, as EL1's
    /// HVC does, and return the X0 answer and the record EL1 reads back.
    fn cross<T: Copy>(&mut self, record: T) -> (u64, T) {
        let va = Self::record_va();
        // SAFETY: the stopped CPU's stack slot in the mapped EL1 region.
        unsafe { self.at::<T>(va).write(record) };
        let word = service_soft_fork_stock(
            &mut self.stage2,
            &self.aperture,
            &self.stock,
            CpuId::new(CPU),
            KernelVa::new(va),
            u64::from(CPU),
            TTBR0,
        )
        .expect("the crossing serves without a carrier fault");
        // SAFETY: as above.
        (word, unsafe { self.at::<T>(va).read() })
    }

    /// Lay `rows` in the retained bootstrap metadata, where EL1's allocator
    /// keeps a fork's custody array, and return their kernel VA.
    fn custody_rows(&self, rows: &[PortalForkCustody]) -> KernelVa {
        let va = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET + 0x1000;
        for (index, row) in rows.iter().enumerate() {
            // SAFETY: inside the mapped EL1 region's bootstrap metadata.
            unsafe {
                self.at::<[u64; 4]>(va + 32 * index as u64)
                    .write(row.words())
            };
        }
        KernelVa::new(va)
    }

    fn pins(&self, ipa: u64) -> u64 {
        self.stage2
            .core
            .live_extent_at(ipa)
            .map_or(0, |live| live.pins)
    }

    /// Op 3 `Loan`: the granted loan.
    fn loan(&mut self) -> carrick_el1_abi::ForkStockLoan {
        let request = self.request();
        let (word, mut exchange) = self.cross(ForkStockExchange::new(request).unwrap());
        assert_eq!(
            word, METADATA_GRANT_SUCCESS,
            "the soft loan was not granted"
        );
        exchange
            .take(request)
            .expect("the loan answered the record")
            .expect("the loan granted the record")
    }

    fn completion(&self, loan: carrick_el1_abi::ForkStockLoan) -> PortalForkCompletion {
        PortalForkCompletion {
            request: loan.request,
            // SAFETY: the receipt of the exact admitted loan.
            child: unsafe {
                El1MmHandle::from_admitted_owner(
                    self.stage2.core.carrier().raw(),
                    loan.request.child_mm,
                    NonZeroU64::MIN,
                )
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: 4096,
            parent_tables_used: 0,
        }
    }

    /// Op 3 `Reserve` over `rows`: the X0 word.
    fn reserve(&mut self, loan: carrick_el1_abi::ForkStockLoan, rows: &[PortalForkCustody]) -> u64 {
        let custody = self.custody_rows(rows);
        let completion = self.completion(loan);
        let reserve =
            ForkStockSettlement::reserve(loan, completion, custody, rows.len() as u64).unwrap();
        self.cross(reserve).0
    }
}

fn frame_row(ipa: u64) -> PortalForkCustody {
    PortalForkCustody::Frame {
        va: 0x7f00_0000_0000 + (ipa & 0xffff_f000),
        ipa,
        len: GUEST_PAGE_BYTES,
        shared: false,
    }
}

/// A fork the parent aborts after its reserve: the loan is granted on a
/// stock that had no control window (soft maps one), the reserve pins the
/// parent frame through the soft backend, and the abort hands the child's
/// custody to the soft sink, which returns the pin to the core exactly once.
#[test]
fn soft_op3_abort_after_reserve_returns_the_parent_frame_pin_once() {
    let mut carrier = carrier();
    let loan = carrier.loan();

    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS,
        "the soft reserve refused a mapped parent frame"
    );
    assert_eq!(
        carrier.pins(FRAME),
        1,
        "the reserve pinned the parent frame"
    );

    let (word, _) = carrier.cross(ForkStockSettlement::abort(loan));

    assert_eq!(word, METADATA_GRANT_SUCCESS, "the abort did not settle");
    assert_eq!(
        carrier.pins(FRAME),
        0,
        "the abort left the parent frame pinned"
    );
    let mut tag = [0u8; 8];
    carrier.stage2.read_gpa_bytes(FRAME, &mut tag).unwrap();
    assert_eq!(tag, FRAME_BYTES, "the parent's frame changed");
}

/// A committed fork's child keeps the parent frame pinned in its custody;
/// the carrier's teardown drain then returns that pin.
#[test]
fn soft_op3_commit_keeps_the_childs_pin_until_teardown_drains_it() {
    let mut carrier = carrier();
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);

    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());

    assert_eq!(word, METADATA_GRANT_SUCCESS, "the commit did not settle");
    assert_eq!(carrier.pins(FRAME), 1, "the committed child lost its pin");
    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier;
    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
    assert_eq!(
        stage2
            .core
            .live_extent_at(FRAME)
            .map_or(0, |live| live.pins),
        0,
        "teardown left the child's pin out"
    );
}

/// A reserve whose second row the carrier cannot retain is refused
/// `Inventory`, and the pin its first row already took goes back to the
/// core: the refused reserve leaves nothing pinned and admits no custody.
#[test]
fn soft_op3_refused_reserve_hands_back_the_pins_it_took() {
    let mut carrier = carrier();
    let loan = carrier.loan();
    let completion = carrier.completion(loan);
    let custody = carrier.custody_rows(&[frame_row(FRAME), frame_row(UNMAPPED)]);
    let reserve = ForkStockSettlement::reserve(loan, completion, custody, 2).unwrap();

    let (word, _) = carrier.cross(reserve);

    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "an unretainable row was reserved"
    );
    assert_eq!(
        carrier.pins(FRAME),
        0,
        "the refused reserve kept the first row's pin"
    );
    let (word, _) = carrier.cross(ForkStockSettlement::abort(loan));
    assert_eq!(word, METADATA_GRANT_SUCCESS, "the loan still aborts");
}

/// A loan whose record names another carrier than the stopped lane's is
/// refused `Stale` in the record and lends nothing: the next valid loan is
/// still granted from the same stock.
#[test]
fn soft_op3_loan_for_a_foreign_carrier_is_refused_stale_and_lends_nothing() {
    let mut carrier = carrier();
    let mut request = carrier.request();
    request.operation.carrier =
        NonZeroU64::new(request.operation.carrier.get() ^ 0x8000_0000_0000_0000).unwrap();

    let (word, mut exchange) = carrier.cross(ForkStockExchange::new(request).unwrap());

    assert_eq!(word, METADATA_GRANT_ERR_DENIED);
    assert_eq!(
        exchange.take(request),
        Some(Err(ForkStockRefusal::Stale)),
        "the foreign loan was not refused Stale"
    );
    let loan = carrier.loan();
    assert_eq!(
        loan.request.child_mm,
        ReservationMm::new(CHILD_MM).unwrap(),
        "the valid loan was not granted"
    );
}

/// A borrowing vfork child's lifecycle-only loan on soft (#3799): the lend
/// draws a lifecycle record and a control window, the return clears and
/// gives back that record, and a second return of the spent loan is refused
/// `Stale` with nothing changed: the next lend is granted again.
#[test]
fn soft_op3_vfork_lifecycle_loan_lends_returns_once_and_refuses_a_spent_return() {
    let mut carrier = carrier();
    let borrower = VforkBorrower::from_wire((7 << 32) | 43).unwrap();

    let (word, lent) = carrier.cross(VforkLifecycleExchange::lend(borrower));
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "the soft vfork lend was not served"
    );
    let (id, _lifecycle, control) = lent
        .take_lend()
        .expect("the lend answered the record")
        .expect("the lend was granted");
    assert!(
        control.is_multiple_of(carrick_el1_abi::AARCH64_KERNEL_CONTROL_SIZE),
        "the lent control window {control:#x} is not a whole control window"
    );

    let (word, returned) = carrier.cross(VforkLifecycleExchange::return_loan(id, borrower));
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "the soft vfork return was not served"
    );
    assert_eq!(returned.take_return(id), Some(Ok(())));

    let (word, spent) = carrier.cross(VforkLifecycleExchange::return_loan(id, borrower));
    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "a spent loan was returned twice"
    );
    assert_eq!(spent.take_return(id), Some(Err(ForkStockRefusal::Stale)));

    let (word, again) = carrier.cross(VforkLifecycleExchange::lend(borrower));
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "the refused return changed the stock"
    );
    assert!(matches!(again.take_lend(), Some(Ok(_))));
}

/// #4378: a vfork child exits while another CPU still holds its control
/// slot. The soft return is served and its loan ends; the record waits,
/// never lent, and the next lend after the reference drops takes it back
/// into the stock. On main the return was refused `Inventory`, which the
/// ring treats as a broken loan and ends the run.
#[test]
fn soft_op3_vfork_return_is_served_while_another_cpu_holds_the_childs_slot() {
    use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
    let mut carrier = carrier();
    let borrower = |serial: u64| VforkBorrower::from_wire((serial << 32) | 43).unwrap();
    let lend = |carrier: &mut Carrier, serial| {
        let (word, lent) = carrier.cross(VforkLifecycleExchange::lend(borrower(serial)));
        assert_eq!(word, METADATA_GRANT_SUCCESS, "lend {serial} was not served");
        lent.take_lend().unwrap().unwrap()
    };
    let waiting = |carrier: &Carrier| {
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| owner.has_quarantine())
    };
    let (id, record, _) = lend(&mut carrier, 7);
    let controls = record.controls;
    let len = core::mem::size_of::<carrick_el1_abi::ThreadControlSlot>();
    let (host, base, _) = carrier.stage2.retained_metadata(controls, len).unwrap();
    // SAFETY: the lent record's first control slot in the metadata extent
    // this carrier's stage 2 keeps mapped; every field is atomic.
    let slot = unsafe {
        &*host
            .as_ptr()
            .add((controls.raw() - base) as usize)
            .cast::<carrick_el1_abi::ThreadControlSlot>()
    };
    let elsewhere = carrick_el1_abi::MemberControlCustody::retain(slot).unwrap();
    elsewhere.commit_registration();

    let (word, returned) = carrier.cross(VforkLifecycleExchange::return_loan(id, borrower(7)));
    assert_eq!(word, METADATA_GRANT_SUCCESS, "the return was not served");
    assert_eq!(returned.take_return(id), Some(Ok(())));
    assert!(waiting(&carrier), "the referenced record waits");
    let (_, other, _) = lend(&mut carrier, 8);
    assert_ne!(other, record, "a referenced record is never lent");
    assert!(waiting(&carrier), "the reference still holds the record");
    assert!(slot.graph_referenced());
    drop(elsewhere);
    lend(&mut carrier, 9);
    assert!(!waiting(&carrier), "the next lend takes the record back");
    assert!(!slot.graph_referenced());
}

/// A sibling MM the zone publishes beside the parent, with its own root.
const SIBLING_MM: u64 = 7;
const SIBLING_TTBR0: u64 = (9 << 48) | 0xb_0000;

impl Carrier {
    fn zone(&self) -> &carrick_el1_abi::ZoneTables {
        // SAFETY: the zone record of the EL1 region this carrier's stage 2
        // keeps mapped; every field is atomic.
        unsafe {
            &*self
                .region
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast::<carrick_el1_abi::ZoneTables>()
        }
    }

    /// Admit `mm`'s space notifications, as the ring does before any of its
    /// callers can park on one of the MM's release causes.
    fn admit_notifications(&self, mm: u64) {
        self.zone()
            .space_entry(NonZeroU64::new(mm).unwrap())
            .expect("the MM's published space")
            .admit_notifications(
                NonZeroU64::MIN,
                &carrick_sched_core::BoundedSpin(0),
                &|effects| {
                    let _ = effects.defer_handbacks();
                },
            )
            .expect("admit the MM's notifications");
    }

    /// What a parker probing `mm`'s `cause` observed now: the key it would
    /// park on and the snapshot its recheck compares.
    fn observe(&self, mm: u64, cause: SpaceWaitCause) -> (ObjectWaitKey, ObjectWaitSnapshot) {
        let lease = self
            .zone()
            .space_entry(NonZeroU64::new(mm).unwrap())
            .and_then(|entry| entry.live_notifications().ok())
            .expect("the MM's live notifications");
        (lease.key(cause), lease.observe(cause))
    }

    /// Whether a parker that observed `observed` on `mm` would still park:
    /// no release of that cause was published since.
    fn still_at(&self, mm: u64, observed: (ObjectWaitKey, ObjectWaitSnapshot)) -> bool {
        self.zone()
            .space_entry(NonZeroU64::new(mm).unwrap())
            .and_then(|entry| entry.live_notifications().ok())
            .expect("the MM's live notifications")
            .still_at(observed.0, observed.1)
    }
}

/// The settled loan no longer names the parent: a settlement doorbell the
/// ring refused `ForkLoanPending` parks on the parent MM's `PendingEdit`
/// release (#1369 slice 3, L1), so the soft settlement publishes exactly
/// that release. A parker that observed the parent's `PendingEdit` before
/// the settle re-probes after it; the parent's other causes and a sibling
/// MM's `PendingEdit` stay where they were. A settle the stock refuses (a
/// spent abort) publishes nothing.
#[test]
fn soft_op3_settle_publishes_the_parents_pending_edit_release_once() {
    let mut carrier = carrier();
    let zone = carrier.zone();
    let sibling = zone
        .spaces
        .publish_closed(SIBLING_MM, SIBLING_TTBR0, SIBLING_TTBR0)
        .unwrap();
    zone.spaces.open(sibling);
    carrier.admit_notifications(PARENT_MM);
    carrier.admit_notifications(SIBLING_MM);
    let loan = carrier.loan();
    let parent_pending = carrier.observe(PARENT_MM, SpaceWaitCause::PendingEdit);
    let parent_editor = carrier.observe(PARENT_MM, SpaceWaitCause::Editor);
    let sibling_pending = carrier.observe(SIBLING_MM, SpaceWaitCause::PendingEdit);

    let (word, _) = carrier.cross(ForkStockSettlement::abort(loan));

    assert_eq!(word, METADATA_GRANT_SUCCESS, "the abort did not settle");
    assert!(
        !carrier.still_at(PARENT_MM, parent_pending),
        "the settlement published no PendingEdit release on the parent: \
         a doorbell parked on it would never re-probe"
    );
    assert!(
        carrier.still_at(PARENT_MM, parent_editor),
        "the settlement published the parent's Editor release"
    );
    assert!(
        carrier.still_at(SIBLING_MM, sibling_pending),
        "the settlement published a sibling MM's PendingEdit release"
    );

    let settled = carrier.observe(PARENT_MM, SpaceWaitCause::PendingEdit);
    let (word, _) = carrier.cross(ForkStockSettlement::abort(loan));

    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "a spent abort settled twice"
    );
    assert!(
        carrier.still_at(PARENT_MM, settled),
        "a refused settle published the parent's PendingEdit release"
    );
}

struct RecordingInventory {
    retired: std::sync::Mutex<Vec<u64>>,
}

impl RecordingInventory {
    fn new() -> Self {
        Self {
            retired: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn retired(&self) -> Vec<u64> {
        self.retired
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl carrick_hal::PhysicalFrameInventory for RecordingInventory {
    fn bind(
        &self,
        _owner: carrick_hal::GuestFrameOwner,
    ) -> Arc<dyn carrick_hal::FrameCowAuthority> {
        panic!("reclaim witness did not bind a frame owner")
    }

    fn allocate_backing_ids(
        &self,
    ) -> Result<
        (carrick_hal::FrameId, carrick_hal::MappingId),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Err("reclaim witness did not allocate backing ids".into())
    }

    fn retire_mm(
        &self,
        mm: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, carrick_hal::MmRetireBroken> {
        self.retired
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(mm.raw().get());
        Ok(1)
    }

    fn frame_is_mapped(&self, _frame: carrick_hal::FrameId) -> bool {
        panic!("reclaim witness did not ask for a frame's mappings")
    }
}

struct SoftCrossingReservationGeometry;

impl carrick_core::mm::reservation::ReservationGeometry for SoftCrossingReservationGeometry {
    const RESERVATIONS_OFFSET: usize = carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize;
    const ZONE_OFFSET: usize = carrick_el1_abi::EL1_ZONE_OFFSET as usize;
    const BOOTSTRAP_BASE: u64 = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE;
    const BOOTSTRAP_SIZE: u64 = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE;
    const USER_VA_END: u64 = carrick_guest_arch::AARCH64_USER_VA_END;
    const ROOT_HINT_VENUE: carrick_el1_abi::AnonymousHintVenue =
        carrick_el1_abi::AnonymousHintVenue::Host;

    fn authorizes_identity_write(address: u64, len: u64) -> bool {
        carrick_el1_abi::CarrickIdentityWriteRange::authorizes(address, len)
    }

    fn authorizes_internal_read(address: u64, len: u64) -> bool {
        carrick_el1_abi::CarrickInternalReadRange::authorizes(address, len)
    }
}

struct TestReservationPolicy;

impl carrick_core::mm::reservation::ReservationPolicy for TestReservationPolicy {
    fn validates_layout(_layout: carrick_el1_abi::Layout) -> bool {
        true
    }
    fn external_anonymous_aperture(
        _layout: carrick_el1_abi::Layout,
        _range: carrick_el1_abi::ReservationRange,
        _user_end: u64,
        _venue: carrick_el1_abi::AnonymousHintVenue,
    ) -> bool {
        false
    }
    fn active_value(_policy: carrick_el1_abi::ReservationPolicyPayload) -> u64 {
        0
    }
    fn apply_value(_policy: &mut carrick_el1_abi::ReservationPolicyPayload, _value: u64) {}
    fn admits_charges(
        _policy: carrick_el1_abi::ReservationPolicyPayload,
        _total: carrick_core::mm::reservation::Charges,
        _removed: carrick_core::mm::reservation::Charges,
        _added: carrick_core::mm::reservation::Charges,
    ) -> Result<(), carrick_core::mm::reservation::Refusal> {
        Ok(())
    }
    fn update_limits(
        _policy: &mut carrick_el1_abi::ReservationPolicyPayload,
        _address: u64,
        _data: u64,
    ) {
    }
    fn update_external_charges(
        _policy: &mut carrick_el1_abi::ReservationPolicyPayload,
        _address: u64,
        _data: u64,
    ) {
    }
    fn authenticates_maintenance(
        _layout: carrick_el1_abi::Layout,
        _request: carrick_el1_abi::ReservationRequest,
        _pending_value: u64,
    ) -> bool {
        true
    }
    fn validates_attributes(
        _node: &carrick_el1_abi::ReservationNodeData,
        _set: carrick_el1_abi::ReservationNodeFlags,
    ) -> bool {
        true
    }
    fn inherits(_node: &carrick_el1_abi::ReservationNodeData) -> bool {
        true
    }
    fn place<M: carrick_el1_abi::ReservationPolicyAccess>(
        _root: &mut M,
        placement: carrick_core::mm::reservation::Placement,
        len: carrick_guest_arch::GuestLen,
    ) -> Result<carrick_el1_abi::ReservationRange, carrick_core::mm::reservation::Refusal> {
        let carrick_core::mm::reservation::Placement::Fixed(start) = placement else {
            return Err(carrick_core::mm::reservation::Refusal::Invalid);
        };
        carrick_el1_abi::ReservationRange::new(start, start + len.raw())
            .ok_or(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mmap<M: carrick_el1_abi::ReservationPolicyAccess>(
        root: &mut M,
        placement: carrick_core::mm::reservation::Placement,
        len: carrick_guest_arch::GuestLen,
        protection: carrick_el1_abi::ReservationProtection,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        let range = Self::place(root, placement, len)?;
        root.propose(carrick_el1_abi::ReservationProposal {
            range,
            protection,
            operation: carrick_el1_abi::ReservationOperation::Prepare,
            result: carrick_guest_arch::UserVa::new(range.start()),
            policy_value: carrick_guest_arch::UserVa::new(0),
            require_coverage: false,
            source: None,
            flags: carrick_el1_abi::ReservationNodeFlags::ANONYMOUS,
        })
    }
    fn mmap_private_file<M: carrick_el1_abi::ReservationPolicyAccess>(
        _root: &mut M,
        _placement: carrick_core::mm::reservation::Placement,
        _len: carrick_guest_arch::GuestLen,
        _protection: carrick_el1_abi::ReservationProtection,
        _backing: carrick_el1_abi::HostBackingIdentity,
        _sharing: carrick_el1_abi::FileMapSharing,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn mremap<M: carrick_el1_abi::ReservationPolicyAccess>(
        _root: &mut M,
        _source: carrick_el1_abi::ReservationRange,
        _new_len: carrick_guest_arch::GuestLen,
        _target: carrick_core::mm::reservation::MoveTarget,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn brk<M: carrick_el1_abi::ReservationPolicyAccess>(
        _root: &mut M,
        _requested: carrick_guest_arch::UserVa,
    ) -> Result<carrick_core::mm::reservation::Decision, carrick_core::mm::reservation::Refusal>
    {
        Err(carrick_core::mm::reservation::Refusal::Invalid)
    }
    fn root_editable(_node: &carrick_el1_abi::ReservationNodeData) -> bool {
        true
    }
    fn flags(node: &carrick_el1_abi::ReservationNodeData) -> carrick_el1_abi::ReservationNodeFlags {
        carrick_el1_abi::ReservationNodeFlags::from_bits(u32::from(node.flags))
            .unwrap_or(carrick_el1_abi::ReservationNodeFlags::ANONYMOUS)
    }
    fn protection(
        node: &carrick_el1_abi::ReservationNodeData,
    ) -> carrick_el1_abi::ReservationProtection {
        carrick_el1_abi::ReservationProtection::from_bits(u64::from(node.prot))
            .unwrap_or(carrick_el1_abi::ReservationProtection::READ_WRITE)
    }
    fn protection_ceiling(
        node: &carrick_el1_abi::ReservationNodeData,
    ) -> carrick_el1_abi::ReservationProtection {
        Self::protection(node)
    }
    fn charged_data(_node: &carrick_el1_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charged_locked(_node: &carrick_el1_abi::ReservationNodeData) -> u64 {
        0
    }
    fn charges_within(
        _node: &carrick_el1_abi::ReservationNodeData,
        _start: u64,
        _end: u64,
    ) -> carrick_core::mm::reservation::Charges {
        carrick_core::mm::reservation::Charges::default()
    }
    fn mapping(
        node: &carrick_el1_abi::ReservationNodeData,
        generation: ReservationGeneration,
    ) -> Result<carrick_core::mm::reservation::Mapping, carrick_core::mm::reservation::Refusal>
    {
        Ok(carrick_core::mm::reservation::Mapping {
            range: carrick_el1_abi::ReservationRange::new(node.start, node.end)
                .ok_or(carrick_core::mm::reservation::Refusal::Invalid)?,
            protection: Self::protection(node),
            anonymous: true,
            flags: Self::flags(node),
            generation,
            host_backing: None,
        })
    }
    fn same_mapping(
        node: &carrick_el1_abi::ReservationNodeData,
        other: &carrick_el1_abi::ReservationNodeData,
    ) -> bool {
        node.prot == other.prot && node.flags == other.flags
    }
    fn charges_data(
        _flags: carrick_el1_abi::ReservationNodeFlags,
        _protection: carrick_el1_abi::ReservationProtection,
    ) -> bool {
        false
    }
}

fn test_reservation_layout() -> carrick_el1_abi::Layout {
    carrick_el1_abi::Layout {
        heap: carrick_el1_abi::ReservationRange::new(0x1000, 0x10_0000).unwrap(),
        arena: carrick_el1_abi::ReservationRange::new(0x10_0000, 0x100_0000).unwrap(),
        policy: carrick_el1_abi::ReservationPolicyPayload::new([0; 5]),
    }
}

type TestSharedReservations = carrick_core::mm::reservation::SharedReservations<
    TestReservationPolicy,
    SoftCrossingReservationGeometry,
>;

const CHILD_MM_2: u64 = 8;

/// Quarantine reclaim on soft op-3 `Loan`: a quarantined child holding a
/// pinned parent frame, dirty table bytes and an owed return in the EL1
/// reservation table stays untouched while its address space is still
/// published in `zone.spaces` OR installed on any vCPU slot. Once unpublished
/// and absent from every slot, the next op-3 `Loan` on `service_soft_fork_stock`
/// reclaims the child through the shared ARM reclaim path, settling its owed
/// return in `RetiredReservationTable`, calling `PhysicalFrameInventory::retire_mm`,
/// clearing its table frame, returning its frame pin to `stage2.core`, and
/// granting the new loan.
#[test]
fn soft_op3_loan_reclaims_quarantined_child_only_after_unpublish_and_settles_owed_returns() {
    use carrick_core::mm::reservation::{Decision, Placement, RetiredReservationTable};
    use carrick_el1_abi::{
        EL1_FRAME_GRANT_RESIDENCY_OFFSET, EL1_RESERVATIONS_OFFSET, FrameGrantResidencyTable,
        NativeChildRetire, ReservationBackingReceipt, ReservationCompletion, ReservationProtection,
        ReservationRange,
    };
    use carrick_guest_arch::{
        AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa, SlotId,
    };
    use carrick_sched_core::ExecutionSlot;
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };

    let inventory = Arc::new(RecordingInventory::new());
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let aperture = SoftAperture::new().expect("allocate the aperture");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let len = carrick_el1_abi::EL1_REGION_SIZE;
    stage2
        .map_owned_anonymous(EL1_REGION_BASE, len, rw, false)
        .expect("map the EL1 region");
    let region = stage2
        .host_ptr(EL1_REGION_BASE, len as usize)
        .expect("the EL1 region's host bytes");
    // SAFETY: the zeroed EL1 region this test's stage 2 owns.
    unsafe { test_lane::stopped_lane(region, CPU, PARENT_MM, TTBR0) };
    // Initialize the residency table inside the EL1 region (`publish` below
    // initializes `TestSharedReservations` on first publish).
    // SAFETY: aligned fixed record inside the mapped EL1 region.
    unsafe {
        FrameGrantResidencyTable::init_in_place(
            region
                .add(EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
                .cast::<FrameGrantResidencyTable>(),
        );
    }
    let stock = SoftForkStock::new(stage2.core.carrier().raw());
    let inv_trait: Arc<dyn carrick_hal::PhysicalFrameInventory> = Arc::clone(&inventory) as _;
    let tables = SoftForkTables::first_pool_slots(1).expect("one pool slot");
    stock
        .install(&mut stage2, &aperture, resources(&tables, &inv_trait))
        .expect("the boot install");
    stage2
        .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
        .expect("map the parent frame");
    stage2
        .write_gpa_bytes(FRAME, &FRAME_BYTES)
        .expect("tag the parent frame");
    let mut carrier = Carrier {
        stage2,
        aperture,
        stock,
        region,
    };

    // Commit a child holding a pinned parent frame.
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);
    assert_eq!(carrier.pins(FRAME), 1);

    // Dirty the child's root table page so we witness reclaim zeroing it.
    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let table_sentinel = 0xdead_beef_cafe_babe_u64.to_le_bytes();
    carrier
        .stage2
        .write_gpa_bytes(child_root.address().raw(), &table_sentinel)
        .expect("tag child root table page");

    // Publish CHILD_MM in zone.spaces first so its SpaceIndex backs the
    // reservation root we journal an owed return into.
    let child_ttbr0 = (u64::from(loan.asid.expect("loan granted an ASID").raw()) << 48)
        | child_root.address().raw();
    let child_space = carrier
        .zone()
        .spaces
        .publish_closed(CHILD_MM, child_ttbr0, child_ttbr0)
        .unwrap();
    carrier.zone().spaces.open(child_space);
    let child_slot_idx = child_space.index();

    // Journal an owed return for CHILD_MM in the EL1 reservation table and
    // retire its reservation root (leaving the deferred slot unsettled).
    let child_mm = ReservationMm::new(CHILD_MM).unwrap();
    // SAFETY: zeroed reservation table at EL1_RESERVATIONS_OFFSET.
    let res_table = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<TestSharedReservations>()
    };
    let retired_view: &RetiredReservationTable = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<RetiredReservationTable>()
    };
    let layout = test_reservation_layout();
    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    let space_access = || {
        SpaceAccess::notified(SpaceReleaseVenue {
            zone: carrier.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        })
    };
    res_table.publish(child_slot_idx, child_mm, layout).unwrap();
    res_table
        .lock_in(space_access(), child_slot_idx, child_mm, CPU)
        .unwrap()
        .finish_import()
        .unwrap();
    {
        let post_space_access = SpaceAccess::notified(SpaceReleaseVenue {
            zone: carrier.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        });
        let mut root = res_table
            .lock_in(post_space_access, child_slot_idx, child_mm, CPU)
            .unwrap();
        let Decision::Work(map_req) = root
            .mmap(
                Placement::Fixed(0x20_0000),
                0x4000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("expected mapped reservation transaction");
        };
        // SAFETY: test models completed mapping commit for this fixture root.
        let map_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                map_req,
                ReservationBackingReceipt {
                    receipt: map_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(map_receipt).unwrap();
        let owed_range = ReservationRange::new(0x20_0000, 0x20_2000).unwrap();
        let Decision::Work(unmap_req) = root.munmap(owed_range).unwrap() else {
            panic!("expected munmap reservation transaction");
        };
        let slot = root.reserve_return(unmap_req.range).unwrap();
        // SAFETY: test models completed descriptor retirement for this fixture root.
        let unmap_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                unmap_req,
                ReservationBackingReceipt {
                    receipt: unmap_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(unmap_receipt, slot).unwrap();
        // Close the child's space gate (as EL1 does on terminal retirement
        // before retiring the reservation root); `zone.spaces.find(CHILD_MM)`
        // remains `Some(child_space)` until `free(child_space)`.
        carrier.zone().spaces.close(child_space);
        root.retire_final().unwrap();
    }
    assert!(
        retired_view.mm_has_owed_returns(child_mm),
        "fixture must leave an unsettled owed return for CHILD_MM"
    );

    // Quarantine CHILD_MM in ForkStock.
    let mut child_binding = carrier.execution().binding;
    child_binding.mm = carrick_el1_abi::EntryMmKey::from_raw(CHILD_MM);
    let child_exec = GrantExecution::new(
        CpuId::new(CPU),
        child_binding,
        AddressContext {
            root: child_root,
            mm: MmGeneration::new(NonZeroU64::new(CHILD_MM).unwrap()),
            generation: ContextGeneration::new(NonZeroU64::MIN),
        },
    );
    let mut retire = NativeChildRetire::new(child_exec.binding, child_exec.context).unwrap();
    carrier.stock.with_owner_mut(|owner| {
        owner
            .retire_child(child_exec, &mut retire)
            .expect("quarantine committed child");
    });

    let mut request2 = carrier.request();
    request2.operation.sequence = NonZeroU64::new(3).unwrap();
    request2.child_mm = ReservationMm::new(CHILD_MM_2).unwrap();

    // Negative row 1: CHILD_MM is still published in zone.spaces -> op-3 Loan
    // must route (not INVALID), grant for CHILD_MM_2, and NOT reclaim CHILD_MM.
    let (word, mut ex1) = carrier.cross(ForkStockExchange::new(request2).unwrap());
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "loan with a still-published quarantined child must route through reclaim and not return INVALID"
    );
    let loan2 = ex1.take(request2).unwrap().unwrap();
    assert_eq!(
        carrier.pins(FRAME),
        1,
        "reclaim released a still-published child's frame pin"
    );
    assert!(
        retired_view.mm_has_owed_returns(child_mm),
        "reclaim settled a still-published child's owed return"
    );
    assert!(
        inventory.retired().is_empty(),
        "reclaim retired a still-published child's inventory"
    );
    let (abort_word, _) = carrier.cross(ForkStockSettlement::abort(loan2));
    assert_eq!(abort_word, METADATA_GRANT_SUCCESS);

    // Negative row 2: CHILD_MM unpublished from zone.spaces, STILL installed on slot 1.
    let slot1 = SlotId::from_index(1).unwrap();
    assert!(
        carrier
            .zone()
            .occupancy
            .replace(ExecutionSlot::zone(slot1), 0, CHILD_MM)
    );
    carrier.zone().spaces.free(child_space);
    request2.operation.sequence = NonZeroU64::new(4).unwrap();
    let (word, mut ex2) = carrier.cross(ForkStockExchange::new(request2).unwrap());
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "loan with a slot-installed quarantined child must still serve"
    );
    let loan3 = ex2.take(request2).unwrap().unwrap();
    assert_eq!(
        carrier.pins(FRAME),
        1,
        "reclaim released a child still installed on slot 1"
    );
    assert!(
        retired_view.mm_has_owed_returns(child_mm),
        "reclaim settled a child still installed on slot 1"
    );
    assert!(
        inventory.retired().is_empty(),
        "reclaim retired inventory of a child still installed on slot 1"
    );
    let (abort_word, _) = carrier.cross(ForkStockSettlement::abort(loan3));
    assert_eq!(abort_word, METADATA_GRANT_SUCCESS);

    // Positive row: clear slot 1 -> CHILD_MM is unpublished and absent from
    // every slot. The next op-3 Loan MUST reclaim CHILD_MM completely.
    assert!(
        carrier
            .zone()
            .occupancy
            .replace(ExecutionSlot::zone(slot1), CHILD_MM, 0)
    );
    request2.operation.sequence = NonZeroU64::new(5).unwrap();
    let (word, mut ex3) = carrier.cross(ForkStockExchange::new(request2).unwrap());
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "loan after child unpublish and slot absence must succeed"
    );
    let loan4 = ex3.take(request2).unwrap().unwrap();
    assert_eq!(
        carrier.pins(FRAME),
        0,
        "quarantine reclaim did not return the child's frame pin to stage2.core"
    );
    assert_eq!(
        inventory.retired(),
        vec![CHILD_MM],
        "quarantine reclaim did not retire CHILD_MM from PhysicalFrameInventory"
    );
    assert!(
        !retired_view.mm_has_owed_returns(child_mm),
        "quarantine reclaim did not settle CHILD_MM's owed returns in RetiredReservationTable"
    );
    let mut cleared = [0u8; 8];
    carrier
        .stage2
        .read_gpa_bytes(child_root.address().raw(), &mut cleared)
        .unwrap();
    assert_eq!(
        cleared, [0u8; 8],
        "quarantine reclaim did not clear the child's quarantined root table page"
    );
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| !owner.has_quarantine()),
        "quarantine remained non-empty after reclaim"
    );
    let (abort_word, _) = carrier.cross(ForkStockSettlement::abort(loan4));
    assert_eq!(abort_word, METADATA_GRANT_SUCCESS);
}

/// Op-3 `Descriptor` on soft's production crossing entry
/// (`service_soft_fork_stock`): authenticates the stopped child execution
/// through `ChildIncarnation`, refuses a wrong generation or wrong incarnation
/// (`DENIED`, leaving the pending reply untouched), settles the exact pending
/// `PortalGrantSlot` transaction (`SUCCESS`, consuming the pending reply), and
/// refuses a replay of the spent settlement (`DENIED`).
#[test]
fn soft_op3_descriptor_settles_authenticated_child_reply_and_refuses_stale_or_foreign() {
    use carrick_el1_abi::{
        NativeDescriptorSettlement, PortalGrantSlot, PortalGrantWindow, ReservationIncarnation,
        ReservationProtection, ReservationRange,
    };
    use carrick_guest_arch::{FrameGpa, RootGpa};
    use carrick_hal::fork_stock::NoTableLedger;

    let mut carrier = carrier();
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);

    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let child_ttbr0 = (u64::from(loan.asid.expect("loan granted an ASID").raw()) << 48)
        | child_root.address().raw();
    let child_owner = completion.child;
    let reply_gen = NonZeroU64::new(7).unwrap();
    let wrong_gen = NonZeroU64::new(9).unwrap();

    // Switch CPU 0's stopped lane to run CHILD_MM under child_ttbr0.
    // SAFETY: zeroed EL1 region owned by this test's stage 2.
    unsafe { test_lane::stopped_lane(carrier.region, CPU, CHILD_MM, child_ttbr0) };

    // Place a zeroed PortalGrantSlot inside bootstrap metadata and stage an
    // inherited prepared-page reply for FRAME's VA through the neutral stock.
    let slot_va = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET + 0x2000;
    let slot_ptr = carrier.at::<PortalGrantSlot>(slot_va);
    // SAFETY: aligned bootstrap metadata range inside the mapped EL1 region.
    unsafe { slot_ptr.write(PortalGrantSlot::new()) };
    let slot_ref: &PortalGrantSlot = unsafe { &*slot_ptr };
    let fault_va = 0x7f00_0000_0000 + (FRAME & 0xffff_f000);
    let window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: child_owner.carrier(),
            mm: child_owner.mm(),
            incarnation: child_owner.incarnation(),
            sequence: reply_gen,
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };
    assert!(
        slot_ref.publish_prepared_fault_selection(reply_gen.get(), window),
        "publish prepared fault selection into PortalGrantSlot"
    );
    let txn = carrier.stock.with_owner_mut(|owner| {
        let txn = owner
            .stage_native_prepared_reply(
                &mut NoTableLedger,
                child_owner,
                child_root,
                slot_ref,
                window,
            )
            .expect("stage prepared reply")
            .expect("inherited frame produced a descriptor txn");
        assert!(
            owner.offer_native_backing_reply(child_owner, child_root, slot_ref, &txn),
            "offer staged backing reply into PortalGrantSlot"
        );
        txn
    });
    assert_eq!(txn.id.generation, reply_gen);

    let cross_child = |carrier: &mut Carrier, record: NativeDescriptorSettlement| {
        let va = Carrier::record_va();
        // SAFETY: CPU 0's stack in the mapped EL1 region.
        unsafe { carrier.at::<NativeDescriptorSettlement>(va).write(record) };
        let word = service_soft_fork_stock(
            &mut carrier.stage2,
            &carrier.aperture,
            &carrier.stock,
            CpuId::new(CPU),
            KernelVa::new(va),
            u64::from(CPU),
            child_ttbr0,
        )
        .expect("descriptor crossing serves without carrier fault");
        // SAFETY: as above.
        (word, unsafe {
            carrier.at::<NativeDescriptorSettlement>(va).read()
        })
    };

    let slot_kva = KernelVa::new(slot_va);

    // Negative row 1: wrong generation is refused DENIED and leaves pending reply intact.
    let mut bad_gen = NativeDescriptorSettlement::EMPTY;
    bad_gen
        .initialize(child_owner, wrong_gen, slot_kva)
        .unwrap();
    let (word, mut out) = cross_child(&mut carrier, bad_gen);
    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "wrong generation descriptor settlement must be refused DENIED (not INVALID)"
    );
    assert_eq!(out.take(child_owner, wrong_gen, slot_kva), Some(Err(())));

    // Negative row 2: mismatched incarnation is refused DENIED and leaves pending reply intact.
    // SAFETY: test constructs a mismatched incarnation handle to assert refusal.
    let foreign_owner = unsafe {
        El1MmHandle::from_admitted_owner(
            child_owner.carrier(),
            child_owner.mm(),
            NonZeroU64::new(99).unwrap(),
        )
    };
    let mut bad_inc = NativeDescriptorSettlement::EMPTY;
    bad_inc
        .initialize(foreign_owner, reply_gen, slot_kva)
        .unwrap();
    let (word, mut out) = cross_child(&mut carrier, bad_inc);
    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "wrong incarnation descriptor settlement must be refused DENIED"
    );
    assert_eq!(out.take(foreign_owner, reply_gen, slot_kva), Some(Err(())));

    // Negative row 3: stopped CPU's root_generation (test_lane::ROOT_GENERATION = 77)
    // does not match child_owner.incarnation() (1) -> refused DENIED.
    let mut mismatch_lane = NativeDescriptorSettlement::EMPTY;
    mismatch_lane
        .initialize(child_owner, reply_gen, slot_kva)
        .unwrap();
    let (word, mut out) = cross_child(&mut carrier, mismatch_lane);
    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "mismatched lane root_generation must be refused DENIED"
    );
    assert_eq!(out.take(child_owner, reply_gen, slot_kva), Some(Err(())));

    // Publish the child's admitted incarnation as CPU 0's root_generation.
    // SAFETY: CPU 0's CurrentTask record inside the mapped EL1 region.
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.publish_root_generation(carrick_guest_arch::ContextGeneration::new(
        child_owner.incarnation(),
    ));

    // Positive row: exact owner + generation + lane incarnation + slot settles
    // cleanly (withdrawing the unclaimed prepared reply) and answers SUCCESS.
    let mut good = NativeDescriptorSettlement::EMPTY;
    good.initialize(child_owner, reply_gen, slot_kva).unwrap();
    let (word, mut out) = cross_child(&mut carrier, good);
    assert_eq!(
        word, METADATA_GRANT_SUCCESS,
        "authenticated child descriptor settlement must succeed"
    );
    assert_eq!(out.take(child_owner, reply_gen, slot_kva), Some(Ok(())));

    // Negative row 4: replaying the spent settlement is refused DENIED.
    let mut replay = NativeDescriptorSettlement::EMPTY;
    replay.initialize(child_owner, reply_gen, slot_kva).unwrap();
    let (word, mut out) = cross_child(&mut carrier, replay);
    assert_eq!(
        word, METADATA_GRANT_ERR_DENIED,
        "replayed descriptor settlement must be refused DENIED"
    );
    assert_eq!(out.take(child_owner, reply_gen, slot_kva), Some(Err(())));

    // Drain at teardown so the committed child returns its frame pin cleanly.
    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier;
    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
}

#[derive(Debug)]
struct TestExecutable(&'static str);

impl carrick_hal::fork_stock::ExecutableIdentity for TestExecutable {
    fn display_path(&self) -> String {
        self.0.to_owned()
    }
}

/// Op 14 (`GRANT_OP_ROOT_FORK_SEED`) on soft's production crossing entry:
/// refuses wrong CPU, unauthenticated TTBR0, foreign ExecCapabilityId, and
/// uninitialized records; serves the exact root capability once with live
/// cwd/root and binds the seeded `ExecutableIdentity` into the forked child's
/// `SoftChildPhysical` on the subsequent op-3 `Reserve` + `Commit`.
#[test]
fn soft_op14_root_fork_seed_serves_exact_capability_and_binds_executable_into_child_custody() {
    use carrick_el1_abi::service::{ExecCapabilityId, RootForkSeed};
    use carrick_el1_abi::{GRANT_OP_ROOT_FORK_SEED, METADATA_GRANT_ERR_INVALID};

    let mut carrier = carrier();
    let cap = ExecCapabilityId::new(NonZeroU64::new(0x51a0_0001).unwrap());
    let foreign_cap = ExecCapabilityId::new(NonZeroU64::new(0x51a0_0002).unwrap());
    let exe: Arc<dyn carrick_hal::fork_stock::ExecutableIdentity> =
        Arc::new(TestExecutable("/bin/soft-fork-test"));
    carrier.stock.install_root_fork_seed(cap, {
        let exe = Arc::clone(&exe);
        move |record| {
            (
                record.serve(b"/work/dir", Some(b"/")),
                Some(Arc::clone(&exe)),
            )
        }
    });

    let seed_va = EL1_REGION_BASE + EL1_BOOTSTRAP_METADATA_OFFSET + 0x3000;
    let seed_ptr = carrier.at::<RootForkSeed>(seed_va);
    let arm_seed = |capability: ExecCapabilityId| {
        // SAFETY: aligned bootstrap metadata range inside the mapped EL1 region.
        unsafe { (*seed_ptr).request(capability) };
    };
    let noop_wake = |_, _| None;

    // Negative 1: wrong claimed CPU -> DENIED, record untouched.
    arm_seed(cap);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_ROOT_FORK_SEED,
        [seed_va, u64::from(CPU) + 1, 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(unsafe { (*seed_ptr).requested() }, Some(cap));

    // Negative 2: unauthenticated TTBR0 -> DENIED, record untouched.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_ROOT_FORK_SEED,
        [seed_va, u64::from(CPU), 0, 0],
        TTBR0 + 4096,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(unsafe { (*seed_ptr).requested() }, Some(cap));

    // Negative 3: foreign ExecCapabilityId -> DENIED, record untouched.
    arm_seed(foreign_cap);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_ROOT_FORK_SEED,
        [seed_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(unsafe { (*seed_ptr).requested() }, Some(foreign_cap));

    // Negative 4: uninitialized/zeroed record -> INVALID.
    // SAFETY: zeroed RootForkSeed inside bootstrap metadata.
    unsafe { core::ptr::write_bytes(seed_ptr, 0, 1) };
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_ROOT_FORK_SEED,
        [seed_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_INVALID);

    // Positive: exact capability serves cwd/root and seeds executable into the
    // child's custody when op-3 Reserve + Commit run.
    arm_seed(cap);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_ROOT_FORK_SEED,
        [seed_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    // SAFETY: served record in bootstrap metadata.
    let (cwd, root) = unsafe { (*seed_ptr).served() }.expect("served RootForkSeed");
    assert_eq!(cwd, b"/work/dir");
    assert_eq!(root, Some(b"/".as_slice()));

    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);

    let child_root = carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(
        loan.request.child_tables.base,
    ))
    .unwrap();
    let child_exe = carrier.stock.with_owner_mut(|owner| {
        owner
            .child_physical_mut(ReservationMm::new(CHILD_MM).unwrap(), child_root)
            .and_then(|physical| physical.sources().executable())
            .map(|id| id.display_path())
    });
    assert_eq!(
        child_exe.as_deref(),
        Some("/bin/soft-fork-test"),
        "seeded root executable was not bound into committed child custody"
    );

    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier;
    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
}

/// Op 6 (`GRANT_OP_COW_SUPPLY`) on soft's production crossing entry:
/// returns `METADATA_GRANT_ERR_NATIVE_SERVICE` for an authenticated live native
/// child (matching `ChildIncarnation`, `carrier`, `ttbr0`, `cpu`), and refuses
/// `DENIED` for wrong CPU, wrong TTBR0, mismatched incarnation, or the root MM.
#[test]
fn soft_op6_cow_supply_routes_authenticated_live_child_to_native_service_and_refuses_stale() {
    use carrick_el1_abi::{
        EL1_MM_PORTAL_OFFSET, GRANT_OP_COW_SUPPLY, METADATA_GRANT_ERR_NATIVE_SERVICE,
        MmPortalSlots, PortalGrantWindow, ReservationIncarnation, ReservationProtection,
        ReservationRange,
    };
    use carrick_guest_arch::{ContextGeneration, FrameGpa, RootGpa};

    let mut carrier = carrier();
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);

    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let child_ttbr0 = (u64::from(loan.asid.expect("loan granted an ASID").raw()) << 48)
        | child_root.address().raw();
    let child_owner = completion.child;
    let fault_va = 0x7f00_0000_0000 + (FRAME & 0xffff_f000);
    let noop_wake = |_, _| None;

    // Initialize MmPortalSlots carrier identity inside the EL1 region.
    // SAFETY: fixed atomic MmPortalSlots inside mapped EL1 region.
    let slots = unsafe {
        &*carrier
            .region
            .add(EL1_MM_PORTAL_OFFSET as usize)
            .cast::<MmPortalSlots>()
    };
    slots.bind_carrier(child_owner.carrier());
    let grant_slot = slots.grant(CPU as usize).unwrap();

    // Negative 1: root MM COW selection -> DENIED on soft (CowSupply::HostService).
    let root_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: child_owner.carrier(),
            mm: ReservationMm::new(PARENT_MM).unwrap(),
            incarnation: NonZeroU64::new(test_lane::ROOT_GENERATION).unwrap(),
            sequence: NonZeroU64::new(1).unwrap(),
        },
        mapping_incarnation: ReservationIncarnation::new(1).unwrap(),
        range: ReservationRange::new(fault_va, fault_va + GUEST_PAGE_BYTES).unwrap(),
        protection: ReservationProtection::READ_WRITE,
        fault_page: fault_va,
        host_backing: None,
        fork_sequence: None,
    };
    assert!(grant_slot.publish_cow_fault_selection(1, root_window));
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert!(grant_slot.take_cow_fault_selection(root_window));

    // Switch CPU 0 to CHILD_MM under child_ttbr0 with child's admitted incarnation.
    // SAFETY: EL1 region owned by test stage 2.
    unsafe { test_lane::stopped_lane(carrier.region, CPU, CHILD_MM, child_ttbr0) };
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.publish_root_generation(ContextGeneration::new(child_owner.incarnation()));

    // Negative 2: mismatched incarnation in COW window -> DENIED.
    let bad_inc_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: child_owner.carrier(),
            mm: child_owner.mm(),
            incarnation: NonZeroU64::new(99).unwrap(),
            sequence: NonZeroU64::new(2).unwrap(),
        },
        ..root_window
    };
    assert!(grant_slot.publish_cow_fault_selection(2, bad_inc_window));
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "mismatched child incarnation must not route to native service"
    );
    assert!(grant_slot.take_cow_fault_selection(bad_inc_window));

    // Positive: exact live child incarnation + root + carrier + CPU -> NATIVE_SERVICE.
    let child_window = PortalGrantWindow {
        operation: PortalOperation {
            carrier: child_owner.carrier(),
            mm: child_owner.mm(),
            incarnation: child_owner.incarnation(),
            sequence: NonZeroU64::new(3).unwrap(),
        },
        ..root_window
    };
    assert!(grant_slot.publish_cow_fault_selection(3, child_window));
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_NATIVE_SERVICE,
        "authenticated live native child COW fault must answer NATIVE_SERVICE"
    );

    // Negative 3: wrong TTBR0 (parent's) with same live selection -> DENIED.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);

    // Negative 4: wrong claimed CPU -> DENIED.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_COW_SUPPLY,
        [fault_va, u64::from(CPU) + 1, 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);

    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier;
    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
}

/// Ops 5 (`GRANT_OP_CHILD_RETIRE`), 7 (`GRANT_OP_WAIT_CHANNEL_WAKE`), and
/// 10 (`GRANT_OP_CHILD_RECLAIM`) end-to-end on soft's production crossing
/// entry: authenticates terminal phase, root, and `ChildIncarnation`, refuses
/// wrong root/CPU/phase/MM, quarantines the child via op 5, delivers the
/// exit wait-channel wake via op 7, and reclaims pins + inventory + owed
/// returns + dirty root table page via op 10 once unpublished.
#[test]
fn soft_ops_5_7_10_retire_wake_and_reclaim_child_end_to_end_and_refuse_wrong_phase_or_root() {
    use carrick_core::mm::reservation::{Decision, Placement, RetiredReservationTable};
    use carrick_el1_abi::{
        EL1_FRAME_GRANT_RESIDENCY_OFFSET, EL1_RESERVATIONS_OFFSET, EntryMmKey,
        FrameGrantResidencyTable, GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE,
        GRANT_OP_WAIT_CHANNEL_WAKE, METADATA_GRANT_ERR_INVALID, NativeChildRetire,
        ReservationBackingReceipt, ReservationCompletion, ReservationProtection, ReservationRange,
    };
    use carrick_guest_arch::{
        AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa, SlotId,
    };
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };
    use carrick_sched_core::{ExecutionSlot, ThreadIdentity};

    let inventory = Arc::new(RecordingInventory::new());
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let aperture = SoftAperture::new().expect("allocate the aperture");
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let len = carrick_el1_abi::EL1_REGION_SIZE;
    stage2
        .map_owned_anonymous(EL1_REGION_BASE, len, rw, false)
        .expect("map the EL1 region");
    let region = stage2
        .host_ptr(EL1_REGION_BASE, len as usize)
        .expect("the EL1 region's host bytes");
    // SAFETY: zeroed EL1 region owned by test stage 2.
    unsafe {
        test_lane::stopped_lane(region, CPU, PARENT_MM, TTBR0);
        FrameGrantResidencyTable::init_in_place(
            region
                .add(EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
                .cast::<FrameGrantResidencyTable>(),
        );
    }
    let stock = SoftForkStock::new(stage2.core.carrier().raw());
    let inv_trait: Arc<dyn carrick_hal::PhysicalFrameInventory> = Arc::clone(&inventory) as _;
    let tables = SoftForkTables::first_pool_slots(1).expect("one pool slot");
    stock
        .install(&mut stage2, &aperture, resources(&tables, &inv_trait))
        .expect("the boot install");
    stage2
        .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
        .expect("map the parent frame");
    stage2
        .write_gpa_bytes(FRAME, &FRAME_BYTES)
        .expect("tag the parent frame");
    let mut carrier = Carrier {
        stage2,
        aperture,
        stock,
        region,
    };

    // Fork and commit CHILD_MM holding FRAME (pin=1).
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);
    assert_eq!(carrier.pins(FRAME), 1);

    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let child_ttbr0 = (u64::from(loan.asid.expect("loan granted an ASID").raw()) << 48)
        | child_root.address().raw();
    let table_sentinel = 0xfeed_face_0102_0304_u64.to_le_bytes();
    let table_sentinel_gpa = child_root.address().raw() + 8 * 16;
    carrier
        .stage2
        .write_gpa_bytes(table_sentinel_gpa, &table_sentinel)
        .unwrap();

    // Publish CHILD_MM, journal an owed return, close space gate, retire reservation root.
    let child_space = carrier
        .zone()
        .spaces
        .publish_closed(CHILD_MM, child_ttbr0, child_ttbr0)
        .unwrap();
    carrier.zone().spaces.open(child_space);
    let child_mm = ReservationMm::new(CHILD_MM).unwrap();
    let res_table = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<TestSharedReservations>()
    };
    let retired_view = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<RetiredReservationTable>()
    };
    let layout = test_reservation_layout();
    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    let space_access = || {
        SpaceAccess::notified(SpaceReleaseVenue {
            zone: carrier.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        })
    };
    let child_slot_idx = child_space.index();
    res_table.publish(child_slot_idx, child_mm, layout).unwrap();
    res_table
        .lock_in(space_access(), child_slot_idx, child_mm, CPU)
        .unwrap()
        .finish_import()
        .unwrap();
    {
        let post_space_access = SpaceAccess::notified(SpaceReleaseVenue {
            zone: carrier.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        });
        let mut root = res_table
            .lock_in(post_space_access, child_slot_idx, child_mm, CPU)
            .unwrap();
        let Decision::Work(map_req) = root
            .mmap(
                Placement::Fixed(0x30_0000),
                0x4000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("expected mmap transaction");
        };
        let map_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                map_req,
                ReservationBackingReceipt {
                    receipt: map_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(map_receipt).unwrap();
        let Decision::Work(unmap_req) = root
            .munmap(ReservationRange::new(0x30_0000, 0x30_2000).unwrap())
            .unwrap()
        else {
            panic!("expected munmap transaction");
        };
        let slot = root.reserve_return(unmap_req.range).unwrap();
        let unmap_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                unmap_req,
                ReservationBackingReceipt {
                    receipt: unmap_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(unmap_receipt, slot).unwrap();
        carrier.zone().spaces.close(child_space);
    }
    // Keep the reservation root and its space notifications alive across op 5,
    // matching real EL1 (`aarch64_process.rs:3239-3279`: close -> op 5 ->
    // release_space -> retire_final -> op 10). Op 5 settles the pre-retire owed
    // return under `with_arm_mm_excluded_contending` before quarantining.

    // Prepare CPU 0 in PendingRetirement terminal phase for CHILD_MM.
    let slot0 = SlotId::new(CPU as u8);
    let mut child_binding = carrier.execution().binding;
    child_binding.mm = EntryMmKey::from_raw(CHILD_MM);
    // SAFETY: CPU 0's CurrentTask record inside mapped EL1 region.
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.mm
        .key
        .store(CHILD_MM, core::sync::atomic::Ordering::Release);
    task.publish_root_generation(ContextGeneration::new(completion.child.incarnation()));
    let terminal_id = ThreadIdentity {
        tid: child_binding.task.raw(),
        generation: child_binding.generation.raw(),
        mm: CHILD_MM,
        serial: child_binding.thread_generation.raw(),
        ..Default::default()
    };
    carrier.zone().publish_terminal(slot0, terminal_id);

    let child_ctx = AddressContext {
        root: child_root,
        mm: MmGeneration::new(NonZeroU64::new(CHILD_MM).unwrap()),
        generation: ContextGeneration::new(completion.child.incarnation()),
    };
    let retire_va = Carrier::record_va();
    let arm_retire = |carrier: &Carrier| {
        let retire_rec = NativeChildRetire::new(child_binding, child_ctx).unwrap();
        // SAFETY: CPU 0's stack inside mapped EL1 region.
        unsafe { carrier.at::<NativeChildRetire>(retire_va).write(retire_rec) };
    };
    let noop_wake = |_, _| None;

    // P0-4: Seed a real READY COW grant for CHILD_MM before any op-5 refusal.
    // Unauthenticated retirement attempts (wrong TTBR0, wrong CPU, mismatched
    // record generation) must NOT release COW grants before authenticating.
    let cow_pool = unsafe {
        &*carrier
            .region
            .add(carrick_el1_abi::EL1_COW_GRANT_POOL_OFFSET as usize)
            .cast::<carrick_el1_abi::CowGrantPool>()
    };
    let seeded_grant = cow_pool
        .publish_with_tables(
            CHILD_MM,
            0x3_0000_0000,
            carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                frame_id: NonZeroU64::new(11).unwrap(),
                mapping_id: NonZeroU64::new(22).unwrap(),
                owner_generation: NonZeroU64::new(33).unwrap(),
                inventory_revision: NonZeroU64::new(44).unwrap(),
            },
            carrick_el1_abi::CowSplitTables::NONE,
        )
        .expect("seed READY COW grant for CHILD_MM");
    assert_eq!(cow_pool.ready(CHILD_MM).count(), 1);
    let _ = seeded_grant;

    // Op 5 Negative 1: wrong TTBR0 -> DENIED, child stays live AND READY COW grant byte-identical.
    arm_retire(&carrier);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| !owner.has_quarantine())
    );
    assert_eq!(
        cow_pool.ready(CHILD_MM).count(),
        1,
        "wrong-TTBR0 op-5 denial must NOT release CHILD_MM's READY COW grant"
    );

    // Op 5 Negative 2: wrong claimed CPU -> DENIED, READY COW grant intact.
    arm_retire(&carrier);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU) + 1, 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(cow_pool.ready(CHILD_MM).count(), 1);

    // Op 5 Negative 2b: mismatched NativeChildRetire record generation -> DENIED, READY COW grant intact!
    let mut bad_ctx = child_ctx;
    bad_ctx.generation = ContextGeneration::new(NonZeroU64::new(9999).unwrap());
    let bad_retire_rec = NativeChildRetire::new(child_binding, bad_ctx).unwrap();
    // SAFETY: CPU 0's stack inside mapped EL1 region.
    unsafe {
        carrier
            .at::<NativeChildRetire>(retire_va)
            .write(bad_retire_rec)
    };
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_ERR_DENIED,
        "mismatched NativeChildRetire generation must be DENIED"
    );
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| !owner.has_quarantine())
    );
    assert_eq!(
        cow_pool.ready(CHILD_MM).count(),
        1,
        "refused op-5 (mismatched record) must NOT release CHILD_MM's READY COW grant"
    );

    // Op 5 Negative 3: misaligned/off-stack record -> INVALID, READY COW grant intact.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [EL1_REGION_BASE + 8, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_INVALID);
    assert_eq!(cow_pool.ready(CHILD_MM).count(), 1);

    // Op 5 Positive: exact TTBR0 + PendingRetirement -> SUCCESS (quarantines child,
    // accepts terminal, AND releases CHILD_MM's READY COW grant).
    arm_retire(&carrier);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_SUCCESS,
        "op 5 child retire must succeed for authenticated child"
    );
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| owner.has_quarantine()),
        "op 5 did not quarantine the retired child"
    );
    assert_eq!(
        cow_pool.ready(CHILD_MM).count(),
        0,
        "authenticated op-5 child retire must release CHILD_MM's READY COW grant"
    );

    // Op 5 Negative 4: replay after terminal accepted (now Retired phase) -> DENIED.
    arm_retire(&carrier);
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);

    // Switch CPU 0 to maintenance/idle root (occupancy=0, ttbr0=IDLE_TTBR).
    const IDLE_TTBR: u64 = 0x2d_001f_8000;
    carrier.zone().spaces.set_idle_ttbr(IDLE_TTBR);
    assert!(
        carrier
            .zone()
            .occupancy
            .replace(ExecutionSlot::zone(slot0), PARENT_MM, 0)
    );

    // Match real EL1 (`aarch64_process.rs:3273`): after op 5 and switching off
    // the child root, retire the closed reservation root (journaling a final
    // owed return so op 10 below witnesses `RetiredReservationTable` draining
    // only after `spaces.free(child_space)`).
    {
        let post_space_access = SpaceAccess::notified(SpaceReleaseVenue {
            zone: carrier.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        });
        let mut root = res_table
            .lock_in(post_space_access, child_slot_idx, child_mm, CPU)
            .unwrap();
        let Decision::Work(unmap2) = root
            .munmap(ReservationRange::new(0x30_2000, 0x30_4000).unwrap())
            .unwrap()
        else {
            panic!("expected second munmap transaction");
        };
        let slot2 = root.reserve_return(unmap2.range).unwrap();
        let unmap2_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                unmap2,
                ReservationBackingReceipt {
                    receipt: unmap2.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(unmap2_receipt, slot2)
            .unwrap();
        root.retire_final().unwrap();
    }
    assert!(retired_view.mm_has_owed_returns(child_mm));

    // Op 7 Negative: non-idle TTBR0 -> DENIED (wake not invoked).
    let mut woken = Vec::new();
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_WAIT_CHANNEL_WAKE,
        [CHILD_MM, 0x7fff_1234_0000, u64::from(CPU), 0],
        child_ttbr0,
        |mm, addr| {
            woken.push((mm.raw(), addr.get()));
            Some(3)
        },
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert!(woken.is_empty());

    // Op 7 Positive: idle TTBR0 + Retired phase -> SUCCESS, X1 = 3.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_WAIT_CHANNEL_WAKE,
        [CHILD_MM, 0x7fff_1234_0000, u64::from(CPU), 0],
        IDLE_TTBR,
        |mm, addr| {
            woken.push((mm.raw(), addr.get()));
            Some(3)
        },
    )
    .unwrap();
    assert_eq!(reply, [METADATA_GRANT_SUCCESS, 3, 0, 0]);
    assert_eq!(woken, vec![(CHILD_MM, 0x7fff_1234_0000)]);

    // Op 10 Negative 1: CHILD_MM still published in zone.spaces -> SUCCESS with X1=0, pin intact.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [CHILD_MM, 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply, [METADATA_GRANT_SUCCESS, 0, 0, 0]);
    assert_eq!(carrier.pins(FRAME), 1);
    assert!(retired_view.mm_has_owed_returns(child_mm));
    assert!(inventory.retired().is_empty());

    // Free CHILD_MM from zone.spaces.
    carrier.zone().spaces.free(child_space);

    // Op 10 Negative 2: wrong TTBR0 (not idle) -> DENIED, pin stays 1.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [CHILD_MM, 0, u64::from(CPU), 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(carrier.pins(FRAME), 1);

    // Op 10 Negative 3: wrong MM in args[0] -> DENIED, pin stays 1.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [PARENT_MM, 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_ERR_DENIED);
    assert_eq!(carrier.pins(FRAME), 1);

    // Op 10 Positive: exact idle TTBR0 + Retired + unpublished CHILD_MM -> SUCCESS, X1=1!
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [CHILD_MM, 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply, [METADATA_GRANT_SUCCESS, 1, 0, 0]);
    assert_eq!(carrier.pins(FRAME), 0);
    assert_eq!(inventory.retired(), vec![CHILD_MM]);
    assert!(!retired_view.mm_has_owed_returns(child_mm));
    let mut cleared = [0u8; 8];
    carrier
        .stage2
        .read_gpa_bytes(table_sentinel_gpa, &mut cleared)
        .unwrap();
    assert_eq!(cleared, [0u8; 8]);
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| !owner.has_quarantine())
    );
}

/// #4145 P0-5: `GRANT_OP_RETURN_SETTLE` (op 15) on soft A64 routes through the
/// shared ARM owner `serve_return_settlement`: settles a live native child's
/// owed return (clearing the retired stage-1 leaf and acknowledging the return
/// journal) AND releases the single-flight `SettlementClaim` in its epilogue so
/// a subsequent settlement claim succeeds without parking on Reservations.
#[test]
fn soft_return_settlement_op15_settles_owed_returns_and_releases_claim() {
    use carrick_core::mm::reservation::{Decision, Placement, RetiredReservationTable};
    use carrick_el1_abi::{
        EL1_RESERVATIONS_OFFSET, GRANT_OP_RETURN_SETTLE, ReservationBackingReceipt,
        ReservationCompletion, ReservationProtection, ReservationRange, SettlementDoorbellReply,
    };
    use carrick_guest_arch::{ContextGeneration, FrameGpa, RootGpa, SlotId};
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };

    let mut carrier = carrier();
    let mut request = carrier.request();
    request.child_bytes = 4 * GUEST_PAGE_BYTES;
    let (word, mut exchange) = carrier.cross(ForkStockExchange::new(request).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);
    let loan = exchange.take(request).unwrap().unwrap();
    let completion = PortalForkCompletion {
        request: loan.request,
        // SAFETY: ring-admitted test child handle on this carrier.
        child: unsafe {
            El1MmHandle::from_admitted_owner(
                carrier.stage2.core.carrier().raw(),
                ReservationMm::new(CHILD_MM).unwrap(),
                NonZeroU64::MIN,
            )
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_tables_used: 4 * GUEST_PAGE_BYTES,
        parent_tables_used: 0,
    };
    let row = PortalForkCustody::Frame {
        va: 0x20_0000,
        ipa: FRAME,
        len: GUEST_PAGE_BYTES,
        shared: false,
    };
    let rows_va = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE + 0x1000;
    // SAFETY: bootstrap metadata slot inside mapped EL1 region.
    unsafe { carrier.at::<[u64; 4]>(rows_va).write(row.words()) };
    let (rword, _) = carrier
        .cross(ForkStockSettlement::reserve(loan, completion, KernelVa::new(rows_va), 1).unwrap());
    assert_eq!(rword, METADATA_GRANT_SUCCESS);
    let (cword, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(cword, METADATA_GRANT_SUCCESS);

    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let child_ttbr0 = (u64::from(loan.asid.unwrap().raw()) << 48) | child_root.address().raw();
    let child_space = carrier
        .zone()
        .spaces
        .publish_closed(CHILD_MM, child_ttbr0, child_ttbr0)
        .unwrap();
    carrier.zone().spaces.open(child_space);
    let child_slot_idx = child_space.index();

    // Build a 4-level stage-1 page-table chain inside `child_tables` (l0..l3)
    // with one invalid retired terminal leaf (SW_RETIRED = 1<<55) at 0x20_0000.
    let l0 = child_root.address().raw();
    let l1 = l0 + GUEST_PAGE_BYTES;
    let l2 = l0 + 2 * GUEST_PAGE_BYTES;
    let l3 = l0 + 3 * GUEST_PAGE_BYTES;
    let owed_va = 0x20_0000u64;
    let write_desc = |stage2: &mut SoftStage2, table_gpa: u64, va: u64, shift: u64, desc: u64| {
        let entry_gpa = table_gpa + ((va >> shift) & 511) * 8;
        stage2
            .write_gpa_bytes(entry_gpa, &desc.to_le_bytes())
            .unwrap();
    };
    write_desc(&mut carrier.stage2, l0, owed_va, 39, l1 | 0x3);
    write_desc(&mut carrier.stage2, l1, owed_va, 30, l2 | 0x3);
    write_desc(&mut carrier.stage2, l2, owed_va, 21, l3 | 0x3);
    let retired_leaf = FRAME | (1u64 << 55) | (1u64 << 56); // INVALID + SW_RETIRED + SW_EL1_PRIVATE
    write_desc(&mut carrier.stage2, l3, owed_va, 12, retired_leaf);
    let leaf_gpa = l3 + ((owed_va >> 12) & 511) * 8;

    // Journal an owed return for LIVE CHILD_MM in SharedReservations and claim
    // single-flight return settlement (matching EL1's memory.rs:1884).
    let child_mm = ReservationMm::new(CHILD_MM).unwrap();
    // SAFETY: zeroed reservations table inside mapped EL1 region.
    let res_table = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<TestSharedReservations>()
    };
    let retired_view: &RetiredReservationTable = unsafe {
        &*carrier
            .region
            .add(EL1_RESERVATIONS_OFFSET as usize)
            .cast::<RetiredReservationTable>()
    };
    let layout = test_reservation_layout();
    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    let zone = unsafe {
        &*carrier
            .region
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let space_access = || {
        SpaceAccess::notified(SpaceReleaseVenue {
            zone,
            waker: carrick_sched_core::Waker::Host,
            deliver: SpaceWakeDelivery::Captured(&deliver),
        })
    };
    res_table.publish(child_slot_idx, child_mm, layout).unwrap();
    let claim = {
        let mut root = res_table
            .lock_in(space_access(), child_slot_idx, child_mm, CPU)
            .unwrap();
        root.finish_import().unwrap();
        let Decision::Work(map_req) = root
            .mmap(
                Placement::Fixed(owed_va),
                0x4000,
                ReservationProtection::READ_WRITE,
            )
            .unwrap()
        else {
            panic!("expected mmap reservation transaction");
        };
        let map_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                map_req,
                ReservationBackingReceipt {
                    receipt: map_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete(map_receipt).unwrap();
        let owed_range = ReservationRange::new(owed_va, owed_va + GUEST_PAGE_BYTES).unwrap();
        let Decision::Work(unmap_req) = root.munmap(owed_range).unwrap() else {
            panic!("expected munmap reservation transaction");
        };
        let rslot = root.reserve_return(unmap_req.range).unwrap();
        let unmap_receipt = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                unmap_req,
                ReservationBackingReceipt {
                    receipt: unmap_req.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(unmap_receipt, rslot)
            .unwrap();
        let claim = root
            .claim_return_settlement(CPU)
            .expect("initial single-flight claim must succeed");
        assert!(
            root.claim_return_settlement(CPU).is_none(),
            "while claim is outstanding, a second claim must be refused"
        );
        claim
    };

    // Position CPU 0 on live CHILD_MM under child_ttbr0.
    let slot0 = SlotId::new(CPU as u8);
    carrier.zone().install_space(slot0, CHILD_MM).unwrap();
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.mm
        .key
        .store(CHILD_MM, core::sync::atomic::Ordering::Release);
    task.publish_root_generation(ContextGeneration::new(completion.child.incarnation()));
    let noop_wake = |_, _| None;

    // Negative: wrong TTBR0 (root instead of child) -> Stale answer, retired leaf & claim untouched.
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_RETURN_SETTLE,
        [CHILD_MM, claim.word(), u64::from(CPU), 0],
        TTBR0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        SettlementDoorbellReply::from_raw(reply[1]),
        Some(SettlementDoorbellReply::Stale),
        "wrong-TTBR0 op-15 must answer SettlementDoorbellReply::Stale"
    );
    let mut untouched = [0u8; 8];
    carrier
        .stage2
        .read_gpa_bytes(leaf_gpa, &mut untouched)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(untouched),
        retired_leaf,
        "stale op-15 must leave the retired stage-1 leaf untouched"
    );
    assert!(
        retired_view.mm_has_owed_returns(child_mm),
        "stale op-15 must leave CHILD_MM's owed returns untouched"
    );
    // The doorbell epilogue always releases the single-flight claim even on Stale
    // so a stale caller never strands future settlements (#4145 P0-5); re-claim it
    // for the authenticated child doorbell below.
    let claim = {
        let mut root = res_table
            .lock_in(space_access(), child_slot_idx, child_mm, CPU)
            .unwrap();
        root.claim_return_settlement(CPU)
            .expect("stale op-15 epilogue must release the single-flight claim")
    };

    // Positive: authenticated op 15 -> SUCCESS + SettlementDoorbellReply::Settled,
    // retired terminal leaf cleared, owed returns drained, AND claim released!
    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_RETURN_SETTLE,
        [CHILD_MM, claim.word(), u64::from(CPU), 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply[0], METADATA_GRANT_SUCCESS,
        "op 15 return settlement must succeed for live native child"
    );
    assert_eq!(
        SettlementDoorbellReply::from_raw(reply[1]),
        Some(SettlementDoorbellReply::Settled),
        "op 15 must answer SettlementDoorbellReply::Settled"
    );
    let mut leaf_bytes = [0u8; 8];
    carrier
        .stage2
        .read_gpa_bytes(leaf_gpa, &mut leaf_bytes)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(leaf_bytes),
        0,
        "op 15 must clear the retired stage-1 leaf"
    );
    assert!(
        !retired_view.mm_has_owed_returns(child_mm),
        "op 15 must drain CHILD_MM's owed returns"
    );
    // Epilogue proof: a second single-flight settlement claim succeeds immediately!
    let second_claim = {
        let mut root = res_table
            .lock_in(space_access(), child_slot_idx, child_mm, CPU)
            .unwrap();
        root.claim_return_settlement(CPU)
            .expect("op-15 epilogue must release the single-flight settlement claim")
    };
    let reply2 = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_RETURN_SETTLE,
        [CHILD_MM, second_claim.word(), u64::from(CPU), 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reply2[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        SettlementDoorbellReply::from_raw(reply2[1]),
        Some(SettlementDoorbellReply::Settled)
    );
    assert_eq!(carrier.stock.drain_at_teardown(&mut carrier.stage2), 1);
}

/// #4170 P0-1: Op 5 (`GRANT_OP_CHILD_RETIRE`) on soft A64 never polls
/// `active_editor` with `yield_now()` and never collapses contention into
/// `DENIED` or `fatal()`. While an admitted EL1 editor holds the closed space,
/// the production `service_soft_fork_lifecycle_grant` entry immediately
/// quarantines the child and answers `[METADATA_GRANT_SUCCESS, 0, 0, 0]`
/// (returning on the same thread without hanging) while leaving READY COW
/// grants untouched until the editor releases, the space is retired, and
/// `GRANT_OP_CHILD_RECLAIM` releases the deferred COW pool and reclaims the
/// child.
#[test]
fn soft_op5_child_retire_editor_busy_quarantines_and_defers_pool_release_until_reclaim() {
    use carrick_el1_abi::{
        EL1_COW_GRANT_POOL_OFFSET, EntryMmKey, GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE,
        NativeChildRetire,
    };
    use carrick_guest_arch::{AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa};
    use carrick_sched_core::spaces::notification::{
        SpaceAccess, SpaceReleaseVenue, SpaceWakeDelivery,
    };
    use carrick_sched_core::{EditorHolder, SlotId, ThreadIdentity};

    let inventory = Arc::new(RecordingInventory::new());
    let mut carrier = carrier_with_inventory(inventory.clone());
    let loan = carrier.loan();
    let completion = carrier.completion(loan);
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);

    let child_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let child_ttbr0 = (u64::from(loan.asid.unwrap().raw()) << 48) | child_root.address().raw();
    let child_space = carrier
        .zone()
        .spaces
        .publish_closed(CHILD_MM, child_ttbr0, child_ttbr0)
        .unwrap();
    carrier.zone().spaces.open(child_space);
    carrier.admit_notifications(CHILD_MM);

    let deliver = |_: &carrick_el1_abi::ZoneTables,
                   _: carrick_sched_core::Waker,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        let _ = effects.defer_handbacks();
    };
    // SAFETY: mapped EL1 region stays at a stable address inside `carrier.stage2`
    // for the lifetime of this test.
    let zone = unsafe {
        &*carrier
            .region
            .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
            .cast::<carrick_el1_abi::ZoneTables>()
    };
    let space_access = SpaceAccess::notified(SpaceReleaseVenue {
        zone,
        waker: carrick_sched_core::Waker::Host,
        deliver: SpaceWakeDelivery::Captured(&deliver),
    });

    // Position CPU 0 in PendingRetirement terminal phase for CHILD_MM.
    let slot0 = SlotId::new(CPU as u8);
    let mut child_binding = carrier.execution().binding;
    child_binding.mm = EntryMmKey::from_raw(CHILD_MM);
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.mm
        .key
        .store(CHILD_MM, core::sync::atomic::Ordering::Release);
    task.publish_root_generation(ContextGeneration::new(completion.child.incarnation()));
    carrier.zone().publish_terminal(
        slot0,
        ThreadIdentity {
            tid: child_binding.task.raw(),
            generation: child_binding.generation.raw(),
            mm: CHILD_MM,
            serial: child_binding.thread_generation.raw(),
            ..Default::default()
        },
    );

    let child_ctx = AddressContext {
        root: child_root,
        mm: MmGeneration::new(NonZeroU64::new(CHILD_MM).unwrap()),
        generation: ContextGeneration::new(completion.child.incarnation()),
    };
    let retire_va = Carrier::record_va();
    let retire_rec = NativeChildRetire::new(child_binding, child_ctx).unwrap();
    // SAFETY: CPU 0's stack inside mapped EL1 region.
    unsafe { carrier.at::<NativeChildRetire>(retire_va).write(retire_rec) };

    let cow_pool = unsafe {
        &*carrier
            .region
            .add(EL1_COW_GRANT_POOL_OFFSET as usize)
            .cast::<carrick_el1_abi::CowGrantPool>()
    };
    assert!(
        cow_pool
            .publish_with_tables(
                CHILD_MM,
                0x3_0000_0000,
                carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
                    frame_id: NonZeroU64::new(11).unwrap(),
                    mapping_id: NonZeroU64::new(22).unwrap(),
                    owner_generation: NonZeroU64::new(33).unwrap(),
                    inventory_revision: NonZeroU64::new(44).unwrap(),
                },
                carrick_el1_abi::CowSplitTables::NONE,
            )
            .is_some()
    );
    assert_eq!(cow_pool.ready(CHILD_MM).count(), 1);
    let noop_wake = |_, _| None;

    // Acquire an EL1 editor before closing the gate, then close the gate so
    // the retiring space is `GATE_CLOSED` with an active editor held on THIS
    // thread. Any host-side `yield_now()` polling loop would deadlock here.
    let editor = space_access
        .try_begin_edit(
            child_space,
            CHILD_MM,
            EditorHolder::from_slot(SlotId::new(1)),
        )
        .expect("acquire contending EL1 editor on child space");
    carrier.zone().spaces.close(child_space);

    let reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        child_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        reply,
        [METADATA_GRANT_SUCCESS, 0, 0, 0],
        "contended op 5 must quarantine immediately with SUCCESS (zero polling, never DENIED)"
    );
    assert_eq!(
        cow_pool.ready(CHILD_MM).count(),
        1,
        "contended op 5 must defer COW pool release while the editor still holds CHILD_MM"
    );
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| owner.has_quarantine()),
        "contended op 5 must quarantine CHILD_MM so later reclaim releases its pool and stock"
    );

    // Drop the contending editor, retire the closed child space (unpublishing
    // CHILD_MM), switch CPU 0 to idle TTBR0, and run op 10
    // (`GRANT_OP_CHILD_RECLAIM`) to prove reclaim releases CHILD_MM's deferred
    // COW pool grants and reclaims the child.
    drop(editor);
    space_access.retire_entry(child_space).unwrap();
    const IDLE_TTBR: u64 = 0x2d_001f_8000;
    carrier.zone().spaces.set_idle_ttbr(IDLE_TTBR);
    assert!(carrier.zone().occupancy.replace(
        carrick_sched_core::ExecutionSlot::zone(slot0),
        PARENT_MM,
        0,
    ));

    let reclaim_reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [CHILD_MM, 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(reclaim_reply[0], METADATA_GRANT_SUCCESS);
    assert_eq!(
        reclaim_reply[1], 1,
        "op 10 reclaim must reclaim the quarantined child once unpublished"
    );
    assert_eq!(
        cow_pool.ready(CHILD_MM).count(),
        0,
        "op 10 reclaim must release CHILD_MM's deferred READY COW grants"
    );
    assert!(
        carrier
            .stock
            .with_owner(&carrier.aperture, |owner, _| !owner.has_quarantine()),
        "op 10 reclaim must clear quarantine"
    );
    assert_eq!(inventory.retired(), vec![CHILD_MM]);
    assert_eq!(carrier.stock.drain_at_teardown(&mut carrier.stage2), 0);
}

fn run_soft_op5_post_commit_exec_predecessor_deferral_witness(trigger_refused: bool) {
    use carrick_el1_abi::service::{
        ExecSuccessorBacking, ExecSuccessorEntry, ExecSuccessorManifest, ServiceBirth,
        ServiceIdentity, ServiceOrigin,
    };
    use carrick_el1_abi::{
        EntryMmKey, EntryThreadGeneration, ExecPredecessorCustody, GRANT_OP_CHILD_RECLAIM,
        GRANT_OP_CHILD_RETIRE, GRANT_OP_EXEC_ADOPT, NativeChildRetire, NativeExecAdoption,
        ReservationMm,
    };
    use carrick_guest_arch::{
        AddressContext, ContextGeneration, FrameGpa, KernelVa, MmGeneration, RootGpa, UserVa,
    };
    use carrick_mem::elf::SegmentPerms;
    use carrick_mem::memory::AddressSpace;
    use carrick_sched_core::process::{TaskId, TaskKey, TaskSerial};
    use carrick_sched_core::{RecordId, RecordRef, SlotId, ThreadIdentity};
    use std::num::NonZeroI32;

    #[derive(Debug)]
    struct TestExecId;
    impl carrick_hal::fork_stock::ExecutableIdentity for TestExecId {
        fn display_path(&self) -> String {
            "/soft-op5-exec-predecessor-witness".into()
        }
    }

    let inventory = Arc::new(RecordingInventory::new());
    let mut carrier = carrier_with_inventory(inventory.clone());
    let loan = carrier.loan();
    let completion = carrier.completion(loan);
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME)]),
        METADATA_GRANT_SUCCESS
    );
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS);

    let pred_mm = CHILD_MM;
    let pred_root = RootGpa::page_aligned(FrameGpa::new(loan.request.child_tables.base)).unwrap();
    let pred_ttbr0 = (u64::from(loan.asid.unwrap().raw()) << 48) | pred_root.address().raw();
    let pred_inc = completion.child.incarnation();

    // Prepare a real native exec successor replacing `pred_mm` (CHILD_MM) with `succ_mm`.
    let succ_mm = ReservationMm::new(CHILD_MM + 1).unwrap();
    let succ_inc = NonZeroU64::new(78).unwrap();
    let address_space = AddressSpace::from_regions(0x40_0000, Vec::new())
        .expect("empty AddressSpace")
        .with_region_bytes(
            0x40_0000,
            SegmentPerms {
                read: true,
                write: false,
                execute: true,
            },
            false,
            vec![0u8; 4096],
        )
        .expect("code page")
        .with_linux_initial_stack(["/soft-op5-exec-predecessor-witness"], ["TEST=1"])
        .expect("initial stack");
    let image = super::super::SoftNativeExecImage {
        address_space,
        lazy_regions: Vec::new(),
        sources: Vec::new(),
        executable: Arc::new(TestExecId),
    };
    let asids = carrier.stock.asids();
    let prepared =
        super::super::exec_supply::prepare_soft_exec_successor(&mut carrier.stage2, &asids, image)
            .expect("prepare soft exec successor");
    let succ_root = prepared.root();
    let succ_asid = prepared.prepared_asid();
    let succ_entry = prepared.entry();
    let succ_sp = prepared.stack_pointer();

    let pred_binding = carrier.execution().binding;
    let identity = ServiceIdentity {
        birth: ServiceBirth {
            origin: ServiceOrigin::Descendant,
            process: TaskKey {
                id: TaskId::from_registry_allocation(
                    NonZeroI32::new(pred_binding.task.raw() as i32).unwrap(),
                ),
                serial: TaskSerial::from_registry_allocation(NonZeroU64::new(1).unwrap()),
            },
            thread: EntryThreadGeneration::from_raw(pred_binding.thread_generation.raw()),
            record: RecordRef {
                id: RecordId::from_raw(1).unwrap(),
                incarnation: 1,
            },
            mm: completion.child,
        },
        execution: pred_binding.generation,
        sequence: NonZeroU64::new(1).unwrap(),
    };
    let receipt = carrier
        .stock
        .claim_exec_preparation(identity, succ_mm, succ_inc)
        .expect("claim exec preparation");
    assert!(
        carrier
            .stock
            .seal_exec_preparation(receipt, prepared)
            .is_ok(),
        "seal exec preparation"
    );

    // Publish `pred_mm` open in zone.spaces (as live EL1 does while running
    // the execing child) and `succ_mm` closed & bindable before op 11, then
    // switch CPU 0's installed space from PARENT_MM to `pred_mm`.
    let pred_space = carrier
        .zone()
        .spaces
        .publish_closed(pred_mm, pred_ttbr0, pred_ttbr0)
        .unwrap();
    carrier.zone().spaces.open(pred_space);
    let succ_ttbr0 = (u64::from(succ_asid.asid().raw()) << 48) | succ_root.address().raw();
    let succ_space = carrier
        .zone()
        .spaces
        .publish_closed(succ_mm.raw(), 0, 0)
        .unwrap();
    assert!(carrier.zone().spaces.mark_initial_bindable(succ_space));
    let slot0 = SlotId::new(CPU as u8);
    assert!(carrier.zone().occupancy.replace(
        carrick_sched_core::ExecutionSlot::zone(slot0),
        PARENT_MM,
        pred_mm,
    ));
    let task = unsafe {
        &*carrier
            .region
            .add(
                carrick_el1_abi::EL1_CURRENT_TASKS_OFFSET as usize
                    + CPU as usize * core::mem::size_of::<carrick_el1_abi::CurrentTask>(),
            )
            .cast::<carrick_el1_abi::CurrentTask>()
    };
    task.mm
        .key
        .store(pred_mm, core::sync::atomic::Ordering::Release);
    task.publish_root_generation(ContextGeneration::new(pred_inc));
    let adopt_va = Carrier::record_va();
    let manifest_va = carrick_el1_abi::EL1_BOOTSTRAP_METADATA_BASE + 0x200;
    let proposed = ExecSuccessorManifest::propose(identity, succ_mm, succ_inc);
    let sealed = proposed
        .seal(
            identity,
            receipt,
            ExecSuccessorBacking {
                root: succ_root,
                asid: succ_asid.asid(),
                asid_generation: NonZeroU64::new(succ_asid.generation()).unwrap(),
            },
            ExecSuccessorEntry {
                entry: UserVa::new(succ_entry),
                stack_pointer: UserVa::new(succ_sp),
            },
        )
        .expect("seal exec manifest");
    let adopt_rec = NativeExecAdoption::new(
        receipt,
        KernelVa::new(manifest_va),
        ExecPredecessorCustody::Replace,
    )
    .expect("aligned NativeExecAdoption");
    // SAFETY: non-overlapping aligned slots on CPU 0 stack inside mapped EL1 region.
    unsafe {
        carrier.at::<NativeExecAdoption>(adopt_va).write(adopt_rec);
        carrier
            .at::<ExecSuccessorManifest>(manifest_va)
            .write(sealed);
    }

    let noop_wake = |_, _| None;
    let adopt_reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_EXEC_ADOPT,
        [adopt_va, u64::from(CPU), 0, 0],
        pred_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        adopt_reply,
        [METADATA_GRANT_SUCCESS, 0, 0, 0],
        "op 11 exec adopt must commit successor and adopt predecessor"
    );
    assert_eq!(carrier.stock.exec_predecessor_counts(), (1, 0));

    // Open `succ_space` and admit notifications; for `Refused`, unpublish
    // `pred_mm` now so op 5 hits `ExecPredecessorRelease::Refused` (missing
    // backing) rather than `NotNow`; for `NotNow`, keep `pred_space` published.
    carrier.zone().spaces.open(succ_space);
    carrier
        .zone()
        .space_entry(NonZeroU64::new(succ_mm.raw()).unwrap())
        .unwrap()
        .admit_notifications(succ_inc, &carrick_sched_core::BoundedSpin(0), &|effects| {
            let _ = effects.defer_handbacks();
        })
        .unwrap();
    let pred_space = if trigger_refused {
        carrier.zone().spaces.free(pred_space);
        None
    } else {
        Some(pred_space)
    };

    // Position CPU 0 in PendingRetirement for `succ_mm`.
    assert!(carrier.zone().occupancy.replace(
        carrick_sched_core::ExecutionSlot::zone(slot0),
        pred_mm,
        succ_mm.raw(),
    ));
    let mut succ_binding = pred_binding;
    succ_binding.mm = EntryMmKey::from_raw(succ_mm.raw());
    task.mm
        .key
        .store(succ_mm.raw(), core::sync::atomic::Ordering::Release);
    task.publish_root_generation(ContextGeneration::new(succ_inc));
    carrier.zone().publish_terminal(
        slot0,
        ThreadIdentity {
            tid: succ_binding.task.raw(),
            generation: succ_binding.generation.raw(),
            mm: succ_mm.raw(),
            serial: succ_binding.thread_generation.raw(),
            ..Default::default()
        },
    );
    let succ_ctx = AddressContext {
        root: succ_root,
        mm: MmGeneration::new(NonZeroU64::new(succ_mm.raw()).unwrap()),
        generation: ContextGeneration::new(succ_inc),
    };
    let retire_va = Carrier::record_va();
    let retire_rec = NativeChildRetire::new(succ_binding, succ_ctx).unwrap();
    // SAFETY: CPU 0 stack inside mapped EL1 region.
    unsafe { carrier.at::<NativeChildRetire>(retire_va).write(retire_rec) };

    // For `Refused`, temporarily withdraw `state.backing` so
    // `settle_soft_exec_predecessor_locked` returns `ExecPredecessorRelease::Refused`.
    let saved_backing = if trigger_refused {
        carrier.stock.lock().backing.take()
    } else {
        None
    };

    // Step 1: drive production op 5 (`GRANT_OP_CHILD_RETIRE`).
    let op5_reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RETIRE,
        [retire_va, u64::from(CPU), 0, 0],
        succ_ttbr0,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        op5_reply,
        [METADATA_GRANT_SUCCESS, 0, 0, 0],
        "op 5 must succeed after post-commit exec predecessor deferral"
    );
    assert!(
        carrier.stock.lock().owner.is_quarantined(succ_mm),
        "op 5 must quarantine succ_mm"
    );
    assert!(
        inventory.retired().is_empty(),
        "deferred predecessor must not be retired during op 5"
    );
    assert_eq!(
        carrier.stock.exec_predecessor_counts(),
        (0, 1),
        "deferred predecessor must move from adopted to release_permitted"
    );

    // Step 2: clear deferral condition, vacate slot0, keep succ_mm published so
    // op 10 reclaims 0 children and can only drain the deferred predecessor.
    if let Some(backing) = saved_backing {
        carrier.stock.lock().backing = Some(backing);
    }
    if let Some(space) = pred_space {
        carrier.zone().spaces.free(space);
    }
    const IDLE_TTBR: u64 = 0x2d_001f_8000;
    carrier.zone().spaces.set_idle_ttbr(IDLE_TTBR);
    assert!(carrier.zone().occupancy.replace(
        carrick_sched_core::ExecutionSlot::zone(slot0),
        succ_mm.raw(),
        0,
    ));

    // Step 3: drive production op 10 (`GRANT_OP_CHILD_RECLAIM`) under IDLE_TTBR.
    let op10_reply = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [succ_mm.raw(), 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(
        op10_reply,
        [METADATA_GRANT_SUCCESS, 1, 0, 0],
        "op 10 reclaim must drain and retire the deferred exec predecessor once"
    );
    assert_eq!(inventory.retired(), vec![pred_mm]);
    assert_eq!(carrier.stock.exec_predecessor_counts(), (0, 0));

    // Step 4: second op 10 releases nothing (never retired twice).
    let op10_again = super::service_soft_fork_lifecycle_grant(
        &mut carrier.stage2,
        &carrier.aperture,
        &carrier.stock,
        CpuId::new(CPU),
        GRANT_OP_CHILD_RECLAIM,
        [succ_mm.raw(), 0, u64::from(CPU), 0],
        IDLE_TTBR,
        noop_wake,
    )
    .unwrap();
    assert_eq!(op10_again, [METADATA_GRANT_SUCCESS, 0, 0, 0]);
    assert_eq!(inventory.retired(), vec![pred_mm]);
    assert_eq!(carrier.stock.drain_at_teardown(&mut carrier.stage2), 1);
}

#[test]
fn soft_op5_child_retire_requeues_not_now_exec_predecessor_and_drains_on_reclaim() {
    run_soft_op5_post_commit_exec_predecessor_deferral_witness(false);
}

#[test]
fn soft_op5_child_retire_requeues_refused_exec_predecessor_and_drains_on_reclaim() {
    run_soft_op5_post_commit_exec_predecessor_deferral_witness(true);
}

/// A shared file can outlive the parent's mapping without granting writable
/// access to the carrier. The same bytes must still fail private admission.
#[test]
fn soft_op3_inherits_shared_file_without_writable_access() {
    use carrick_guest_arch::FrameGpa;
    use carrick_hal::fork_stock::frame_venue::ForkFrameVenue as _;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt as _;

    let mut carrier = carrier();
    let file = tempfile::tempfile().unwrap();
    file.set_len(GUEST_PAGE_BYTES).unwrap();
    file.write_all_at(&FRAME_BYTES, 0).unwrap();
    carrier
        .stage2
        .map_file_alias(
            UNMAPPED,
            GUEST_PAGE_BYTES,
            crate::facade::FileAliasSpec {
                raw_fd: file.as_raw_fd(),
                offset: 0,
                host_prot: libc::PROT_READ,
                sharing: carrick_hal::HostAliasSharing::Shared,
                perms: MemPerms::ReadWriteExec,
            },
        )
        .unwrap();
    drop(file);
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[frame_row(UNMAPPED)]),
        METADATA_GRANT_ERR_DENIED
    );
    assert_eq!(carrier.pins(UNMAPPED), 0);
    assert_eq!(
        carrier.cross(ForkStockSettlement::abort(loan)).0,
        METADATA_GRANT_SUCCESS
    );

    let shared = PortalForkCustody::Frame {
        va: 0x100_0000_0000,
        ipa: UNMAPPED,
        len: GUEST_PAGE_BYTES,
        shared: true,
    };
    let loan = carrier.loan();
    assert_eq!(
        carrier.reserve(loan, &[shared]),
        METADATA_GRANT_SUCCESS,
        "shared file custody refused by the production reserve"
    );
    assert_eq!(carrier.pins(UNMAPPED), 1);
    assert!(
        carrier
            .stage2
            .frame_host(FrameGpa::new(UNMAPPED), 1)
            .is_none()
    );
    let mut tag = [0; 8];
    carrier.stage2.read_gpa_bytes(UNMAPPED, &mut tag).unwrap();
    assert_eq!(tag, FRAME_BYTES);
    assert_eq!(
        carrier.cross(ForkStockSettlement::abort(loan)).0,
        METADATA_GRANT_SUCCESS
    );
    assert_eq!(carrier.pins(UNMAPPED), 0);
}

/// A shared custody word cannot turn an external mapping into a file lease.
#[test]
fn soft_op3_shared_row_cannot_pin_external_storage() {
    let backing = crate::facade::anonymous_host_mmap(GUEST_PAGE_BYTES as usize, true).unwrap();
    let mut carrier = carrier();
    // SAFETY: the external storage outlives the carrier.
    unsafe {
        carrier.stage2.map_external_stage2(
            UNMAPPED,
            backing.base,
            GUEST_PAGE_BYTES,
            MemPerms::ReadWriteExec,
            true,
        )
    }
    .unwrap();
    let loan = carrier.loan();
    let row = PortalForkCustody::Frame {
        va: 0x100_0000_0000,
        ipa: UNMAPPED,
        len: GUEST_PAGE_BYTES,
        shared: true,
    };
    assert_eq!(
        carrier.reserve(loan, &[frame_row(FRAME), row]),
        METADATA_GRANT_ERR_DENIED
    );
    assert_eq!(carrier.pins(FRAME), 0);
    assert_eq!(carrier.pins(UNMAPPED), 0);
    assert_eq!(
        carrier.cross(ForkStockSettlement::abort(loan)).0,
        METADATA_GRANT_SUCCESS
    );
}

/// Map a read-only shared file alias at `UNMAPPED`, commit a fork whose child
/// inherits it shared, and hand back the carrier with the child's custody.
fn carrier_with_committed_shared_child() -> Carrier {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt as _;

    let mut carrier = carrier();
    let file = tempfile::tempfile().unwrap();
    file.set_len(GUEST_PAGE_BYTES).unwrap();
    file.write_all_at(&FRAME_BYTES, 0).unwrap();
    carrier
        .stage2
        .map_file_alias(
            UNMAPPED,
            GUEST_PAGE_BYTES,
            crate::facade::FileAliasSpec {
                raw_fd: file.as_raw_fd(),
                offset: 0,
                host_prot: libc::PROT_READ,
                sharing: carrick_hal::HostAliasSharing::Shared,
                perms: MemPerms::ReadWriteExec,
            },
        )
        .unwrap();
    drop(file);
    let shared = PortalForkCustody::Frame {
        va: 0x100_0000_0000,
        ipa: UNMAPPED,
        len: GUEST_PAGE_BYTES,
        shared: true,
    };
    let loan = carrier.loan();
    assert_eq!(carrier.reserve(loan, &[shared]), METADATA_GRANT_SUCCESS);
    let completion = carrier.completion(loan);
    let (word, _) = carrier.cross(ForkStockSettlement::commit_reserved(loan, completion).unwrap());
    assert_eq!(word, METADATA_GRANT_SUCCESS, "the commit did not settle");
    assert_eq!(
        carrier.pins(UNMAPPED),
        1,
        "the child holds the shared frame"
    );
    carrier
}

/// #4182: the parent's `munmap` of a `MAP_SHARED` file it forked with
/// retires only its own mapping. The child's stage 1 still names the same
/// IPA, so the window stays reachable (and its GPA reserved) until the
/// child's custody ends; only then does the stage 2 retire it. Red on
/// cfd81abe2: the parent's cut left the window `Retiring`, unreachable, and
/// the child's read faulted (`GPA=0x3000004000 ... Unmapped`, run
/// 50110857295).
#[test]
fn soft_op3_shared_child_reaches_the_file_after_the_parent_unmaps_it() {
    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier_with_committed_shared_child();

    stage2
        .unmap_stage2_range(UNMAPPED, GUEST_PAGE_BYTES)
        .expect("the parent's alias retirement");

    let mut tag = [0u8; 8];
    stage2
        .read_gpa_bytes(UNMAPPED, &mut tag)
        .expect("the child's shared frame is unreachable after the parent's munmap");
    assert_eq!(tag, FRAME_BYTES);
    assert_ne!(
        stage2.allocate_free_gpa(UNMAPPED, UNMAPPED + 2 * GUEST_PAGE_BYTES, GUEST_PAGE_BYTES),
        Some(UNMAPPED),
        "the inherited window's GPA was offered for reuse"
    );

    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
    assert!(
        stage2.read_gpa_bytes(UNMAPPED, &mut tag).is_err(),
        "the last shared inheritor's release left the orphaned window mapped"
    );
    assert!(
        stage2
            .core
            .installed_at_or_below(UNMAPPED)
            .is_none_or(|view| view.extent.end() <= UNMAPPED),
        "the orphaned window was not unmapped"
    );
}

/// #4182: the child's custody ending first leaves the parent's mapping
/// intact; the parent's later `munmap` then retires the window at once.
#[test]
fn soft_op3_shared_child_release_leaves_the_parents_mapping() {
    let Carrier {
        mut stage2,
        mut stock,
        ..
    } = carrier_with_committed_shared_child();

    assert_eq!(stock.drain_at_teardown(&mut stage2), 1);
    let mut tag = [0u8; 8];
    stage2
        .read_gpa_bytes(UNMAPPED, &mut tag)
        .expect("the parent's mapping went with the child's custody");
    assert_eq!(tag, FRAME_BYTES);

    stage2
        .unmap_stage2_range(UNMAPPED, GUEST_PAGE_BYTES)
        .expect("the parent's alias retirement");
    assert!(stage2.read_gpa_bytes(UNMAPPED, &mut tag).is_err());
    assert!(
        stage2
            .core
            .installed_at_or_below(UNMAPPED)
            .is_none_or(|view| view.extent.end() <= UNMAPPED),
        "the parent's munmap left the window installed"
    );
}
