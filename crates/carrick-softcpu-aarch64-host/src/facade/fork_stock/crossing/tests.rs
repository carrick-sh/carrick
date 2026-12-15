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
    _aperture: SoftAperture,
    stock: SoftForkStock,
    region: *mut u8,
}

/// A soft carrier as boot leaves it for a forking root: the EL1 region shows
/// the stopped lane, the stock is installed through the production install
/// (one table arena and its lifecycle extent) and has no control window yet,
/// and the parent's frame is mapped and tagged.
fn carrier() -> Carrier {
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
    let inventory: Arc<dyn carrick_hal::PhysicalFrameInventory> = Arc::new(UnusedInventory);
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
        _aperture: aperture,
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
