//! The soft fork-stock install's all-or-nothing rows (#4102 L6a-2 PR 2,
//! part 2a), on the production `SoftStage2` and `SoftAperture`. The boot and
//! hook rows drive `boot_soft_root` in `runner.rs`.

use super::*;
use crate::facade::GUEST_PAGE_BYTES;

const CARRIER: NonZeroU64 = NonZeroU64::MIN;
const PAGE: usize = 4096;
const PAGES_PER_ARENA: usize = (STAGE1_TABLE_ARENA_SIZE / 4096) as usize;

/// The install keeps the inventory and never asks it anything.
pub(super) struct UnusedInventory;

impl carrick_hal::PhysicalFrameInventory for UnusedInventory {
    fn bind(
        &self,
        _owner: carrick_hal::GuestFrameOwner,
    ) -> Arc<dyn carrick_hal::FrameCowAuthority> {
        panic!("the soft fork-stock install bound a frame owner")
    }

    fn allocate_backing_ids(
        &self,
    ) -> Result<
        (carrick_hal::FrameId, carrick_hal::MappingId),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Err("the soft fork-stock install allocated backing ids".into())
    }

    fn retire_mm(
        &self,
        _mm: carrick_guest_arch::MmGeneration,
    ) -> Result<usize, carrick_hal::MmRetireBroken> {
        panic!("the soft fork-stock install retired an MM")
    }

    fn frame_is_mapped(&self, _frame: carrick_hal::FrameId) -> bool {
        panic!("the soft fork-stock install asked for a frame's mappings")
    }
}

fn slot(index: u64) -> RootGpa {
    RootGpa::page_aligned(FrameGpa::new(
        AARCH64_STAGE1_TABLE_POOL_BASE + index * STAGE1_TABLE_ARENA_SIZE,
    ))
    .expect("a pool slot is page aligned")
}

pub(super) fn resources(
    tables: &Arc<SoftForkTables>,
    inventory: &Arc<dyn carrick_hal::PhysicalFrameInventory>,
) -> NativeForkStockResources {
    NativeForkStockResources {
        tables: Arc::clone(tables) as Arc<dyn NativeForkTableReservation>,
        inventory: Arc::clone(inventory),
    }
}

fn mapped(stage2: &SoftStage2, arena: RootGpa) -> bool {
    stage2.host_ptr(arena.address().raw(), PAGE).is_some()
}

fn aperture_records(aperture: &SoftAperture) -> (usize, usize) {
    let core = aperture.lock();
    (core.mapping_count(), core.extent_count())
}

/// A slot another window holds refuses the whole install: the slots this
/// install already mapped are unmapped again, its lifecycle extent never
/// maps, the other window stays, and the stock stays empty. A retry once
/// the slot is free then installs, which a slot left mapped would refuse.
#[test]
fn soft_fork_stock_install_leaves_no_window_behind_when_an_arena_slot_collides() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let aperture = SoftAperture::new().expect("allocate the aperture");
    let stock = SoftForkStock::new(CARRIER);
    let inventory: Arc<dyn carrick_hal::PhysicalFrameInventory> = Arc::new(UnusedInventory);
    let rw = MemPerms {
        read: true,
        write: true,
        exec: false,
    };
    let holder = slot(2).address().raw() + 0x5000;
    stage2
        .map_owned_anonymous(holder, GUEST_PAGE_BYTES, rw, false)
        .expect("another window holds a page of slot 2");
    let tables = SoftForkTables::from_arenas(vec![slot(0), slot(1), slot(2)]);

    let refused = stock.install(&mut stage2, &aperture, resources(&tables, &inventory));
    assert!(refused.is_err(), "an install over a held slot was accepted");
    assert!(
        !mapped(&stage2, slot(0)) && !mapped(&stage2, slot(1)),
        "a refused install left an arena window mapped"
    );
    assert!(
        stage2.host_ptr(holder, PAGE).is_some(),
        "a refused install unmapped another owner's window"
    );
    assert_eq!(
        aperture_records(&aperture),
        (0, 0),
        "a refused install left an aperture record"
    );
    stock.with_owner(&aperture, |owner, lifecycle| {
        assert!(owner.table_stock().is_empty() && owner.lifecycle_stock().is_empty());
        assert_eq!(lifecycle, None);
    });

    stage2
        .unmap_stage2(holder, GUEST_PAGE_BYTES)
        .expect("the other window leaves");
    stock
        .install(&mut stage2, &aperture, resources(&tables, &inventory))
        .expect("a retry over free slots installs");
    for arena in [slot(0), slot(1), slot(2)] {
        assert!(mapped(&stage2, arena));
    }
    assert_eq!(aperture_records(&aperture), (1, 1));
    stock.with_owner(&aperture, |owner, lifecycle| {
        assert_eq!(owner.table_stock().len(), 3 * PAGES_PER_ARENA);
        assert!(!owner.lifecycle_stock().is_empty());
        assert!(
            lifecycle.is_some(),
            "the installed lifecycle extent is not the aperture's"
        );
    });
}

/// A stock refusal after both mechanics ran retires the lifecycle extent and
/// unmaps the arena: nothing this install mapped outlives its error. No soft
/// input reaches a stock that refuses (`installed` excludes a filled owner),
/// so the row stages one by filling the owner directly.
#[test]
fn soft_fork_stock_install_retires_its_lifecycle_extent_when_the_stock_refuses() {
    let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
    let aperture = SoftAperture::new().expect("allocate the aperture");
    let stock = SoftForkStock::new(CARRIER);
    let inventory: Arc<dyn carrick_hal::PhysicalFrameInventory> = Arc::new(UnusedInventory);
    stock.with_owner_mut(|owner| {
        owner
            .install(
                vec![slot(9)],
                carrick_hal::fork_stock::TableReserve::EMPTY,
                Vec::new(),
            )
            .expect("stage a filled owner");
    });
    let tables = SoftForkTables::from_arenas(vec![slot(0)]);

    let refused = stock.install(&mut stage2, &aperture, resources(&tables, &inventory));
    let Err(TrapError::Hypervisor(message)) = refused else {
        panic!("a refused stock install answered {refused:?}");
    };
    assert!(
        message.contains("soft native fork stock install"),
        "the refusal was not the stock's: {message}"
    );
    assert!(
        !mapped(&stage2, slot(0)),
        "a refused install left an arena window mapped"
    );
    assert_eq!(
        aperture_records(&aperture),
        (0, 0),
        "a refused install left its lifecycle extent in the aperture"
    );
    assert!(
        stage2
            .allocate_free_gpa(
                EL1_DYNAMIC_METADATA_BASE,
                EL1_DYNAMIC_METADATA_BASE + 0x10_0000,
                0x1000,
            )
            .is_some_and(|gpa| gpa == EL1_DYNAMIC_METADATA_BASE),
        "a refused install left its lifecycle window mapped at stage 2"
    );
}

/// The soft stock's custody leaves only through the soft sink (#4102 L6a-2
/// PR 3). A child custody is admitted on the production stock the way an
/// op-3 reserve admits one: a loan, then `reserve_custody` over a parent
/// frame pinned through the soft owner-fork backend.
mod teardown {
    use super::*;
    use carrick_aarch64::fork::ForkCustody;
    use carrick_aarch64::owner_fork::{ForkPhysicalCustody, NativeChildPhysical};
    use carrick_el1_abi::{
        El1MmHandle, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        ForkLifecycleLoan, ForkStockExchange, ForkStockRequest, ForkStockSettlement,
        PortalForkCompletion, PortalForkCustody, PortalOperation, ReservationGeneration,
        ReservationMm, SnapshotGeneration,
    };
    use carrick_guest_arch::{AddressContext, ContextGeneration, CpuId, KernelVa, MmGeneration};
    use carrick_hal::fork_stock::{GrantExecution, NoTableLedger, TableReserve};

    use crate::facade::ExclusiveStage2;
    use crate::facade::owner_fork::{
        SOFT_OWNER_FORK_SEAL, SoftCrossingStage2, SoftOwnerForkBackend, SoftOwnerForkBrand,
    };

    const PARENT_MM: u64 = 2;
    const CHILD_MM: u64 = 6;
    /// The parent frame the child inherits, with a high-bit tag.
    const FRAME: u64 = 0x4_8000_7000;
    const FRAME_BYTES: [u8; 8] = 0x9e37_79b9_7f4a_7c15_u64.to_le_bytes();

    fn parent() -> GrantExecution {
        GrantExecution::new(
            CpuId::new(0),
            ExecutionBinding {
                task: EntryTaskKey::from_raw(41),
                generation: SnapshotGeneration::from_raw(11),
                mm: EntryMmKey::from_raw(PARENT_MM),
                thread_generation: EntryThreadGeneration::from_raw(101),
            },
            AddressContext {
                mm: MmGeneration::new(NonZeroU64::new(PARENT_MM).unwrap()),
                root: RootGpa::page_aligned(FrameGpa::new(0x7_0000_1000)).unwrap(),
                generation: ContextGeneration::new(NonZeroU64::MIN),
            },
        )
    }

    fn pins_at(stage2: &SoftStage2, ipa: u64) -> u64 {
        stage2.core.live_extent_at(ipa).map_or(0, |live| live.pins)
    }

    /// Map the parent frame, then admit one child whose custody pins it,
    /// through the stock's own loan and reserve.
    fn admit_pinned_child(stage2: &mut SoftStage2, stock: &SoftForkStock) {
        let rw = MemPerms {
            read: true,
            write: true,
            exec: false,
        };
        stage2
            .map_owned_anonymous(FRAME, GUEST_PAGE_BYTES, rw, false)
            .expect("map the parent frame");
        stage2
            .write_gpa_bytes(FRAME, &FRAME_BYTES)
            .expect("tag the parent frame");
        let carrier = stage2.core.carrier().raw();
        let exec = parent();
        stock.with_owner_mut(|owner| {
            owner
                .provide_arm_control_capacity(0x1_0000_0000)
                .expect("stage a control window");
            let page = EL1_DYNAMIC_METADATA_BASE + 0x4000;
            owner
                .install(
                    vec![
                        RootGpa::page_aligned(FrameGpa::new(0x20_0000)).unwrap(),
                        RootGpa::page_aligned(FrameGpa::new(0x20_1000)).unwrap(),
                    ],
                    TableReserve::EMPTY,
                    vec![
                        ForkLifecycleLoan::new_for_base(
                            EL1_DYNAMIC_METADATA_BASE,
                            KernelVa::new(page),
                            KernelVa::new(page + 0x1000),
                        )
                        .unwrap(),
                    ],
                )
                .expect("stage table pages and a lifecycle record");
        });
        let request = ForkStockRequest {
            binding: exec.binding,
            context: exec.context,
            operation: PortalOperation {
                carrier,
                mm: ReservationMm::new(PARENT_MM).unwrap(),
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(2).unwrap(),
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_mm: ReservationMm::new(CHILD_MM).unwrap(),
            child_bytes: 4096,
            parent_bytes: 4096,
        };
        let mut exchange = ForkStockExchange::new(request).unwrap();
        let granted = stock
            .with_owner_mut(|owner| owner.loan(&mut NoTableLedger, exec, &mut exchange, |_| true))
            .expect("loan the child's tables");
        let completion = PortalForkCompletion {
            request: granted.request,
            // SAFETY: the test's receipt for the exact admitted loan.
            child: unsafe {
                El1MmHandle::from_admitted_owner(carrier, granted.request.child_mm, NonZeroU64::MIN)
            },
            parent_generation: ReservationGeneration::INITIAL,
            child_tables_used: 4096,
            parent_tables_used: 0,
        };
        let crossing = SoftCrossingStage2::new(stage2);
        let row = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
            &SOFT_OWNER_FORK_SEAL,
            SoftOwnerForkBackend::new(&crossing),
            Arc::new(|_, _| None),
        )
        .retain(
            completion.request,
            PortalForkCustody::Frame {
                va: 0x7f00_0000_7000,
                ipa: FRAME,
                len: GUEST_PAGE_BYTES,
                shared: false,
            },
        )
        .expect("retain the parent frame")
        .expect("a live window holds the parent frame");
        let custody = NativeChildPhysical::new(&SOFT_OWNER_FORK_SEAL, vec![row]);
        let mut reserve = ForkStockSettlement::reserve(
            granted,
            completion,
            KernelVa::new(0xffff_8000_0001_0000),
            0,
        )
        .unwrap();
        stock.with_owner_mut(|owner| {
            owner
                .reserve_custody(
                    exec,
                    &mut reserve,
                    |_| true,
                    |_| true,
                    |_, _, _| Ok(custody),
                    &mut &SoftCrossingStage2::new(stage2),
                )
                .map(|_| ())
                .expect("admit the child's custody");
        });
        assert_eq!(
            pins_at(stage2, FRAME),
            1,
            "the child's custody pins the frame"
        );
    }

    /// The teardown drain hands the admitted custody to the soft sink, which
    /// returns its pin to the core: a parent frame the parent already
    /// unmapped (its retirement deferred by the pin) is freed at that moment,
    /// and nothing is left pinned for the core's V6 check.
    #[test]
    fn soft_teardown_drain_returns_a_child_custodys_pins_and_finishes_their_deferred_unmaps() {
        let mut stage2 = SoftStage2::new().expect("allocate SoftStage2");
        let mut stock = SoftForkStock::new(stage2.core.carrier().raw());
        admit_pinned_child(&mut stage2, &stock);
        stage2
            .unmap_stage2(FRAME, GUEST_PAGE_BYTES)
            .expect("the parent unmaps its frame");
        assert_eq!(
            pins_at(&stage2, FRAME),
            0,
            "the parent's unmap leaves the frame Retiring, not live"
        );
        assert!(
            stage2.allocate_free_gpa(FRAME, FRAME + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES)
                != Some(FRAME),
            "the child's pin keeps the unmapped frame reserved"
        );

        let drained = stock.drain_at_teardown(&mut stage2);

        assert_eq!(
            drained, 1,
            "the drain released exactly the one child custody"
        );
        assert_eq!(
            stage2.allocate_free_gpa(FRAME, FRAME + GUEST_PAGE_BYTES, GUEST_PAGE_BYTES),
            Some(FRAME),
            "the released pin finished the frame's deferred unmap"
        );
        assert_eq!(
            stock.drain_at_teardown(&mut stage2),
            0,
            "a drained stock has nothing left to release"
        );
    }

    /// The carrier's own teardown, `ExclusiveStage2`'s drop, drains the stock
    /// before the stage 2 ends its generation. Without that drain the core
    /// would be dropped holding the child's pin and end the run (V6).
    #[test]
    fn soft_carrier_drop_with_a_pinned_child_custody_releases_it_before_the_stage2_ends() {
        let exclusive = ExclusiveStage2::new(SoftStage2::new().expect("allocate SoftStage2"))
            .expect("ExclusiveStage2");
        {
            let mut stage2 = exclusive.arbiter.borrow_when_released();
            admit_pinned_child(&mut stage2, &exclusive.fork_stock);
        }
        drop(exclusive);
    }
}
