//! The soft fork-stock install's all-or-nothing rows (#4102 L6a-2 PR 2,
//! part 2a), on the production `SoftStage2` and `SoftAperture`. The boot and
//! hook rows drive `boot_soft_root` in `runner.rs`.

use super::*;
use crate::facade::GUEST_PAGE_BYTES;

const CARRIER: NonZeroU64 = NonZeroU64::MIN;
const PAGE: usize = 4096;
const PAGES_PER_ARENA: usize = (AARCH64_STAGE1_TABLE_ARENA_SIZE / 4096) as usize;

/// The install keeps the inventory and never asks it anything.
struct UnusedInventory;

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
        AARCH64_STAGE1_TABLE_POOL_BASE + index * AARCH64_STAGE1_TABLE_ARENA_SIZE,
    ))
    .expect("a pool slot is page aligned")
}

fn resources(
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
