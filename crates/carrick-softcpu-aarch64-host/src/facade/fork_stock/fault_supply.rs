//! Native child fault supply (`Backing`, `Prepared`, `Cow`) and guest COW
//! pool refill for the soft AArch64 carrier (#4102 L6a-2 PR 3).
//!
//! Every child custody lookup authenticates through the sealed
//! [`carrick_hal::fork_stock::ForkStock`] entries (zero bare `child_owner` /
//! `child_root` / `child_physical_mut` side paths). Every allocated stage-2
//! backing window is a linear [`SoftNativeOwner`] released explicitly on error,
//! cancellation rollback, retirement, or carrier teardown.

use std::num::NonZeroU64;
use std::sync::Arc;

use carrick_aarch64::fork_crossing::{
    AARCH64_ROOT_ADDRESS_MASK, ArmExcludedOutcome, ExcludedEditor, WakeEffects,
    answer_arm_absent_file_source, arm_cow_fault_split, with_arm_mm_excluded_contending,
    with_arm_mm_excluded_now,
};
use carrick_aarch64::persistent::{
    Aarch64NativeService as _, RetainedNativeService, release_taken_fault_selection,
    resolve_unselected_fault_supply,
};
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_records};
use carrick_core::mm::reservation::AbsentFileSourceAnswer;
use carrick_el1_abi::service::{ServiceFaultSupply, ServiceOperation};
use carrick_el1_abi::{
    COW_GRANT_SIZE, CowSplitTables, CowSupplyAdmission, EL1_MM_PORTAL_OFFSET, EL1_REGION_BASE,
    EL1_REGION_SIZE, El1MmHandle, MmPortalSlots, PortalGrantWindow, ReservationProtection,
    ZoneTables,
};
use carrick_guest_arch::{ContextGeneration, CpuId, FrameGpa, MmGeneration, RootGpa};
use carrick_hal::fork_stock::{HostBackingRead, HostBackingReadError, NoTableLedger};
use carrick_hal::physical_grants::{
    COW_GRANT_PERMISSIONS, NativePhysicalGrants, PhysicalGrantRelease, PhysicalGrantRollback,
    StagedPhysicalGrants, UnpublishedPhysicalGrant,
};
use carrick_hal::{GuestFrameOwner, MemPerms, PhysicalFrameInventory, TrapError};
use carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn;

use super::SoftForkStock;
use crate::facade::owner_fork::{SoftCrossingStage2, SoftNativeOwner};
use crate::facade::{SoftAperture, SoftStage2};

fn stale() -> TrapError {
    TrapError::Hypervisor("soft native fault supply custody mismatch".into())
}

/// Allocate one linear stage-2 backing window for a fault or COW grant, copy
/// optional file bytes, bump code generations if executable, and stage its
/// physical inventory receipt. Every error path releases the window linearly
/// (or couples it to `rollback` when undo is indeterminate).
#[allow(clippy::too_many_arguments)]
fn allocate_soft_grant_backing(
    stage2: &mut SoftStage2,
    inventory: Arc<dyn PhysicalFrameInventory>,
    frame_owner: GuestFrameOwner,
    rollback: Arc<PhysicalGrantRollback>,
    length: u64,
    bytes: Option<&[u8]>,
    leaf_perms: MemPerms,
    executable: bool,
) -> Result<(u64, UnpublishedPhysicalGrant<SoftNativeOwner>), TrapError> {
    let (host, ipa, owner_token) =
        stage2.allocate_owned_backing_aligned(length, COW_GRANT_SIZE, COW_GRANT_PERMISSIONS)?;
    if let Some(bytes) = bytes {
        if bytes.len() as u64 > length {
            let _ = owner_token.release_unused_in(stage2);
            return Err(stale());
        }
        // SAFETY: `host` points to the newly allocated writable backing window
        // of `length >= bytes.len()` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), host.as_ptr(), bytes.len());
        }
    }
    if executable && let Err(error) = stage2.publish_user_executable(ipa, length) {
        let _ = owner_token.release_unused_in(stage2);
        return Err(TrapError::Hypervisor(format!(
            "soft native backing executable publish failed: {error:?}"
        )));
    }
    let staged = match StagedPhysicalGrants::stage_with_permissions(
        Arc::clone(&rollback),
        inventory,
        [FrameGpa::new(ipa)],
        0,
        length,
        frame_owner,
        leaf_perms,
    ) {
        Ok(staged) => staged,
        Err(error) => {
            if rollback.failed() {
                rollback.retain_allocation(owner_token);
                return Err(error);
            }
            match owner_token.release_unused_in(stage2) {
                Ok(PhysicalGrantRelease::Released) => {}
                Ok(PhysicalGrantRelease::RetainUntilMmRetirement) => {
                    rollback.retain_until_mm_retirement(owner_token);
                }
                Err(release_error) => {
                    rollback.retain_allocation(owner_token);
                    return Err(release_error);
                }
            }
            return Err(error);
        }
    };
    Ok((ipa, staged.with_backing(owner_token)))
}

/// Serve a `ServiceOperation::Fault` ticket belonging to a native forked child
/// (`Backing`, `Prepared`, `Cow`, or unselected).
pub(crate) fn serve_soft_native_child_fault<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
) -> Result<WakeEffects, TrapError> {
    let ServiceOperation::Fault(fault) = service.request().operation else {
        return Err(TrapError::Hypervisor(
            "soft native child fault supply called on non-Fault".into(),
        ));
    };
    match service.fault_selection() {
        Some(ServiceFaultSupply::Prepared(window)) => {
            supply_child_prepared(stage2, stock, service, window)
        }
        Some(ServiceFaultSupply::Backing(window)) => {
            supply_child_backing(stage2, aperture, stock, service, window)
        }
        Some(ServiceFaultSupply::Cow(window)) => supply_child_cow(stage2, stock, service, window),
        None => resolve_unselected_fault_supply(fault, || service.refuse()),
    }
}

fn publish_staged_child_reply<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    handle: El1MmHandle,
    root: RootGpa,
    txn: DescriptorTxn,
) -> Result<WakeEffects, TrapError> {
    service.publish_fault_reply(
        || Ok(stock.lock()),
        |state, reply| {
            Ok(state
                .owner
                .offer_native_backing_reply(handle, root, reply, &txn))
        },
        |mut state, reply| {
            let settled = state.owner.settle_native_backing_reply(
                &mut NoTableLedger,
                handle,
                root,
                reply,
                &txn,
                |backing| backing.release_unused_in(stage2),
            )?;
            if !settled {
                return Err(stale());
            }
            Ok(())
        },
    )
}

fn supply_child_prepared<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    window: PortalGrantWindow,
) -> Result<WakeEffects, TrapError> {
    let handle = service.request().identity.birth.mm;
    let staged = {
        let Some(reply) = service.fault_reply_slot() else {
            return service.refuse();
        };
        let mut state = stock.lock();
        match state.owner.live_child_root(handle) {
            None => None,
            Some(root) => state
                .owner
                .stage_native_prepared_reply(&mut NoTableLedger, handle, root, reply, window)?
                .map(|txn| (root, txn)),
        }
    };
    let Some((root, txn)) = staged else {
        return service.refuse();
    };
    publish_staged_child_reply(stage2, stock, service, handle, root, txn)
}

fn supply_child_backing<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    window: PortalGrantWindow,
) -> Result<WakeEffects, TrapError> {
    let handle = service.request().identity.birth.mm;
    if service.fault_reply_slot().is_none() {
        return service.refuse();
    }
    enum BackingIntake {
        Ready {
            root: RootGpa,
            inventory: Arc<dyn PhysicalFrameInventory>,
            source: Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>,
        },
        AbsentFileSource,
        Refuse,
    }
    let intake = {
        let mut state = stock.lock();
        match state.owner.live_child_root(handle) {
            None => BackingIntake::Refuse,
            Some(root) => {
                let inventory = state.inventory().ok_or_else(stale)?;
                match window.host_backing {
                    None => BackingIntake::Ready {
                        root,
                        inventory,
                        source: None,
                    },
                    Some(identity) => match state
                        .owner
                        .with_live_child_sources(handle, root, |sources| {
                            sources.retain(identity, || None)
                        })
                        .flatten()
                    {
                        Some(source) => BackingIntake::Ready {
                            root,
                            inventory,
                            source: Some(source),
                        },
                        None => BackingIntake::AbsentFileSource,
                    },
                }
            }
        }
    };
    let (root, inventory, source) = match intake {
        BackingIntake::Ready {
            root,
            inventory,
            source,
        } => (root, inventory, source),
        BackingIntake::AbsentFileSource => {
            return supply_absent_file_source(aperture, service, window);
        }
        BackingIntake::Refuse => return service.refuse(),
    };
    // File I/O runs outside the fork-stock mutex.
    let bytes = if let Some(source) = source {
        let identity = window.host_backing.ok_or_else(stale)?;
        let read = HostBackingRead::new(identity, window.range.len() as usize).ok_or_else(stale)?;
        match source.read(read) {
            Ok(bytes) => Some(bytes),
            Err(HostBackingReadError::Inaccessible | HostBackingReadError::Unavailable) => {
                return service.complete_backing_fault();
            }
            Err(_) => return service.refuse(),
        }
    } else {
        None
    };
    let publication_len = bytes
        .as_ref()
        .map_or(window.range.len(), |bytes| bytes.len() as u64);
    if window.fault_page >= window.range.start() + publication_len {
        return service.complete_backing_fault();
    }
    let data_len = publication_len.next_multiple_of(COW_GRANT_SIZE);
    let executable = window.protection.permits(ReservationProtection::EXECUTE);
    let leaf_perms = MemPerms {
        read: true,
        write: window.protection.permits(ReservationProtection::WRITE),
        exec: executable,
    };
    let staged = {
        let Some(reply) = service.fault_reply_slot() else {
            return service.refuse();
        };
        let crossing = SoftCrossingStage2::new(stage2);
        let mut state = stock.lock();
        if state.owner.live_child_root(handle) != Some(root) {
            None
        } else {
            state.owner.stage_native_backing_reply(
                &mut NoTableLedger,
                handle,
                root,
                reply,
                window,
                publication_len,
                |frame_owner, rollback| {
                    let mut s2 = crossing.stage2();
                    allocate_soft_grant_backing(
                        &mut s2,
                        Arc::clone(&inventory),
                        frame_owner,
                        rollback,
                        data_len,
                        bytes.as_deref(),
                        leaf_perms,
                        executable,
                    )
                    .map(|(_, unpublished)| unpublished)
                },
                |backing| backing.release_unused_in(&mut crossing.stage2()),
            )?
        }
    };
    let Some(txn) = staged else {
        return service.refuse();
    };
    publish_staged_child_reply(stage2, stock, service, handle, root, txn)
}

fn supply_absent_file_source<P: Send + 'static, R: Send + 'static>(
    aperture: &SoftAperture,
    service: RetainedNativeService<P, R>,
    window: PortalGrantWindow,
) -> Result<WakeEffects, TrapError> {
    let handle = service.request().identity.birth.mm;
    let slot = service.slot();
    let answer = {
        let region = service.region().ok_or_else(stale)?;
        let (_, zone) =
            stopped_records(region, CpuId::new(u32::from(slot.raw()))).ok_or_else(stale)?;
        answer_arm_absent_file_source(
            region,
            zone,
            handle,
            aperture,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            window,
        )?
    };
    match answer {
        AbsentFileSourceAnswer::Rerun(_) => service.complete_supplied(true),
        AbsentFileSourceAnswer::Wait(wait) => service.complete_wait(wait),
    }
}

fn supply_child_cow<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    window: PortalGrantWindow,
) -> Result<WakeEffects, TrapError> {
    let handle = service.request().identity.birth.mm;
    if stock.lock().owner.live_child_root(handle).is_none() {
        return service.refuse();
    }
    let slot = service.slot();
    let outcome = {
        let region = service.region().ok_or_else(stale)?;
        let (_, zone) =
            stopped_records(region, CpuId::new(u32::from(slot.raw()))).ok_or_else(stale)?;
        let pool = region.cow_grant_pool().ok_or_else(stale)?;
        let crossing = SoftCrossingStage2::new(stage2);
        with_arm_mm_excluded_contending(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            handle,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            |excluded| {
                let mut state = stock.lock();
                if let Some(root) = state.owner.live_child_root(handle) {
                    state.owner.settle_native_cow_grants(
                        &mut NoTableLedger,
                        handle,
                        root,
                        pool,
                        excluded,
                    )?;
                }
                Ok(())
            },
            |mm| {
                let state = stock.lock();
                let root = state.owner.live_child_root(handle)?;
                Some((root, state.owner.loan_names(mm)))
            },
            |excluded| {
                let mut state = stock.lock();
                let Some(root) = state.owner.live_child_root(handle) else {
                    return Ok(false);
                };
                let inventory = state.inventory().ok_or_else(stale)?;
                let split_tables =
                    arm_cow_fault_split(&crossing, root, window.fault_page).unwrap_or(0);
                let refill = NativePhysicalGrants::<SoftNativeOwner>::cow_refill_count(
                    pool,
                    handle.mm().raw(),
                    split_tables,
                );
                if refill > 0 {
                    let admission = CowSupplyAdmission::of_zone(zone).ok_or_else(stale)?;
                    for _ in 0..refill {
                        state.owner.publish_native_cow_grant(
                            &mut NoTableLedger,
                            handle,
                            root,
                            pool,
                            admission,
                            excluded,
                            split_tables,
                            |frame_owner, rollback| {
                                let mut s2 = crossing.stage2();
                                allocate_soft_grant_backing(
                                    &mut s2,
                                    Arc::clone(&inventory),
                                    frame_owner,
                                    rollback,
                                    COW_GRANT_SIZE,
                                    None,
                                    COW_GRANT_PERMISSIONS,
                                    false,
                                )
                            },
                            |backing| backing.release_unused_in(&mut crossing.stage2()),
                        )?;
                    }
                }
                Ok(true)
            },
        )?
    };
    match outcome {
        ArmExcludedOutcome::Served(true) => service.complete_supplied(true),
        ArmExcludedOutcome::Served(false) => service.refuse(),
        ArmExcludedOutcome::Wait(wait) => service.complete_wait(wait),
    }
}

/// Refill the root MM's guest COW grant pool under an already-held editor
/// exclusion. Returns `Ok(false)` if the carrier's row-7 `CowSupplyAdmission`
/// is absent (preserving refusal on non-`GuestGrant` fixtures), `Ok(true)` once
/// a usable grant is present in `pool`.
#[allow(clippy::too_many_arguments)]
fn refill_soft_root_cow_under_exclusion(
    crossing: &SoftCrossingStage2<'_>,
    stock: &SoftForkStock,
    zone: &ZoneTables,
    pool: &carrick_el1_abi::CowGrantPool,
    handle: El1MmHandle,
    root: RootGpa,
    fault_page: u64,
    excluded: &ExcludedEditor<'_>,
) -> Result<bool, TrapError> {
    let Some(admission) = CowSupplyAdmission::of_zone(zone) else {
        return Ok(false);
    };
    let frame_owner = GuestFrameOwner {
        native_mm: MmGeneration::new(NonZeroU64::new(handle.mm().raw()).ok_or_else(stale)?),
        root_generation: ContextGeneration::new(handle.incarnation()),
    };
    let split_tables = arm_cow_fault_split(crossing, root, fault_page).unwrap_or(0);
    if split_tables != 0 {
        return Err(TrapError::Hypervisor(
            "soft root COW split tables are unsupported".into(),
        ));
    }
    let mut state = stock.lock();
    let inventory = state.inventory().ok_or_else(stale)?;
    let rollback = Arc::clone(&state.root_cow_rollback);
    let grants = state
        .root_cow
        .get_or_insert_with(|| NativePhysicalGrants::new(frame_owner));
    if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
        return Err(stale());
    }
    grants.settle(pool, excluded)?;
    let refill =
        NativePhysicalGrants::<SoftNativeOwner>::cow_refill_count(pool, handle.mm().raw(), 0);
    for _ in 0..refill {
        let (_, unpublished) = {
            let mut s2 = crossing.stage2();
            allocate_soft_grant_backing(
                &mut s2,
                Arc::clone(&inventory),
                frame_owner,
                Arc::clone(&rollback),
                COW_GRANT_SIZE,
                None,
                COW_GRANT_PERMISSIONS,
                false,
            )?
        };
        grants.publish_cow_with_release(
            unpublished,
            pool,
            admission,
            excluded,
            CowSplitTables::NONE,
            |backing| backing.release_unused_in(&mut crossing.stage2()),
        )?;
    }
    Ok(pool.ready(handle.mm().raw()).any(|grant| grant.serves(0)))
}

/// Serve a root MM's `ServiceOperation::Fault` with `ServiceFaultSupply::Cow`
/// (e.g., a native-owned root thread taking a COW write fault after fork).
pub(crate) fn serve_soft_native_root_cow_fault<P: Send + 'static, R: Send + 'static>(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    service: RetainedNativeService<P, R>,
    root: RootGpa,
) -> Result<WakeEffects, TrapError> {
    let Some(ServiceFaultSupply::Cow(window)) = service.fault_selection() else {
        return Err(TrapError::Hypervisor(
            "soft root COW fault service called without Cow selection".into(),
        ));
    };
    let handle = service.request().identity.birth.mm;
    let slot = service.slot();
    let outcome = {
        let region = service.region().ok_or_else(stale)?;
        let (_, zone) =
            stopped_records(region, CpuId::new(u32::from(slot.raw()))).ok_or_else(stale)?;
        let pool = region.cow_grant_pool().ok_or_else(stale)?;
        let crossing = SoftCrossingStage2::new(stage2);
        with_arm_mm_excluded_contending(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            handle,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            |_| Ok(()),
            |_| None,
            |excluded| {
                refill_soft_root_cow_under_exclusion(
                    &crossing,
                    stock,
                    zone,
                    pool,
                    handle,
                    root,
                    window.fault_page,
                    excluded,
                )
            },
        )?
    };
    match outcome {
        ArmExcludedOutcome::Served(true) => service.complete_supplied(true),
        ArmExcludedOutcome::Served(false) => service.refuse(),
        ArmExcludedOutcome::Wait(wait) => service.complete_wait(wait),
    }
}

/// Serve op 6 (`GRANT_OP_COW_SUPPLY`) for an authenticated root MM: refills
/// the root's `CowGrantPool` when row-7 `CowSupplyAdmission` is present and
/// consumes the stopped CPU's COW selection from `MmPortalSlots`.
pub(crate) fn serve_soft_root_cow_op6(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    cpu: CpuId,
    root: RootGpa,
    window: PortalGrantWindow,
) -> Result<bool, TrapError> {
    let Some((_, zone)) = stopped_records(region, cpu) else {
        return Ok(false);
    };
    let Some(pool) = region.cow_grant_pool() else {
        return Ok(false);
    };
    let Some(slots_ptr) = region.record_ptr::<MmPortalSlots>(EL1_MM_PORTAL_OFFSET as usize) else {
        return Ok(false);
    };
    // SAFETY: retained ABI mapping owns `MmPortalSlots` and stopped `cpu`
    // exclusively owns its slot's selection.
    let slots = unsafe { &*slots_ptr };
    let Some(slot) = slots.grant(cpu.raw() as usize) else {
        return Ok(false);
    };
    // SAFETY: `classify_native_cow_supply` authenticated `window.operation`
    // against this stopped carrier lane and root MM.
    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            window.operation.carrier,
            window.operation.mm,
            window.operation.incarnation,
        )
    };
    let crossing = SoftCrossingStage2::new(stage2);
    let Some(supplied) = with_arm_mm_excluded_now(
        region,
        zone,
        &crossing,
        stock.return_settlement(),
        window.operation.mm.raw(),
        &carrick_kernel::el1_zone::complete_host_object_wake,
        |_| Ok(()),
        |_| None,
        |excluded| {
            refill_soft_root_cow_under_exclusion(
                &crossing,
                stock,
                zone,
                pool,
                handle,
                root,
                window.fault_page,
                excluded,
            )
        },
    )?
    else {
        return Ok(false);
    };
    if !supplied {
        return Ok(false);
    }
    Ok(slot.take_cow_fault_selection(window))
}

/// Serve a forwarded root `TrapError::EL0Fault` COW write fault on soft A64:
///
/// 1. When EL1 published a COW fault selection in slot 0's `MmPortalSlots`
///    (native-owned / selected path), refill the root's `CowGrantPool`, consume
///    the selection, and release its `bound_selections` count.
/// 2. When no selection is pending and `is_write_permission` is true (the
///    host-owned root `FaultSupply::Mailbox` path, where EL1 returns
///    `Action::Forward` on `CowResolution::NeedsSupply` without publishing a
///    portal selection), verify row-7 `CowSupplyAdmission`, check that the live
///    leaf at `far` is a COW-armed writable page (`arm_cow_fault_split ==
///    Some(0)`), verify no grant is already ready (preventing a retry loop),
///    and refill the root's `CowGrantPool` so EL1 resolves the retried write
///    in ring.
pub(crate) fn try_serve_soft_root_el0_cow_fault(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    root_mm: u64,
    far: u64,
    ttbr0: u64,
    is_write_permission: bool,
) -> Result<bool, TrapError> {
    let len = usize::try_from(EL1_REGION_SIZE)
        .map_err(|_| TrapError::Hypervisor("EL1 region exceeds usize".into()))?;
    let Some(base) = stage2.host_ptr(EL1_REGION_BASE, len) else {
        return Ok(false);
    };
    // SAFETY: borrowed stage 2 retains the initialized EL1 region while slot 0
    // is stopped on the host.
    let Some(region) = (unsafe { RetainedAbiRegion::new(base, len) }) else {
        return Ok(false);
    };
    let Some((_, zone)) = stopped_records(region, CpuId::new(0)) else {
        return Ok(false);
    };
    let Some(slots_ptr) = region.record_ptr::<MmPortalSlots>(EL1_MM_PORTAL_OFFSET as usize) else {
        return Ok(false);
    };
    // SAFETY: retained atomic `MmPortalSlots`; slot 0 is stopped on the host.
    let slots = unsafe { &*slots_ptr };
    let Some(slot) = slots.grant(0) else {
        return Ok(false);
    };
    let carrier = stock.carrier();
    if slots.carrier() != Some(carrier) {
        return Ok(false);
    }
    let Some(root) = RootGpa::page_aligned(FrameGpa::new(ttbr0 & AARCH64_ROOT_ADDRESS_MASK)) else {
        return Ok(false);
    };
    let Some(pool) = region.cow_grant_pool() else {
        return Ok(false);
    };
    if let Some((_, window)) = slot.pending_cow_fault_selection(root_mm, far) {
        if window.operation.carrier != carrier || window.fault_page != far & !4095 {
            return Ok(false);
        }
        // SAFETY: `window.operation` matched `slots.carrier()` and this stopped
        // carrier's root MM.
        let handle = unsafe {
            El1MmHandle::from_admitted_owner(
                window.operation.carrier,
                window.operation.mm,
                window.operation.incarnation,
            )
        };
        let crossing = SoftCrossingStage2::new(stage2);
        let Some(supplied) = with_arm_mm_excluded_now(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            root_mm,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            |_| Ok(()),
            |_| None,
            |excluded| {
                refill_soft_root_cow_under_exclusion(
                    &crossing,
                    stock,
                    zone,
                    pool,
                    handle,
                    root,
                    window.fault_page,
                    excluded,
                )
            },
        )?
        else {
            return Ok(false);
        };
        if !supplied || !slot.take_cow_fault_selection(window) {
            return Ok(false);
        }
        // EL1's `fault.rs` published this selection through `SpaceEditor::publish_selection`,
        // incrementing `bound_selections`; release the count and wake any fork waiter.
        release_taken_fault_selection(
            zone,
            handle,
            carrick_kernel::el1_zone::complete_host_object_wake,
        )?;
        return Ok(true);
    }
    if !is_write_permission || CowSupplyAdmission::of_zone(zone).is_none() {
        return Ok(false);
    }
    let Some(mm) = carrick_el1_abi::ReservationMm::new(root_mm) else {
        return Ok(false);
    };
    if pool.ready(root_mm).any(|grant| grant.serves(0)) {
        return Ok(false);
    }
    let fault_page = far & !4095;
    let crossing = SoftCrossingStage2::new(stage2);
    if arm_cow_fault_split(&crossing, root, fault_page) != Some(0) {
        return Ok(false);
    }
    let incarnation = stock
        .lock()
        .root_cow
        .as_ref()
        .map_or(NonZeroU64::MIN, |grants| {
            grants.owner().root_generation.raw()
        });
    // SAFETY: `slots.carrier()` matched `stock.carrier()`, `root_mm` is this
    // stopped carrier's root MM, and `arm_cow_fault_split` verified a live
    // COW-armed leaf in the root's stage-1 tables.
    let handle = unsafe { El1MmHandle::from_admitted_owner(carrier, mm, incarnation) };
    let Some(supplied) = with_arm_mm_excluded_now(
        region,
        zone,
        &crossing,
        stock.return_settlement(),
        root_mm,
        &carrick_kernel::el1_zone::complete_host_object_wake,
        |_| Ok(()),
        |_| None,
        |excluded| {
            refill_soft_root_cow_under_exclusion(
                &crossing, stock, zone, pool, handle, root, fault_page, excluded,
            )
        },
    )?
    else {
        return Ok(false);
    };
    Ok(supplied)
}

#[cfg(test)]
mod tests;
