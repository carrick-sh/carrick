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
    AARCH64_ROOT_ADDRESS_MASK, ArmChildBackingStage, ArmExcludedOutcome, AuthenticatedRootCow,
    ExcludedEditor, WakeEffects, answer_arm_absent_file_source, arm_cow_fault_split,
    stage_arm_child_backing_reply, stage_arm_child_backing_reply_with_len,
    supply_arm_child_cow_grants, with_arm_mm_excluded_contending,
};
use carrick_aarch64::persistent::{
    Aarch64NativeService as _, RetainedNativeService, release_taken_fault_selection,
    resolve_unselected_fault_supply,
};
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_execution, stopped_records};
use carrick_core::mm::reservation::AbsentFileSourceAnswer;
use carrick_el1_abi::service::{ServiceFaultSupply, ServiceOperation};
use carrick_el1_abi::{
    COW_GRANT_SIZE, CowSupplyAdmission, EL1_MM_PORTAL_OFFSET, EL1_REGION_BASE, EL1_REGION_SIZE,
    El1MmHandle, MmPortalSlots, PortalGrantWindow, ZoneTables,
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
            source: Option<(Arc<dyn carrick_hal::fork_stock::HostBackingRetention>, bool)>,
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
                            let is_window = sources.is_window(identity);
                            sources
                                .retain(identity, || None)
                                .map(|source| (source, is_window))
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
    enum BackingPayload {
        Anonymous,
        Copied(Vec<u8>),
        Window {
            fd: std::os::fd::OwnedFd,
            offset: u64,
            publication_len: u64,
        },
    }
    let payload = match source {
        Some((source, true)) => {
            let identity = window.host_backing.ok_or_else(stale)?;
            let Some(metadata) = source.host_file_metadata() else {
                return service.refuse();
            };
            let Some(fd) = source.host_file() else {
                return service.refuse();
            };
            let publication_len = metadata
                .len
                .saturating_sub(identity.offset())
                .min(window.range.len());
            if window.fault_page >= window.range.start().saturating_add(publication_len) {
                return service.complete_backing_fault();
            }
            BackingPayload::Window {
                fd,
                offset: identity.offset(),
                publication_len,
            }
        }
        Some((source, false)) => {
            let identity = window.host_backing.ok_or_else(stale)?;
            let read =
                HostBackingRead::new(identity, window.range.len() as usize).ok_or_else(stale)?;
            match source.read(read) {
                Ok(bytes) => BackingPayload::Copied(bytes),
                Err(HostBackingReadError::Inaccessible | HostBackingReadError::Unavailable) => {
                    return service.complete_backing_fault();
                }
                Err(_) => return service.refuse(),
            }
        }
        None => BackingPayload::Anonymous,
    };
    let staged = {
        let Some(reply) = service.fault_reply_slot() else {
            return service.refuse();
        };
        let crossing = SoftCrossingStage2::new(stage2);
        let mut state = stock.lock();
        match payload {
            BackingPayload::Window {
                fd,
                offset,
                publication_len,
            } => {
                use std::os::fd::AsRawFd;
                stage_arm_child_backing_reply_with_len(
                    &mut state.owner,
                    &mut NoTableLedger,
                    handle,
                    root,
                    reply,
                    window,
                    publication_len,
                    None,
                    |frame_owner, rollback, data_len, leaf_perms, _| {
                        let mut s2 = crossing.stage2();
                        let (ipa, owner_token) = s2.allocate_shared_file_window_backing(
                            fd.as_raw_fd(),
                            offset,
                            data_len,
                            leaf_perms,
                        )?;
                        let staged = match StagedPhysicalGrants::stage_with_permissions(
                            Arc::clone(&rollback),
                            Arc::clone(&inventory),
                            [FrameGpa::new(ipa)],
                            0,
                            data_len,
                            frame_owner,
                            leaf_perms,
                        ) {
                            Ok(staged) => staged,
                            Err(error) => {
                                if rollback.failed() {
                                    rollback.retain_allocation(owner_token);
                                } else {
                                    let _ = owner_token.release_unused_in(&mut s2);
                                }
                                return Err(error);
                            }
                        };
                        Ok(staged.with_backing(owner_token))
                    },
                    |backing| backing.release_unused_in(&mut crossing.stage2()),
                )?
            }
            BackingPayload::Copied(bytes) => stage_arm_child_backing_reply(
                &mut state.owner,
                &mut NoTableLedger,
                handle,
                root,
                reply,
                window,
                Some(&bytes),
                |frame_owner, rollback, data_len, leaf_perms, payload| {
                    let mut s2 = crossing.stage2();
                    allocate_soft_grant_backing(
                        &mut s2,
                        Arc::clone(&inventory),
                        frame_owner,
                        rollback,
                        data_len,
                        payload,
                        leaf_perms,
                        leaf_perms.exec,
                    )
                    .map(|(_, unpublished)| unpublished)
                },
                |backing| backing.release_unused_in(&mut crossing.stage2()),
            )?,
            BackingPayload::Anonymous => stage_arm_child_backing_reply(
                &mut state.owner,
                &mut NoTableLedger,
                handle,
                root,
                reply,
                window,
                None,
                |frame_owner, rollback, data_len, leaf_perms, payload| {
                    let mut s2 = crossing.stage2();
                    allocate_soft_grant_backing(
                        &mut s2,
                        Arc::clone(&inventory),
                        frame_owner,
                        rollback,
                        data_len,
                        payload,
                        leaf_perms,
                        leaf_perms.exec,
                    )
                    .map(|(_, unpublished)| unpublished)
                },
                |backing| backing.release_unused_in(&mut crossing.stage2()),
            )?,
        }
    };
    let txn = match staged {
        ArmChildBackingStage::Refused | ArmChildBackingStage::Staged(None) => {
            return service.refuse();
        }
        ArmChildBackingStage::Eof => return service.complete_backing_fault(),
        ArmChildBackingStage::Staged(Some(txn)) => txn,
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
        let mut settlement = super::crossing::SoftExclusionSettlement::new(
            &crossing,
            None,
            stock,
            region,
            Some(zone),
        );
        with_arm_mm_excluded_contending(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            handle,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            &mut settlement,
            |excluded| {
                let mut state = stock.lock();
                let inventory = state.inventory().ok_or_else(stale)?;
                let admission = CowSupplyAdmission::of_zone(zone).ok_or_else(stale)?;
                Ok(supply_arm_child_cow_grants(
                    &mut state.owner,
                    &mut NoTableLedger,
                    &crossing,
                    handle,
                    pool,
                    admission,
                    excluded,
                    window.fault_page,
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
                )?
                .unwrap_or(false))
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
/// exclusion, reserving split tables from the shared fork stock when the
/// faulting write targets an armed L1/L2 block (#4145 P0-3). Returns
/// `Ok(false)` if the carrier's row-7 `CowSupplyAdmission` is absent
/// (preserving refusal on non-`GuestGrant` fixtures), `Ok(true)` once a grant
/// serving `split_tables` is present in `pool`.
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
    let mut state = stock.lock();
    let inventory = state.inventory().ok_or_else(stale)?;
    let rollback = Arc::clone(&state.root_cow_rollback);
    let super::SoftForkStockState {
        owner, root_cow, ..
    } = &mut *state;
    let grants = root_cow.get_or_insert_with(|| NativePhysicalGrants::new(frame_owner));
    if grants.owner() != frame_owner || grants.failed() || rollback.failed() {
        return Err(stale());
    }
    owner.settle_registered_root_cow_grants(
        &mut NoTableLedger,
        handle,
        root,
        grants,
        pool,
        excluded,
    )?;
    let refill = NativePhysicalGrants::<SoftNativeOwner>::cow_refill_count(
        pool,
        handle.mm().raw(),
        split_tables,
    );
    for _ in 0..refill {
        owner.publish_registered_root_cow_grant(
            &mut NoTableLedger,
            handle,
            root,
            grants,
            &rollback,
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
    Ok(pool
        .ready(handle.mm().raw())
        .any(|grant| grant.serves(split_tables)))
}

/// Serve a root MM's `ServiceOperation::Fault` with `ServiceFaultSupply::Cow`
/// (e.g., a native-owned root thread taking a COW write fault after fork).
/// Positively authenticates `(carrier, handle, root)` against the live zone
/// notification source and registered root custody before acquiring exclusion
/// or mutating any COW grant state (#4145 Confirmation P0-2).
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
        let Some(mm_nz) = NonZeroU64::new(handle.mm().raw()) else {
            return service.refuse();
        };
        let authenticated = handle.carrier() == stock.carrier()
            && window.operation.carrier == handle.carrier()
            && window.operation.mm == handle.mm()
            && window.operation.incarnation == handle.incarnation()
            && zone
                .space_entry(mm_nz)
                .is_some_and(|entry| entry.notifications(handle.incarnation()).is_ok())
            && {
                let state = stock.lock();
                !state.owner.has_child_or_quarantine(handle.mm())
                    && state.owner.is_live_registered_root(handle, root)
            };
        if !authenticated {
            return service.refuse();
        }
        let pool = region.cow_grant_pool().ok_or_else(stale)?;
        let crossing = SoftCrossingStage2::new(stage2);
        let mut settlement = super::crossing::SoftExclusionSettlement::new(
            &crossing,
            None,
            stock,
            region,
            Some(zone),
        );
        with_arm_mm_excluded_contending(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            handle,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            &mut settlement,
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

/// Serve op 6 (`GRANT_OP_COW_SUPPLY`) for a positively authenticated root MM
/// ([`AuthenticatedRootCow`]): refills the root's `CowGrantPool` under
/// [`with_arm_mm_excluded_contending`] (preserving Busy as
/// [`ArmExcludedOutcome::Wait`] with the holder's typed [`carrick_el1_abi::PortalOwnerWait`],
/// never turning contention into `DENIED`) and consumes the stopped CPU's COW
/// selection from `MmPortalSlots`.
pub(crate) fn serve_soft_root_cow_op6(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    cpu: CpuId,
    authenticated: AuthenticatedRootCow,
) -> Result<ArmExcludedOutcome<bool>, TrapError> {
    let handle = authenticated.handle();
    let root = authenticated.root();
    let window = authenticated.window();
    let Some((_, zone)) = stopped_records(region, cpu) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(pool) = region.cow_grant_pool() else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(slots_ptr) = region.record_ptr::<MmPortalSlots>(EL1_MM_PORTAL_OFFSET as usize) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    // SAFETY: retained ABI mapping owns `MmPortalSlots` and stopped `cpu`
    // exclusively owns its slot's selection.
    let slots = unsafe { &*slots_ptr };
    let Some(slot) = slots.grant(cpu.raw() as usize) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let crossing = SoftCrossingStage2::new(stage2);
    let mut settlement =
        super::crossing::SoftExclusionSettlement::new(&crossing, None, stock, region, Some(zone));
    match with_arm_mm_excluded_contending(
        region,
        zone,
        &crossing,
        stock.return_settlement(),
        handle,
        &carrick_kernel::el1_zone::complete_host_object_wake,
        &mut settlement,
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
    )? {
        ArmExcludedOutcome::Served(true) => Ok(ArmExcludedOutcome::Served(
            slot.take_cow_fault_selection(window),
        )),
        ArmExcludedOutcome::Served(false) => Ok(ArmExcludedOutcome::Served(false)),
        ArmExcludedOutcome::Wait(wait) => Ok(ArmExcludedOutcome::Wait(wait)),
    }
}

/// Serve a forwarded root `TrapError::EL0Fault` COW write fault on soft A64:
///
/// 1. Positively authenticates `(carrier, root_mm, task.root_generation(), root)`
///    against `ForkStock::is_live_registered_root` (rejecting stale child/root
///    generations and quarantined entries before mutation, #4145 P0-2).
/// 2. Acquires editor exclusion through [`with_arm_mm_excluded_contending`],
///    returning [`ArmExcludedOutcome::Wait`] with the holder's release ticket
///    so the runner waits and reruns instead of faulting (#4145 P0-3).
///    `ArmExcludedOutcome::Served(true)` means grants were supplied;
///    `ArmExcludedOutcome::Served(false)` means the fault is not a root COW
///    write fault.
pub(crate) fn try_serve_soft_root_el0_cow_fault(
    stage2: &mut SoftStage2,
    stock: &SoftForkStock,
    root_mm: u64,
    far: u64,
    ttbr0: u64,
    is_write_permission: bool,
) -> Result<ArmExcludedOutcome<bool>, TrapError> {
    let len = usize::try_from(EL1_REGION_SIZE)
        .map_err(|_| TrapError::Hypervisor("EL1 region exceeds usize".into()))?;
    let Some(base) = stage2.host_ptr(EL1_REGION_BASE, len) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    // SAFETY: borrowed stage 2 retains the initialized EL1 region while slot 0
    // is stopped on the host.
    let Some(region) = (unsafe { RetainedAbiRegion::new(base, len) }) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some((_, zone)) = stopped_records(region, CpuId::new(0)) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(slots_ptr) = region.record_ptr::<MmPortalSlots>(EL1_MM_PORTAL_OFFSET as usize) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    // SAFETY: retained atomic `MmPortalSlots`; slot 0 is stopped on the host.
    let slots = unsafe { &*slots_ptr };
    let Some(slot) = slots.grant(0) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let carrier = stock.carrier();
    if slots.carrier() != Some(carrier) {
        return Ok(ArmExcludedOutcome::Served(false));
    }
    let Some(root) = RootGpa::page_aligned(FrameGpa::new(ttbr0 & AARCH64_ROOT_ADDRESS_MASK)) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(mm) = carrick_el1_abi::ReservationMm::new(root_mm) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(mm_nz) = NonZeroU64::new(root_mm) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    // Positively authenticate the stopped CPU's execution (issued binding,
    // installed zone slot, live root TTBR0, MM key, and `CurrentTask.root_generation`)
    // against `root_mm` and `root` BEFORE touching any COW pool or portal state
    // (#4172 Round-1 P0-1).
    let Some(execution) = stopped_execution(region, CpuId::new(0), ttbr0) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    if execution.binding.mm.raw() != root_mm
        || execution.context.mm.raw() != mm_nz
        || execution.context.root != root
        || stock.lock().owner.has_child_or_quarantine(mm)
    {
        return Ok(ArmExcludedOutcome::Served(false));
    }
    let Some(entry) = zone.space_entry(mm_nz) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let Some(pool) = region.cow_grant_pool() else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    if let Some((_, window)) = slot.pending_cow_fault_selection(root_mm, far) {
        if window.operation.carrier != carrier
            || window.operation.mm != mm
            || window.fault_page != far & !4095
            || entry.notifications(window.operation.incarnation).is_err()
        {
            return Ok(ArmExcludedOutcome::Served(false));
        }
        // SAFETY: `window.operation` matched carrier, MM, and live zone
        // notification incarnation on this stopped carrier lane.
        let handle =
            unsafe { El1MmHandle::from_admitted_owner(carrier, mm, window.operation.incarnation) };
        if !stock.is_live_registered_root_execution(handle, execution) {
            return Ok(ArmExcludedOutcome::Served(false));
        }
        let crossing = SoftCrossingStage2::new(stage2);
        let mut settlement = super::crossing::SoftExclusionSettlement::new(
            &crossing,
            None,
            stock,
            region,
            Some(zone),
        );
        return match with_arm_mm_excluded_contending(
            region,
            zone,
            &crossing,
            stock.return_settlement(),
            handle,
            &carrick_kernel::el1_zone::complete_host_object_wake,
            &mut settlement,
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
        )? {
            ArmExcludedOutcome::Wait(wait) => Ok(ArmExcludedOutcome::Wait(wait)),
            ArmExcludedOutcome::Served(false) => Ok(ArmExcludedOutcome::Served(false)),
            ArmExcludedOutcome::Served(true) => {
                if !slot.take_cow_fault_selection(window) {
                    return Ok(ArmExcludedOutcome::Served(false));
                }
                // EL1's `fault.rs` published this selection through
                // `SpaceEditor::publish_selection`, incrementing
                // `bound_selections`; release the count and wake any fork waiter.
                release_taken_fault_selection(
                    zone,
                    handle,
                    carrick_kernel::el1_zone::complete_host_object_wake,
                )?;
                Ok(ArmExcludedOutcome::Served(true))
            }
        };
    }
    if !is_write_permission || CowSupplyAdmission::of_zone(zone).is_none() {
        return Ok(ArmExcludedOutcome::Served(false));
    }
    let Ok(live_source) = entry.live_notifications() else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    let incarnation = live_source.identity().incarnation;
    drop(live_source);
    // SAFETY: `incarnation` was authenticated from `zone.space_entry(mm_nz)`'s
    // live admitted notification source on this stopped carrier lane.
    let handle = unsafe { El1MmHandle::from_admitted_owner(carrier, mm, incarnation) };
    if !stock.is_live_registered_root_execution(handle, execution) {
        return Ok(ArmExcludedOutcome::Served(false));
    }
    let fault_page = far & !4095;
    let crossing = SoftCrossingStage2::new(stage2);
    let Some(split_tables) = arm_cow_fault_split(&crossing, root, fault_page) else {
        return Ok(ArmExcludedOutcome::Served(false));
    };
    if pool.ready(root_mm).any(|grant| grant.serves(split_tables)) {
        return Ok(ArmExcludedOutcome::Served(false));
    }
    let mut settlement =
        super::crossing::SoftExclusionSettlement::new(&crossing, None, stock, region, Some(zone));
    with_arm_mm_excluded_contending(
        region,
        zone,
        &crossing,
        stock.return_settlement(),
        handle,
        &carrick_kernel::el1_zone::complete_host_object_wake,
        &mut settlement,
        |excluded| {
            refill_soft_root_cow_under_exclusion(
                &crossing, stock, zone, pool, handle, root, fault_page, excluded,
            )
        },
    )
}

/// Settle one excluded MM's completed EL1 COW grants on soft A64: a live
/// native child through [`carrick_hal::fork_stock::ForkStock::settle_native_cow_grants`],
/// or the live root through `SoftForkStockState::root_cow`. Runs under the
/// leaf `SoftForkStock` lock without acquiring the stage-2 borrow (lock order:
/// `spaces/exclusion -> fork_stock`).
pub(crate) fn settle_soft_guest_cow_completions(
    stock: &SoftForkStock,
    pool: &carrick_el1_abi::CowGrantPool,
    excluded: &ExcludedEditor<'_>,
) -> Result<(), TrapError> {
    if !pool.any_completed() || pool.completions(excluded).next().is_none() {
        return Ok(());
    }
    let mm = carrick_el1_abi::ReservationMm::new(excluded.key()).ok_or_else(stale)?;
    let mut state = stock.lock();
    if let Some(root) = state.owner.child_root(mm) {
        let owner = state.owner.child_owner(mm).ok_or_else(stale)?;
        state
            .owner
            .settle_native_cow_grants(&mut NoTableLedger, owner, root, pool, excluded)?;
        return Ok(());
    }
    let super::SoftForkStockState {
        owner, root_cow, ..
    } = &mut *state;
    if let Some(grants) = root_cow.as_mut()
        && let Some(_) =
            owner.settle_excluded_root_cow_grants(&mut NoTableLedger, grants, pool, excluded)?
    {
        return Ok(());
    }
    Err(TrapError::Hypervisor(format!(
        "soft EL1 COW completions for MM {} with no live native child or root COW custody",
        excluded.key()
    )))
}

/// Settle any outstanding completions for `excluded` (so linked split tables
/// move into root/child table custody rather than dangling in pending splits),
/// then release unused READY COW grants for `excluded`, cancelling any
/// reserved split tables carried by unused root grants back into the shared
/// fork stock.
pub(crate) fn release_soft_guest_cow_pool(
    stock: &SoftForkStock,
    pool: &carrick_el1_abi::CowGrantPool,
    excluded: &ExcludedEditor<'_>,
) {
    let _ = settle_soft_guest_cow_completions(stock, pool, excluded);
    stock
        .lock()
        .owner
        .release_excluded_cow_pool(&mut NoTableLedger, pool, excluded);
}

#[cfg(test)]
mod tests;
