//! The soft carrier's fork-stock crossing, op 3 (#4102 L6a-2 PR 3).
//!
//! The order, the authentication and the settlement's release are the
//! shared protocol's ([`serve_fork_stock_crossing`]);
//! the stopped CPU's records are the AArch64 half every ARM carrier shares
//! ([`StoppedForkCrossing`]); the loan, reserve and settle custody steps are
//! the neutral `serve_loan`, `serve_reserve` and `serve_settle` HVF also
//! drives, and the parent's custody rows go through the one AArch64 row
//! funnel ([`retain_custody_rows`]). Soft supplies only its mechanics:
//!
//! - the stage 2 the crossing borrows ([`SoftCrossingStage2`]) is the frame
//!   venue, the pin source and the custody sink, one use at a time;
//! - a control window is one 2 MiB stage-2 window in the soft alias range,
//!   mapped when the stock has none (HVF leases global-frame IPA);
//! - soft keeps no separate table ledger ([`NoTableLedger`]).
//!
//! Every op-3 route is served on soft through the shared protocol and
//! AArch64 crossing helpers: loan (including quarantine reclaim via
//! [`carrick_aarch64::fork_crossing::reclaim_fork_stock`]), reserve,
//! commit/abort (including parent `PendingEdit` release via
//! [`StoppedForkCrossing::publish_settled`]), descriptor settlement (via
//! [`carrick_aarch64::fork_crossing::serve_child_descriptor_settlement`]),
//! and vfork lifecycle lend/return.

use std::num::NonZeroU64;
use std::sync::{Arc, MutexGuard};

use carrick_aarch64::fork_crossing::{
    ArmExclusionSettlementVenue, ChildRetireOutcome, CowSupplyDecision, DynamicRingRead,
    DynamicRingWrite, ExcludedEditor, ExecPredecessorRelease, ExecSettleOutcome, ForkStockReply,
    NativeRootCowAuthenticator, RetainedRingRead, RetainedRingWrite, RingReadRecord,
    RingWriteRecord, StoppedForkCrossing, classify_native_cow_supply, drain_arm_exec_predecessors,
    reclaim_fork_stock, retain_custody_rows, retain_ring_read, retain_ring_write,
    serve_child_descriptor_settlement, serve_child_reclaim, serve_child_retire, serve_exec_adopt,
    serve_exec_cancel, serve_exec_settle, serve_return_settlement, serve_root_fork_seed,
    serve_wait_channel_wake, settle_arm_exec_predecessor,
};
use carrick_aarch64::owner_fork::{ForkPhysicalCustody, NativeChildPhysical};
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, StoppedAbiCrossing, stopped_records};
use carrick_el1_abi::{
    AARCH64_KERNEL_CONTROL_SIZE, EL1_REGION_BASE, EL1_REGION_SIZE, EntryMmKey,
    ForkCapacityResource, ForkStockRefusal, GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE,
    GRANT_OP_COW_SUPPLY, GRANT_OP_EXEC_ADOPT, GRANT_OP_EXEC_CANCEL, GRANT_OP_EXEC_SETTLE,
    GRANT_OP_RETURN_SETTLE, GRANT_OP_ROOT_FORK_SEED, GRANT_OP_WAIT_CHANNEL_WAKE,
    METADATA_GRANT_ERR_DENIED, METADATA_GRANT_ERR_INVALID, METADATA_GRANT_ERR_NATIVE_SERVICE,
    ReservationMm, VforkBorrower, VforkLifecycleKind,
};
use carrick_guest_arch::{CpuId, KernelVa};
use carrick_hal::fork_stock::crossing::{
    ForkStockCrossing, ForkStockRoute, SettlementKind, VforkLifecycleAnswer, VforkLifecycleStock,
    answer_vfork_lifecycle, serve_fork_stock_crossing, serve_loan, serve_reserve, serve_settle,
    serve_vfork_lend, serve_vfork_return,
};
use carrick_hal::fork_stock::{
    ForkStockServiceError, GrantExecution, LentLifecycleGrant, NoTableLedger,
};
use carrick_hal::{MemPerms, TrapError};

use super::{SoftForkStock, SoftForkStockState, SoftTableArena};
use crate::facade::owner_fork::{
    SOFT_OWNER_FORK_SEAL, SoftCrossingStage2, SoftOwnerForkBackend, SoftOwnerForkBrand,
};
use crate::facade::{
    SOFT_ALIAS_GPA_BASE, SOFT_ALIAS_GPA_LIMIT, SoftAperture, SoftStage2, soft_carrier_broken,
};

/// Serve one op-3 crossing of the stopped soft vCPU `cpu`, whose record is
/// at kernel `address` on its EL1 stack, under the stage-2 borrow the run
/// loop holds. The answer is the X0 word.
pub(crate) fn service_soft_fork_stock(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    cpu: CpuId,
    address: KernelVa,
    requested_cpu: u64,
    ttbr0: u64,
) -> Result<u64, TrapError> {
    let len = usize::try_from(EL1_REGION_SIZE)
        .map_err(|_| TrapError::Hypervisor("EL1 region exceeds usize".into()))?;
    let Some(base) = stage2.host_ptr(EL1_REGION_BASE, len) else {
        return Ok(ForkStockReply::INVALID.word());
    };
    // SAFETY: the borrowed stage 2 retains the initialized EL1 region for
    // the whole crossing, and its only vCPU is stopped at this crossing.
    let Some(region) = (unsafe { RetainedAbiRegion::new(base, len) }) else {
        return Ok(ForkStockReply::INVALID.word());
    };
    let mut crossing = SoftForkStockCrossing {
        stage2: SoftCrossingStage2::new(stage2),
        aperture,
        stock,
        region,
        // SAFETY: this crossing stopped `cpu` synchronously and serves it to
        // completion before the CPU resumes; `region` retains its EL1
        // region, and nothing else reads the wire record at `address`
        // while the crossing serves it.
        stopped: unsafe { StoppedForkCrossing::new(region, cpu, address, requested_cpu, ttbr0) },
    };
    serve_fork_stock_crossing(&mut crossing).map(ForkStockReply::word)
}

/// Retain a sealed read-only ring record `T` at `address`, whether it lives in
/// the fixed EL1 bootstrap metadata region or a dynamically granted extent in
/// `aperture`.
fn retain_soft_ring_read<'a, T: RingReadRecord>(
    region: RetainedAbiRegion<'a>,
    aperture: &'a SoftAperture,
    address: KernelVa,
) -> Option<RetainedRingRead<'a, T, crate::facade::SoftMetadataPin>> {
    retain_ring_read::<T, _>(region, address, |addr, size, align| {
        let (ptr, pin) = aperture.pin_range(addr, size, align).ok()?;
        // SAFETY: `aperture.pin_range` verified bounds, alignment, and pins the
        // soft metadata extent for the lifetime of `pin`.
        Some(unsafe { DynamicRingRead::new(ptr, size, pin) })
    })
}

/// Retain a sealed exclusively-writable ring record `T` at `address` for this
/// synchronously stopped CPU crossing.
///
/// # Safety
/// Caller guarantees exclusive mutable access to the target record for `'a`.
unsafe fn retain_soft_ring_write<'a, T: RingWriteRecord>(
    region: RetainedAbiRegion<'a>,
    aperture: &'a SoftAperture,
    address: KernelVa,
) -> Option<RetainedRingWrite<'a, T, crate::facade::SoftMetadataPin>> {
    // SAFETY: caller guarantees exclusive access across this stopped crossing.
    unsafe {
        retain_ring_write::<T, _>(region, address, |addr, size, align| {
            let (ptr, pin) = aperture.pin_range(addr, size, align).ok()?;
            Some(DynamicRingWrite::new(ptr, size, pin))
        })
    }
}

/// Settle one retained native-exec predecessor MM on soft A64 while holding
/// `SoftForkStockState`'s lock.
fn settle_soft_exec_predecessor_locked(
    stage2: &SoftCrossingStage2<'_>,
    aperture: &SoftAperture,
    state: &mut SoftForkStockState,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
) -> ExecPredecessorRelease<carrick_hal::asid::AsidGeneration> {
    let Some(inventory) = state.inventory() else {
        return ExecPredecessorRelease::Refused(permitted);
    };
    // SAFETY: all stock table arenas belong to `stage2`'s carrier.
    let settled = unsafe {
        settle_arm_exec_predecessor(
            &mut state.owner,
            &mut NoTableLedger,
            stage2,
            &mut &*stage2,
            aperture,
            &*inventory,
            region,
            zone,
            permitted,
        )
    };
    match settled {
        Ok(outcome) => outcome,
        Err((_permitted, ForkStockServiceError::BrokenRelease(broken))) => {
            soft_carrier_broken(format_args!(
                "soft exec predecessor settlement found a broken invariant at {}",
                broken.site()
            ))
        }
        Err((permitted, _)) => ExecPredecessorRelease::Refused(permitted),
    }
}

/// Settle one retained native-exec predecessor MM on soft A64 after its
/// address space was unpublished and absent from every scheduler slot.
fn settle_soft_exec_predecessor(
    stage2: &SoftCrossingStage2<'_>,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    permitted: carrick_hal::fork_stock::PermittedExecPredecessor<carrick_hal::asid::AsidGeneration>,
) -> ExecPredecessorRelease<carrick_hal::asid::AsidGeneration> {
    let mut state = stock.lock();
    settle_soft_exec_predecessor_locked(stage2, aperture, &mut state, region, zone, permitted)
}

/// Drain every release-permitted exec predecessor on soft A64 while holding
/// `SoftForkStockState`'s lock (`state -> exec_predecessors` leaf lock order).
fn drain_soft_exec_predecessors_locked(
    stage2: &SoftCrossingStage2<'_>,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    state: &mut SoftForkStockState,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
) -> (usize, usize) {
    let permitted = stock.take_permitted_exec_predecessors();
    if permitted.is_empty() {
        return (0, 0);
    }
    drain_arm_exec_predecessors(
        permitted,
        |receipt| {
            settle_soft_exec_predecessor_locked(stage2, aperture, state, region, zone, receipt)
        },
        |receipt| stock.defer_exec_predecessor(receipt),
    )
}

/// Drain every release-permitted exec predecessor on soft A64.
fn drain_soft_exec_predecessors(
    stage2: &SoftCrossingStage2<'_>,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
) -> (usize, usize) {
    let permitted = stock.take_permitted_exec_predecessors();
    if permitted.is_empty() {
        return (0, 0);
    }
    drain_arm_exec_predecessors(
        permitted,
        |receipt| settle_soft_exec_predecessor(stage2, aperture, stock, region, zone, receipt),
        |receipt| stock.defer_exec_predecessor(receipt),
    )
}

/// Drain permitted exec predecessors and reclaim quarantined children on soft
/// A64 under an already-held `SoftForkStockState` lock (mirroring HVF's
/// `reclaim_fork_stock`, #4170 P0-2).
///
/// # Safety
/// `stage2` must retain the stock's lifecycle extent and table arenas RW.
unsafe fn reclaim_soft_fork_stock_locked(
    stage2: &SoftCrossingStage2<'_>,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    state: &mut SoftForkStockState,
    region: RetainedAbiRegion<'_>,
    zone: &carrick_el1_abi::ZoneTables,
    active: carrick_hal::fork_stock::ReclaimExecution,
) -> Result<usize, ForkStockServiceError> {
    let (predecessors_released, _) =
        drain_soft_exec_predecessors_locked(stage2, aperture, stock, state, region, zone);
    if !state.owner.has_quarantine() {
        return Ok(predecessors_released);
    }
    let inventory = state.inventory();
    // SAFETY: caller upholds `stage2` arena retention under `state`'s lock.
    let reclaimed = unsafe {
        reclaim_fork_stock(
            &mut state.owner,
            &mut NoTableLedger,
            stage2,
            aperture,
            inventory.as_deref(),
            region,
            zone,
            active,
            &mut &*stage2,
        )
    };
    let (more_predecessors, _) =
        drain_soft_exec_predecessors_locked(stage2, aperture, stock, state, region, zone);
    reclaimed.map(|count| count + predecessors_released + more_predecessors)
}

/// Soft A64 carrier settlement owner for shared ARM MM editor exclusion
/// (`with_arm_mm_excluded_contending`, `serve_child_retire`, and
/// `serve_return_settlement`), mirroring `HvfExclusionSettlement`.
pub(super) struct SoftExclusionSettlement<'a> {
    crossing: &'a SoftCrossingStage2<'a>,
    aperture: Option<&'a SoftAperture>,
    stock: &'a SoftForkStock,
    region: RetainedAbiRegion<'a>,
    zone: Option<&'a carrick_el1_abi::ZoneTables>,
}

impl<'a> SoftExclusionSettlement<'a> {
    pub(super) fn new(
        crossing: &'a SoftCrossingStage2<'a>,
        aperture: Option<&'a SoftAperture>,
        stock: &'a SoftForkStock,
        region: RetainedAbiRegion<'a>,
        zone: Option<&'a carrick_el1_abi::ZoneTables>,
    ) -> Self {
        Self {
            crossing,
            aperture,
            stock,
            region,
            zone,
        }
    }
}

// SAFETY: delegates all three exclusion settlement hooks directly to soft
// A64's real COW completion settlement, quarantine reclaim, and `ForkStock`
// child/loan ownership tables.
unsafe impl ArmExclusionSettlementVenue for SoftExclusionSettlement<'_> {
    fn settle_cow_completions(&mut self, excluded: &ExcludedEditor<'_>) -> Result<(), TrapError> {
        let Some(pool) = self.region.cow_grant_pool() else {
            return Ok(());
        };
        super::fault_supply::settle_soft_guest_cow_completions(self.stock, pool, excluded)
    }

    fn reclaim_retired_holders(&mut self, excluded: &ExcludedEditor<'_>) -> Result<(), TrapError> {
        let (Some(aperture), Some(zone), Some(active)) =
            (self.aperture, self.zone, ReservationMm::new(excluded.key()))
        else {
            return Ok(());
        };
        let mut state = self.stock.lock();
        // SAFETY: `self.crossing` retains the stock's arenas RW.
        unsafe {
            reclaim_soft_fork_stock_locked(
                self.crossing,
                aperture,
                self.stock,
                &mut state,
                self.region,
                zone,
                active.into(),
            )
        }
        .map(|_| ())
        .map_err(|error| {
            TrapError::Hypervisor(format!("soft settlement quarantine reclaim: {error:?}"))
        })
    }

    fn child_root_and_loan(
        &mut self,
        mm: ReservationMm,
    ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
        let state = self.stock.lock();
        let root = state
            .owner
            .child_root(mm)
            .filter(|_| !state.owner.is_quarantined(mm))?;
        Some((root, state.owner.loan_names(mm)))
    }
}

/// Serve one op-5 (`GRANT_OP_CHILD_RETIRE`) attempt on soft A64 through the
/// shared [`serve_child_retire`] state machine: zero host-side polling,
/// quarantining with deferred pool release on `EditorBusy` / `LoanPending`
/// (`ChildRetireOutcome::QuarantinedDeferredPoolRelease`, `[SUCCESS, 0, 0, 0]`)
/// and deferring `NotNow` exec predecessors in `ExecPredecessorCustody`
/// (#4145 P0-4/P0-5, #4170 P0-1/P0-2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_soft_child_retire(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    cpu: CpuId,
    args3: [u64; 3],
    ttbr0: u64,
) -> Result<ChildRetireOutcome, TrapError> {
    let crossing_stage2 = SoftCrossingStage2::new(stage2);
    let zone = stopped_records(region, cpu).map(|(_, zone)| zone);
    let mut settlement =
        SoftExclusionSettlement::new(&crossing_stage2, Some(aperture), stock, region, zone);
    // SAFETY: `cpu` is synchronously stopped at its op-5 crossing and
    // exclusively owns its stack-resident `NativeChildRetire` record.
    let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
    serve_child_retire(
        &mut crossing,
        &crossing_stage2,
        stock.return_settlement(),
        args3,
        ttbr0,
        &carrick_kernel::el1_zone::complete_host_object_wake,
        |execution, retire| {
            stock
                .lock()
                .owner
                .authenticate_child_retire(execution, retire)
        },
        &mut settlement,
        |region, _committed, excluded| {
            if let Some(pool) = region.cow_grant_pool() {
                pool.release_mm(excluded);
            }
        },
        |region, zone, committed| {
            let adopted = stock.permit_exec_predecessor_for_retiring_child(committed);
            if let Some(permitted) = adopted {
                carrick_aarch64::fork_crossing::settle_or_defer_arm_exec_predecessor(
                    permitted,
                    |permitted| {
                        settle_soft_exec_predecessor(
                            &crossing_stage2,
                            aperture,
                            stock,
                            region,
                            zone,
                            permitted,
                        )
                    },
                    |permitted| stock.defer_exec_predecessor(permitted),
                );
            }
        },
        |committed| {
            stock.abandon_exec_settling(committed.owner());
        },
        |auth| stock.lock().owner.commit_authenticated_child_retire(auth),
    )
}

/// Serve one op-12 (`GRANT_OP_EXEC_SETTLE`) attempt on soft A64 through the
/// shared [`serve_exec_settle`] state machine and `ExecPredecessorCustody`,
/// committing `NativeExecOwner::settle` once and parking `NotNow` predecessors
/// in `release_permitted` (`ExecSettleOutcome::Deferred`, `[SUCCESS, 1, 0, 0]`,
/// never `DENIED`, #4170 P0-2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_soft_exec_settle(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    region: RetainedAbiRegion<'_>,
    cpu: CpuId,
    args: [u64; 4],
    ttbr0: u64,
) -> Result<ExecSettleOutcome, TrapError> {
    let crossing_stage2 = SoftCrossingStage2::new(stage2);
    serve_exec_settle(
        region,
        cpu,
        args[0],
        args[1],
        args[2],
        args[3],
        ttbr0,
        |predecessor, successor| stock.has_pending_exec(predecessor, successor),
        |predecessor, successor, effects| {
            stock.route_exec_settlement(predecessor, successor, effects)
        },
        |zone, execution, settled, effects| {
            let commit = match stock.settle_borrowed_exec(settled) {
                Ok(commit) => commit,
                Err(settled) => return Ok(Err(settled)),
            };
            let mut state = stock.lock();
            let Ok(settlement) = state.owner.settle_borrowed_exec(commit, effects) else {
                return Ok(Ok(false));
            };
            settlement.finish_drain(|| {
                let active = ReservationMm::new(execution.binding.mm.raw()).ok_or_else(|| {
                    TrapError::Hypervisor("soft borrowed exec settlement without active mm".into())
                })?;
                // SAFETY: `crossing_stage2` retains the stock's arenas RW.
                unsafe {
                    reclaim_soft_fork_stock_locked(
                        &crossing_stage2,
                        aperture,
                        stock,
                        &mut state,
                        region,
                        zone,
                        active.into(),
                    )
                }
                .map(|_| ())
                .map_err(|error| {
                    TrapError::Hypervisor(format!("soft borrowed exec quarantine drain: {error:?}"))
                })
            })?;
            Ok(Ok(true))
        },
        |settled| stock.permit_exec_predecessor(settled),
        |zone, permitted| {
            let outcome = settle_soft_exec_predecessor(
                &crossing_stage2,
                aperture,
                stock,
                region,
                zone,
                permitted,
            );
            drain_soft_exec_predecessors(&crossing_stage2, aperture, stock, region, zone);
            outcome
        },
        |permitted| stock.defer_exec_predecessor(permitted),
    )
}

/// Serve one fork/child/exec lifecycle metadata-grant crossing on soft A64:
/// op 14 (`GRANT_OP_ROOT_FORK_SEED`), op 5 (`GRANT_OP_CHILD_RETIRE`),
/// op 6 (`GRANT_OP_COW_SUPPLY`), op 7 (`GRANT_OP_WAIT_CHANNEL_WAKE`),
/// op 10 (`GRANT_OP_CHILD_RECLAIM`), op 11 (`GRANT_OP_EXEC_ADOPT`),
/// op 12 (`GRANT_OP_EXEC_SETTLE`), or op 13 (`GRANT_OP_EXEC_CANCEL`),
/// through the shared ARM crossing handlers in `carrick_aarch64::fork_crossing`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_soft_fork_lifecycle_grant(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    cpu: CpuId,
    op: u64,
    args: [u64; 4],
    ttbr0: u64,
    wake_channel: impl FnOnce(EntryMmKey, NonZeroU64) -> Option<u32>,
) -> Result<[u64; 4], TrapError> {
    let len = usize::try_from(EL1_REGION_SIZE)
        .map_err(|_| TrapError::Hypervisor("EL1 region exceeds usize".into()))?;
    let Some(base) = stage2.host_ptr(EL1_REGION_BASE, len) else {
        return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    // SAFETY: the borrowed stage 2 retains the initialized EL1 region for
    // the whole crossing, and its vCPU is stopped at this crossing.
    let Some(region) = (unsafe { RetainedAbiRegion::new(base, len) }) else {
        return Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]);
    };
    let args3 = [args[0], args[1], args[2]];
    match op {
        GRANT_OP_ROOT_FORK_SEED => Ok(serve_root_fork_seed(
            region,
            cpu,
            KernelVa::new(args[0]),
            args[1],
            ttbr0,
            |address| {
                // SAFETY: `cpu` is synchronously stopped at its op-14 crossing
                // and exclusively owns its `RootForkSeed` wire record.
                unsafe {
                    retain_soft_ring_write::<carrick_el1_abi::service::RootForkSeed>(
                        region, aperture, address,
                    )
                }
            },
            |capability, record| stock.serve_root_fork_seed(capability, record),
            |execution, executable| {
                let mut state = stock.lock();
                state.root_executables.take(execution);
                if let Some(executable) = executable {
                    if let Some(admitted) = state.owner.pending_admitted_physical_mut(execution) {
                        admitted.sources_mut().bind_executable(executable);
                    } else {
                        state.root_executables.seed(execution, Some(executable));
                    }
                }
            },
        )),
        GRANT_OP_EXEC_ADOPT => {
            let carrier = stock.carrier();
            let stage2 = core::cell::RefCell::new(stage2);
            // SAFETY: `cpu` is synchronously stopped at its op-11 crossing and
            // exclusively owns its stack-resident `NativeExecAdoption` record.
            let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
            serve_exec_adopt(
                &mut crossing,
                KernelVa::new(args[0]),
                args[1],
                ttbr0,
                carrier,
                |manifest_address| {
                    retain_soft_ring_read::<carrick_el1_abi::service::ExecSuccessorManifest>(
                        region,
                        aperture,
                        manifest_address,
                    )
                },
                |receipt, manifest, execution| {
                    stock.validate_exec_preparation(receipt, manifest, execution)
                },
                |execution, successor_handle, predecessor_custody| {
                    stock.lock().owner.validate_exec_replacement(
                        execution,
                        successor_handle,
                        predecessor_custody,
                    )
                },
                |receipt, manifest, execution| {
                    stock.take_exec_preparation(receipt, manifest, execution)
                },
                |receipt| stock.abort_exec_adopted_refusal(receipt),
                |execution, successor_handle, root, asid, physical, predecessor_custody| {
                    let mut state = stock.lock();
                    state
                        .owner
                        .replace_execution_for_exec_with_tag(
                            execution,
                            successor_handle,
                            root,
                            asid,
                            physical,
                            predecessor_custody,
                        )
                        .map_err(|(_error, physical)| Box::new(physical))
                },
                |adoption, receipt| stock.adopt_exec_predecessor(adoption, receipt),
                |adoption, commit| stock.adopt_borrowed_exec(adoption, commit),
                |unadopted| unadopted.release_in(&mut stage2.borrow_mut()),
                |physical, _asid| {
                    super::exec_supply::release_soft_child_physical(
                        physical,
                        &mut stage2.borrow_mut(),
                    );
                },
            )
        }
        GRANT_OP_EXEC_CANCEL => {
            // SAFETY: `cpu` is synchronously stopped at its op-13 crossing and
            // exclusively owns its stack-resident `NativeExecCancellation` record.
            let mut crossing = unsafe { StoppedAbiCrossing::new(region, cpu) };
            Ok(serve_exec_cancel(
                &mut crossing,
                KernelVa::new(args[0]),
                args[1],
                ttbr0,
                |receipt, execution| stock.cancel_exec_preparation(receipt, execution),
                |cancelled| cancelled.release_in(stage2),
            ))
        }
        GRANT_OP_EXEC_SETTLE => {
            let outcome =
                service_soft_exec_settle(stage2, aperture, stock, region, cpu, args, ttbr0)?;
            Ok(outcome.wire_reply())
        }
        GRANT_OP_COW_SUPPLY => {
            struct SoftRootCowAuthenticator<'a>(
                &'a std::collections::BTreeMap<u64, carrick_guest_arch::ContextGeneration>,
            );
            // SAFETY: positively authenticates both `ForkStock::is_live_registered_root`
            // and the root's registered `ContextGeneration` (`CurrentTask.root_generation()`).
            unsafe impl NativeRootCowAuthenticator for SoftRootCowAuthenticator<'_> {
                type Proof = ();
                fn authenticate_root<T: carrick_hal::fork_stock::ChildAddressTags, C>(
                    &mut self,
                    stock: &carrick_hal::fork_stock::ForkStock<T, C>,
                    execution: GrantExecution,
                    handle: carrick_el1_abi::El1MmHandle,
                ) -> Option<()> {
                    (stock.is_live_registered_root(handle, execution.context.root)
                        && self.0.get(&handle.mm().raw()) == Some(&execution.context.generation))
                    .then_some(())
                }
            }
            let decision = {
                let state = stock.lock();
                let mut auth = SoftRootCowAuthenticator(&state.root_context_generations);
                classify_native_cow_supply(
                    &state.owner,
                    region,
                    cpu,
                    ttbr0,
                    args[0],
                    args[1],
                    &mut auth,
                )
            };
            match decision {
                CowSupplyDecision::NativeChild => Ok([METADATA_GRANT_ERR_NATIVE_SERVICE, 0, 0, 0]),
                CowSupplyDecision::Root(authenticated) => {
                    match super::fault_supply::serve_soft_root_cow_op6(
                        stage2,
                        stock,
                        region,
                        cpu,
                        authenticated,
                    )? {
                        carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(true) => {
                            Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
                        }
                        carrick_aarch64::fork_crossing::ArmExcludedOutcome::Wait(_wait) => {
                            // Root MM editor is held ("not now"): leave the portal
                            // COW selection intact and defer through EL1's native
                            // service path, which enrols on the holder's release.
                            Ok([METADATA_GRANT_ERR_NATIVE_SERVICE, 0, 0, 0])
                        }
                        carrick_aarch64::fork_crossing::ArmExcludedOutcome::Served(false) => {
                            Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0])
                        }
                    }
                }
                CowSupplyDecision::Denied => Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]),
            }
        }
        GRANT_OP_CHILD_RETIRE => {
            let outcome =
                service_soft_child_retire(stage2, aperture, stock, region, cpu, args3, ttbr0)?;
            Ok(outcome.wire_reply())
        }
        GRANT_OP_RETURN_SETTLE => {
            let crossing_stage2 = SoftCrossingStage2::new(stage2);
            let Some((_, zone)) = stopped_records(region, cpu) else {
                return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
            };
            let mut settlement = SoftExclusionSettlement::new(
                &crossing_stage2,
                Some(aperture),
                stock,
                region,
                Some(zone),
            );
            serve_return_settlement(
                region,
                &crossing_stage2,
                stock.return_settlement(),
                cpu,
                args3,
                ttbr0,
                &carrick_kernel::el1_zone::complete_host_object_wake,
                |_binding, mm, root| {
                    let state = stock.lock();
                    state.owner.child_root(mm) == Some(root) && !state.owner.is_quarantined(mm)
                },
                &mut settlement,
            )
        }
        GRANT_OP_CHILD_RECLAIM => {
            let crossing_stage2 = SoftCrossingStage2::new(stage2);
            let mut state = stock.lock();
            let inventory = state.inventory();
            // SAFETY: the borrowed stage 2 retains the stock's lifecycle
            // extent and table arenas read-write until carrier drop, and
            // this crossing holds the stock's lock.
            match unsafe {
                serve_child_reclaim(
                    &mut state.owner,
                    &mut NoTableLedger,
                    &crossing_stage2,
                    aperture,
                    inventory.as_deref(),
                    region,
                    cpu,
                    args3,
                    ttbr0,
                    &mut &crossing_stage2,
                )
            } {
                Ok(mut reply) => {
                    if reply[0] == carrick_el1_abi::METADATA_GRANT_SUCCESS
                        && let Some((_, zone)) = stopped_records(region, cpu)
                    {
                        let (predecessors_released, _) = drain_soft_exec_predecessors_locked(
                            &crossing_stage2,
                            aperture,
                            stock,
                            &mut state,
                            region,
                            zone,
                        );
                        reply[1] = reply[1].saturating_add(predecessors_released as u64);
                    }
                    Ok(reply)
                }
                Err(ForkStockServiceError::BrokenRelease(broken)) => {
                    soft_carrier_broken(format_args!(
                        "soft child reclaim found a broken invariant at {}",
                        broken.site()
                    ))
                }
                Err(_) => Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]),
            }
        }
        GRANT_OP_WAIT_CHANNEL_WAKE => Ok(serve_wait_channel_wake(
            region,
            cpu,
            args3,
            ttbr0,
            wake_channel,
        )),
        _ => Ok([METADATA_GRANT_ERR_INVALID, 0, 0, 0]),
    }
}

struct SoftForkStockCrossing<'c, 's> {
    stage2: SoftCrossingStage2<'s>,
    aperture: &'c SoftAperture,
    stock: &'c SoftForkStock,
    /// The stopped CPU's retained EL1 region, for the custody rows a reserve
    /// reads beside its wire record (never the record itself).
    region: RetainedAbiRegion<'c>,
    stopped: StoppedForkCrossing<'c>,
}

impl SoftForkStock {
    /// Give the stock a control window when it has none: one 2 MiB stage-2
    /// window, aligned to its size, at the lowest free address of the soft
    /// alias range, read-write-execute as HVF maps its control windows. The
    /// window lives until the carrier's stage 2 drops, as the table arenas
    /// do. A refusal maps nothing.
    fn ensure_control_capacity(
        state: &mut SoftForkStockState,
        stage2: &mut SoftStage2,
    ) -> Result<(), TrapError> {
        if !state.owner.needs_control_capacity() {
            return Ok(());
        }
        let Some(backing) = state.backing.as_mut() else {
            return Err(TrapError::Hypervisor(
                "soft fork stock not installed".into(),
            ));
        };
        let len = AARCH64_KERNEL_CONTROL_SIZE;
        let mut cursor = SOFT_ALIAS_GPA_BASE.next_multiple_of(len);
        let base = loop {
            let found = stage2
                .allocate_free_gpa(cursor, SOFT_ALIAS_GPA_LIMIT, len)
                .ok_or_else(|| TrapError::Hypervisor("soft fork control window: no room".into()))?;
            if found.is_multiple_of(len) {
                break found;
            }
            cursor = found.next_multiple_of(len);
        };
        let rwx = MemPerms {
            read: true,
            write: true,
            exec: true,
        };
        stage2.map_owned_anonymous(base, len, rwx, true)?;
        if let Err(error) = state.owner.provide_arm_control_capacity(base) {
            stage2.unmap_stage2(base, len)?;
            return Err(TrapError::Hypervisor(format!(
                "soft fork control install: {error:?}"
            )));
        }
        let arena =
            carrick_guest_arch::RootGpa::page_aligned(carrick_guest_arch::FrameGpa::new(base))
                .ok_or_else(|| {
                    TrapError::Hypervisor("soft fork control window alignment".into())
                })?;
        backing.retain_arena(SoftTableArena { _arena: arena });
        Ok(())
    }
}

impl ForkStockCrossing for SoftForkStockCrossing<'_, '_> {
    type Error = TrapError;
    type Served = ForkStockReply;

    fn execution(&mut self) -> Result<Option<GrantExecution>, TrapError> {
        Ok(self.stopped.execution())
    }

    fn tag(&mut self) -> Result<Option<u64>, TrapError> {
        Ok(self.stopped.tag())
    }

    fn unrouted(&mut self, _: Option<u64>) -> Result<ForkStockReply, TrapError> {
        Ok(self.stopped.unrouted())
    }

    fn unauthenticated(&mut self, route: ForkStockRoute) -> Result<ForkStockReply, TrapError> {
        Ok(self.stopped.refuse_unauthenticated(route))
    }

    fn loan(&mut self, execution: GrantExecution) -> Result<ForkStockReply, TrapError> {
        let region = self.region;
        let cpu = self.stopped.cpu();
        let Some(exchange) = self.stopped.exchange() else {
            return Ok(ForkStockReply::INVALID);
        };
        let Some(active) = ReservationMm::new(execution.binding.mm.raw()) else {
            return Ok(ForkStockReply::DENIED);
        };
        let Some((_, zone)) = stopped_records(region, cpu) else {
            return Ok(ForkStockReply::DENIED);
        };
        let mut state = self.stock.lock();
        // SAFETY: the crossing's stage 2 retains the stock's lifecycle extent
        // and table arenas read-write until the carrier drops (the boot
        // install), and this crossing holds the stock's lock.
        let stage2 = &self.stage2;
        let reclaimed = unsafe {
            reclaim_soft_fork_stock_locked(
                stage2,
                self.aperture,
                self.stock,
                &mut state,
                region,
                zone,
                active.into(),
            )
        };
        match reclaimed {
            Ok(_) => {}
            Err(ForkStockServiceError::BrokenRelease(broken)) => soft_carrier_broken(format_args!(
                "soft fork quarantine release found a broken invariant at {}",
                broken.site()
            )),
            Err(_) => {
                exchange.refuse(ForkStockRefusal::Inventory);
                return Ok(ForkStockReply::DENIED);
            }
        }
        let controlled = Self::ensure_control(&mut state, &self.stage2);
        if controlled.is_err() {
            // Counted and named like every capacity refusal (#3012).
            let _ =
                state
                    .owner
                    .refuse_capacity(exchange, ForkCapacityResource::Control, execution.cpu);
            return Ok(ForkStockReply::DENIED);
        }
        // SAFETY: the crossing's stage 2 retains the stock's lifecycle extent
        // and table arenas read-write until the carrier drops (the boot
        // install), and this crossing holds the stock's lock.
        let accepted = unsafe {
            serve_loan(
                &mut state.owner,
                &mut NoTableLedger,
                &self.stage2,
                execution,
                exchange,
            )
        };
        Ok(ForkStockReply::answered(accepted))
    }

    fn descriptor(&mut self, execution: GrantExecution) -> Result<ForkStockReply, TrapError> {
        let region = self.region;
        let aperture = self.aperture;
        let stage2 = &self.stage2;
        let Some(settlement) = self.stopped.descriptor_settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        let mut state = self.stock.lock();
        let accepted = serve_child_descriptor_settlement(
            &mut state.owner,
            &mut NoTableLedger,
            execution,
            settlement,
            |reply_address| {
                retain_soft_ring_read::<carrick_el1_abi::PortalGrantSlot>(
                    region,
                    aperture,
                    reply_address,
                )
            },
            |backing| backing.release_unused_in(&mut stage2.stage2()),
        )?;
        Ok(ForkStockReply::answered(accepted))
    }

    fn reserve(&mut self, execution: GrantExecution) -> Result<ForkStockReply, TrapError> {
        let region = self.region;
        let Some(settlement) = self.stopped.settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        let stage2 = &self.stage2;
        let root_host_backing = self.stock.root_host_backing_retainer();
        let mut state = self.stock.lock();
        let parent_child_sources = state
            .owner
            .live_execution_custody(execution)
            .map(NativeChildPhysical::fork_sources);
        let parent_executable = parent_child_sources
            .as_ref()
            .and_then(|sources| sources.executable())
            .or_else(|| state.root_executables.of(execution).cloned());
        // SAFETY: as in `loan`.
        let accepted = unsafe {
            serve_reserve(
                &mut state.owner,
                stage2,
                execution,
                settlement,
                |request, address, count| {
                    let parent_sources: super::RootHostBackingRetainer = if let Some(inherited) =
                        parent_child_sources.clone()
                    {
                        Arc::new(move |handle, generation| {
                            inherited.retain(
                                carrick_el1_abi::HostBackingIdentity::new(handle, generation, 0),
                                || None,
                            )
                        })
                    } else if let Some(root_retainer) = root_host_backing.clone() {
                        root_retainer
                    } else {
                        Arc::new(|_, _| None)
                    };
                    let custody = ForkPhysicalCustody::<SoftOwnerForkBrand, _>::new(
                        &SOFT_OWNER_FORK_SEAL,
                        SoftOwnerForkBackend::new(stage2),
                        parent_sources,
                    );
                    let backend = custody.backend(&SOFT_OWNER_FORK_SEAL);
                    let rows = retain_custody_rows(
                        stage2,
                        region,
                        request,
                        address,
                        count,
                        &custody,
                        |row| row.release(&SOFT_OWNER_FORK_SEAL, &mut &*backend),
                    )?;
                    let mut physical = NativeChildPhysical::new(&SOFT_OWNER_FORK_SEAL, rows);
                    if let Some(executable) = parent_executable.clone() {
                        physical.sources_mut().bind_executable(executable);
                    }
                    Ok(physical)
                },
                &mut &*stage2,
            )
        };
        if accepted {
            state.root_executables.take(execution);
        }
        Ok(ForkStockReply::answered(accepted))
    }

    /// The record is served in place, so it must still name the routed
    /// settlement when the custody step reads it.
    fn settle(
        &mut self,
        execution: GrantExecution,
        kind: SettlementKind,
    ) -> Result<ForkStockReply, TrapError> {
        if self.stopped.tag().and_then(ForkStockRoute::decode) != Some(ForkStockRoute::Settle(kind))
        {
            return Ok(ForkStockReply::INVALID);
        }
        let Some(settlement) = self.stopped.settlement() else {
            return Ok(ForkStockReply::INVALID);
        };
        let stage2 = &self.stage2;
        let mut state = self.stock.lock();
        // SAFETY: as in `loan`.
        let accepted = unsafe {
            serve_settle(
                &mut state.owner,
                &mut NoTableLedger,
                stage2,
                execution,
                settlement,
                &mut &*stage2,
            )
        };
        if accepted {
            state.root_executables.take(execution);
        }
        Ok(ForkStockReply::answered(accepted))
    }

    fn vfork_lifecycle(
        &mut self,
        execution: GrantExecution,
        kind: VforkLifecycleKind,
    ) -> Result<ForkStockReply, TrapError> {
        let Some(record) = self.stopped.vfork_exchange() else {
            return Ok(ForkStockReply::INVALID);
        };
        let mut stock = SoftVforkStock {
            stage2: &self.stage2,
            state: self.stock.lock(),
        };
        Ok(ForkStockReply::answered(
            answer_vfork_lifecycle(&mut stock, execution, kind, record)
                == VforkLifecycleAnswer::Served,
        ))
    }

    /// The settled loan's `PendingEdit` release on the parent, through the
    /// shared ARM step, with soft's host object-wake venue (the one its
    /// native service supply delivers through).
    fn publish_settled(
        &mut self,
        execution: GrantExecution,
        _: &ForkStockReply,
    ) -> Result<(), TrapError> {
        self.stopped.publish_settled(
            execution,
            &carrick_kernel::el1_zone::complete_host_object_wake,
        );
        Ok(())
    }
}

/// Soft's stock steps for a borrowing vfork child's lifecycle-only loan
/// (#3799): a lend first gives the stock a control window if it has none;
/// the lend and the return are the neutral steps HVF drives.
struct SoftVforkStock<'c, 's> {
    stage2: &'c SoftCrossingStage2<'s>,
    state: MutexGuard<'c, SoftForkStockState>,
}

impl VforkLifecycleStock for SoftVforkStock<'_, '_> {
    fn lend(
        &mut self,
        execution: GrantExecution,
        borrower: VforkBorrower,
    ) -> Result<LentLifecycleGrant, ForkStockRefusal> {
        if SoftForkStock::ensure_control_capacity(&mut self.state, &mut self.stage2.stage2())
            .is_err()
        {
            return Err(ForkStockRefusal::Capacity(ForkCapacityResource::Control));
        }
        // SAFETY: as in the loan: the crossing's stage 2 retains the stock's
        // lifecycle extent, and this crossing holds the stock's lock.
        unsafe { serve_vfork_lend(&mut self.state.owner, self.stage2, execution, borrower) }
    }

    fn give_back(
        &mut self,
        raw: NonZeroU64,
        execution: GrantExecution,
        borrower: VforkBorrower,
    ) -> Result<(), ForkStockServiceError> {
        // SAFETY: as in `lend`.
        unsafe { serve_vfork_return(&mut self.state.owner, self.stage2, raw, execution, borrower) }
    }
}

impl SoftForkStockCrossing<'_, '_> {
    fn ensure_control(
        state: &mut SoftForkStockState,
        stage2: &SoftCrossingStage2<'_>,
    ) -> Result<(), TrapError> {
        SoftForkStock::ensure_control_capacity(state, &mut stage2.stage2())
    }
}

#[cfg(test)]
mod tests;
