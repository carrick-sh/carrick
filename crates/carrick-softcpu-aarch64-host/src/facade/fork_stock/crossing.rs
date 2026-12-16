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
    CowSupplyDecision, ForkStockReply, StoppedForkCrossing, classify_native_cow_supply,
    reclaim_fork_stock, retain_custody_rows, serve_child_descriptor_settlement,
    serve_child_reclaim, serve_child_retire, serve_root_fork_seed, serve_wait_channel_wake,
};
use carrick_aarch64::owner_fork::{ForkPhysicalCustody, NativeChildPhysical};
use carrick_aarch64::stopped_abi::{RetainedAbiRegion, stopped_records};
use carrick_el1_abi::{
    AARCH64_KERNEL_CONTROL_SIZE, EL1_REGION_BASE, EL1_REGION_SIZE, EntryMmKey,
    ForkCapacityResource, ForkStockRefusal, GRANT_OP_CHILD_RECLAIM, GRANT_OP_CHILD_RETIRE,
    GRANT_OP_COW_SUPPLY, GRANT_OP_ROOT_FORK_SEED, GRANT_OP_WAIT_CHANNEL_WAKE,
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

/// Serve one fork/child lifecycle metadata-grant crossing on soft A64:
/// op 14 (`GRANT_OP_ROOT_FORK_SEED`), op 5 (`GRANT_OP_CHILD_RETIRE`),
/// op 6 (`GRANT_OP_COW_SUPPLY`), op 7 (`GRANT_OP_WAIT_CHANNEL_WAKE`), or
/// op 10 (`GRANT_OP_CHILD_RECLAIM`), through the shared ARM crossing handlers
/// in `carrick_aarch64::fork_crossing`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_soft_fork_lifecycle_grant(
    stage2: &mut SoftStage2,
    aperture: &SoftAperture,
    stock: &SoftForkStock,
    cpu: CpuId,
    op: u64,
    args: [u64; 3],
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
    match op {
        GRANT_OP_ROOT_FORK_SEED => Ok(serve_root_fork_seed(
            region,
            cpu,
            KernelVa::new(args[0]),
            args[1],
            ttbr0,
            |address, size, align| aperture.pin_range(address, size, align).ok(),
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
        GRANT_OP_COW_SUPPLY => {
            let decision = {
                let state = stock.lock();
                classify_native_cow_supply(&state.owner, region, cpu, ttbr0, args[0], args[1])
            };
            match decision {
                CowSupplyDecision::NativeChild => Ok([METADATA_GRANT_ERR_NATIVE_SERVICE, 0, 0, 0]),
                CowSupplyDecision::Root { execution, window } => {
                    if super::fault_supply::serve_soft_root_cow_op6(
                        stage2,
                        stock,
                        region,
                        cpu,
                        execution.context.root,
                        window,
                    )? {
                        Ok([carrick_el1_abi::METADATA_GRANT_SUCCESS, 0, 0, 0])
                    } else {
                        Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0])
                    }
                }
                CowSupplyDecision::Denied => Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]),
            }
        }
        GRANT_OP_CHILD_RETIRE => {
            let crossing_stage2 = SoftCrossingStage2::new(stage2);
            serve_child_retire(
                region,
                &crossing_stage2,
                stock.return_settlement(),
                cpu,
                args,
                ttbr0,
                &carrick_kernel::el1_zone::complete_host_object_wake,
                |region, execution, excluded| {
                    if let Some(pool) = region.cow_grant_pool() {
                        stock.lock().owner.settle_native_cow_grants_for_execution(
                            &mut NoTableLedger,
                            execution,
                            pool,
                            excluded,
                        )?;
                        pool.release_mm(excluded);
                    }
                    Ok(())
                },
                |_, _, _| true,
                |execution, retire| stock.lock().owner.retire_child(execution, retire),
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
                    args,
                    ttbr0,
                    &mut &crossing_stage2,
                )
            } {
                Ok(reply) => Ok(reply),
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
            args,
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
        let inventory = state.inventory();
        // SAFETY: the crossing's stage 2 retains the stock's lifecycle extent
        // and table arenas read-write until the carrier drops (the boot
        // install), and this crossing holds the stock's lock.
        let stage2 = &self.stage2;
        let reclaimed = unsafe {
            reclaim_fork_stock(
                &mut state.owner,
                &mut NoTableLedger,
                stage2,
                self.aperture,
                inventory.as_deref(),
                region,
                zone,
                active.into(),
                &mut &*stage2,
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
            region,
            execution,
            settlement,
            |address, len, align| aperture.pin_range(address, len, align).ok(),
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
