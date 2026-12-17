//! Ring-owned owed-return settlement on HVF (#1369 slice 3, #4145 P0-8).
//!
//! All exclusion settlement (`settle_arm_exclusion`), `GRANT_OP_RETURN_SETTLE`
//! doorbell + bounded drain + claim-release epilogue (`serve_return_settlement`),
//! and space-release publication (`publish_arm_space_release`) live in the
//! shared AArch64 owner [`carrick_aarch64::fork_crossing`]. This module only
//! supplies HVF's carrier custody adapters (COW pool settlement, quarantine
//! reclaim, live-child root lookup, and host wake delivery).
use super::*;
use carrick_hal::return_settlement::PauseSettlement;

type Zone = carrick_sched_core::ZoneTables<carrick_el1_abi::Aarch64ParkedContext>;

fn live_child_root_and_loan(
    custody: &crate::trap::CarrierVmCustody,
    mm: carrick_el1_abi::ReservationMm,
) -> Option<(carrick_guest_arch::RootGpa, bool)> {
    let stock = custody.fork_stock.lock();
    let root = stock
        .owner
        .child_root(mm)
        .filter(|_| !stock.owner.is_quarantined(mm))?;
    Some((root, stock.owner.loan_names(mm)))
}

/// HVF carrier settlement owner for shared ARM MM editor exclusion
/// (`settle_arm_exclusion`, `with_arm_mm_excluded_contending`, and
/// `serve_return_settlement`).
pub(super) struct HvfExclusionSettlement<'a> {
    custody: &'a std::sync::Arc<crate::trap::CarrierVmCustody>,
    pool: Option<&'a carrick_el1_abi::CowGrantPool>,
    region_zone: Option<(RetainedAbiRegion<'a>, &'a Zone)>,
}

impl<'a> HvfExclusionSettlement<'a> {
    pub(super) fn new(
        custody: &'a std::sync::Arc<crate::trap::CarrierVmCustody>,
        pool: Option<&'a carrick_el1_abi::CowGrantPool>,
        region_zone: Option<(RetainedAbiRegion<'a>, &'a Zone)>,
    ) -> Self {
        Self {
            custody,
            pool,
            region_zone,
        }
    }
}

// SAFETY: delegates all three exclusion settlement hooks directly to HVF's
// real COW completion settlement, quarantine reclaim, and `ForkStock`
// child/loan ownership tables.
unsafe impl carrick_aarch64::fork_crossing::ArmExclusionSettlementVenue
    for HvfExclusionSettlement<'_>
{
    fn settle_cow_completions(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), TrapError> {
        self.pool.map_or(Ok(()), |pool| {
            crate::trap::settle_cow_completions(self.custody, pool, excluded)
        })
    }

    fn reclaim_retired_holders(
        &mut self,
        excluded: &carrick_sched_core::ExcludedEditor<'_>,
    ) -> Result<(), TrapError> {
        let Some(active) = carrick_el1_abi::ReservationMm::new(excluded.key()) else {
            return Ok(());
        };
        let Some((region, zone)) = self
            .region_zone
            .or_else(|| retained_abi_region(self.custody).zip(carrick_el1_abi::zone_tables()))
        else {
            return Ok(());
        };
        let mut stock = self.custody.fork_stock.lock();
        let mut ledger = crate::fork_stock::fork_table_accounting(self.custody);
        reclaim_fork_stock(
            self.custody,
            &mut stock,
            &mut ledger,
            region,
            zone,
            active.into(),
        )
        .map(|_| ())
        .map_err(|error| TrapError::Hypervisor(format!("settlement fork quarantine: {error:?}")))
    }

    fn child_root_and_loan(
        &mut self,
        mm: carrick_el1_abi::ReservationMm,
    ) -> Option<(carrick_guest_arch::RootGpa, bool)> {
        live_child_root_and_loan(self.custody, mm)
    }
}

/// Settle one excluded MM's outstanding COW completions, retired holders, and
/// native-child owed returns through the shared
/// [`carrick_aarch64::fork_crossing::settle_arm_exclusion`].
pub(crate) fn settle_native_exclusion_in(
    custody: &std::sync::Arc<crate::trap::CarrierVmCustody>,
    pool: Option<&carrick_el1_abi::CowGrantPool>,
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
) -> Result<Option<PauseSettlement>, TrapError> {
    let zone_state = retained_abi_region(custody).zip(carrick_el1_abi::zone_tables());
    let wake = custody.native_wait_channel_wake.lock().clone();
    let deliver = |zone: &Zone,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        if let Some(wake) = wake.as_ref() {
            wake.complete_mm_wake(zone, effects);
        }
    };
    let mut settlement = HvfExclusionSettlement::new(custody, pool, zone_state);
    carrick_aarch64::fork_crossing::settle_arm_exclusion(
        excluded,
        zone_state,
        custody.ledger(),
        &custody.return_settlement,
        &deliver,
        &mut settlement,
    )
}

/// `GRANT_OP_RETURN_SETTLE`: routed through the shared AArch64 doorbell owner
/// [`carrick_aarch64::fork_crossing::serve_return_settlement`].
pub(super) fn service_return_settlement(
    custody: &std::sync::Arc<crate::trap::CarrierVmCustody>,
    generation: Option<crate::trap::CarrierVmGeneration>,
    cpu: carrick_guest_arch::CpuId,
    args: [u64; 3],
    ttbr0: u64,
) -> Result<[u64; 4], TrapError> {
    use carrick_el1_abi::METADATA_GRANT_ERR_DENIED;
    let Some(region) = retained_abi_region(custody) else {
        return Ok([METADATA_GRANT_ERR_DENIED, 0, 0, 0]);
    };
    let live_vm = request_has_live_vm(custody, generation);
    let wake = custody.native_wait_channel_wake.lock().clone();
    let deliver = |zone: &Zone,
                   effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >| {
        if let Some(wake) = wake.as_ref() {
            wake.complete_mm_wake(zone, effects);
        }
    };
    let pool = carrick_el1_abi::cow_grant_pool_host();
    let mut settlement = HvfExclusionSettlement::new(custody, pool, None);
    carrick_aarch64::fork_crossing::serve_return_settlement(
        region,
        custody.ledger(),
        &custody.return_settlement,
        cpu,
        args,
        ttbr0,
        &deliver,
        |_binding, mm, root| {
            live_vm && custody.fork_stock.lock().owner.child_root(mm) == Some(root)
        },
        &mut settlement,
    )
}
