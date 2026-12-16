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

fn reclaim_retired_holders(
    custody: &std::sync::Arc<crate::trap::CarrierVmCustody>,
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
) -> Result<(), TrapError> {
    let (Some(region), Some(zone), Some(active)) = (
        retained_abi_region(custody),
        carrick_el1_abi::zone_tables(),
        carrick_el1_abi::ReservationMm::new(excluded.key()),
    ) else {
        return Ok(());
    };
    let mut stock = custody.fork_stock.lock();
    let mut ledger = crate::fork_stock::fork_table_accounting(custody);
    reclaim_fork_stock(
        custody,
        &mut stock,
        &mut ledger,
        region,
        zone,
        active.into(),
    )
    .map(|_| ())
    .map_err(|error| TrapError::Hypervisor(format!("settlement fork quarantine: {error:?}")))
}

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

/// Settle one excluded MM's outstanding COW completions, retired holders, and
/// native-child owed returns through the shared
/// [`carrick_aarch64::fork_crossing::settle_arm_exclusion`].
pub(crate) fn settle_native_exclusion_in(
    custody: &std::sync::Arc<crate::trap::CarrierVmCustody>,
    pool: Option<&carrick_el1_abi::CowGrantPool>,
    excluded: &carrick_sched_core::ExcludedEditor<'_>,
) -> Result<Option<PauseSettlement>, TrapError> {
    let (Some(region), Some(zone)) = (retained_abi_region(custody), carrick_el1_abi::zone_tables())
    else {
        return Ok(None);
    };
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
    carrick_aarch64::fork_crossing::settle_arm_exclusion(
        region,
        zone,
        custody.ledger(),
        &custody.return_settlement,
        excluded,
        &deliver,
        |excluded| {
            pool.map_or(Ok(()), |pool| {
                crate::trap::settle_cow_completions(custody, pool, excluded)
            })
        },
        |excluded| reclaim_retired_holders(custody, excluded),
        |mm| live_child_root_and_loan(custody, mm),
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
        |excluded| {
            pool.map_or(Ok(()), |pool| {
                crate::trap::settle_cow_completions(custody, pool, excluded)
            })
        },
        |excluded| reclaim_retired_holders(custody, excluded),
        |mm| live_child_root_and_loan(custody, mm),
    )
}
