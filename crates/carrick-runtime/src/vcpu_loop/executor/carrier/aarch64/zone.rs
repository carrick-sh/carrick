//! The seat rule of a ring-resident thread (#4258 §2.1): when an ARM carrier
//! seat keeps the thread loaded on it while EL1 schedules that thread. One
//! rule for every ARM carrier; the seat only carries out the answer.
use carrick_hal::TrapError;
use carrick_kernel::el1_zone::drain_departed;
use carrick_sched_core::{Claim, RecordId, ResidentHeadRefusal, SlotId};

/// Whether the stopped seat of `slot` stays with its loaded thread, whose
/// record is `own`: it returns to EL1's idle entry, and the ring runs the
/// thread again there when its wait ends.
///
/// True exactly for a ring-resident thread. A run-queue head the ring
/// cannot run is drained in place first, one drain per head
/// ([`carrick_sched_core::HeadDemand`]), and a head the drain leaves there
/// ends the run. A thread the host schedules, and one whose record the host
/// holds, go on to a host zone wait, which refuses a resident record.
pub(crate) fn root_stays_resident(
    zone: &carrick_el1_abi::ZoneTables,
    slot: SlotId,
    own: RecordId,
) -> Result<bool, TrapError> {
    if !zone.is_resident_home(slot, own) {
        return Ok(false);
    }
    let mut drained = None;
    while let Some(head) = zone
        .resident_head(slot, drained)
        .map_err(|refusal| refused(slot, refusal))?
    {
        drain_departed(zone, slot);
        drained = Some(head);
    }
    Ok(!matches!(zone.record(own).claim(), Claim::Host { .. }))
}

/// `current`, which EL1 ran on the slot of a resident seat, stopped at the
/// host: before the stop is settled, refuse a thread that would then wait for
/// an executor's adoption ([`ResidentHeadRefusal::HostSwitched`]).
pub(crate) fn resident_seat_switched(
    zone: &carrick_el1_abi::ZoneTables,
    slot: SlotId,
    current: RecordId,
) -> Result<(), TrapError> {
    zone.resident_switched(zone.record_ref(current))
        .map_err(|refusal| refused(slot, refusal))
}

fn refused(slot: SlotId, refusal: ResidentHeadRefusal) -> TrapError {
    TrapError::Hypervisor(format!(
        "slot {} cannot keep its resident thread: {refusal:?}",
        slot.raw()
    ))
}
