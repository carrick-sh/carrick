//! Shared lazy-supply identities and exact reservation fault admission.
use carrick_core_abi::{
    EL1_FRAME_GRANT_TARGET_SIZE, FrameGrantMailbox, FrameGrantRequest, ReservationIncarnation,
    ReservationMm, ReservationProtection,
};
use carrick_mmu_core::aarch64::LeafAccess;
use carrick_sched_core::spaces::notification::SpaceAccess;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_FRAME_GRANT_GENERATION: AtomicU64 = AtomicU64::new(1);
/// Zero is permanent exhaustion and cannot publish a mailbox or grant slot.
pub fn next_frame_grant_generation() -> u64 {
    frame_grant_generation(&NEXT_FRAME_GRANT_GENERATION)
}
fn frame_grant_generation(counter: &AtomicU64) -> u64 {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .unwrap_or(0)
}

/// The one lazy-supply protocol, shared by faults and stopped-target transfers.
/// Failed mailbox admission leaves the caller's owned continuation resumable.
pub fn request_lazy_frames(
    mailbox: &FrameGrantMailbox,
    mm_key: u64,
    va: u64,
    access: u64,
    reservation_incarnation: ReservationIncarnation,
) -> bool {
    mailbox.try_publish_request(FrameGrantRequest {
        mm_key,
        reservation_incarnation,
        request_generation: next_frame_grant_generation(),
        fault_va: va,
        requested_len: EL1_FRAME_GRANT_TARGET_SIZE,
        access,
    })
}

/// Whether the reservation root maps this guest VA now, is contended by an
/// in-flight sibling/host reservation operation, or has no mapping covering it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootMappingIncarnation {
    Busy,
    Mapped(ReservationIncarnation),
    Unmapped,
}

impl RootMappingIncarnation {
    pub fn mapped(self) -> Option<ReservationIncarnation> {
        match self {
            Self::Mapped(incarnation) => Some(incarnation),
            Self::Busy | Self::Unmapped => None,
        }
    }
}

/// The node that owns this guest VA now. This is a node identity, distinct
/// from the root generation and from any physical owner generation.
pub fn root_mapping_incarnation<
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    roots: Option<&crate::mm::reservation::SharedReservations<Policy, Geometry>>,
    spaces: SpaceAccess<'_, Context>,
    slot: u32,
    mm_key: u64,
    va: u64,
) -> RootMappingIncarnation {
    let Some(roots) = roots else {
        return RootMappingIncarnation::Unmapped;
    };
    let Some(mm) = ReservationMm::new(mm_key) else {
        return RootMappingIncarnation::Unmapped;
    };
    let Some(index) = spaces.find(mm_key).map(|index| index.index()) else {
        return RootMappingIncarnation::Unmapped;
    };
    if !roots.admitted(index, mm) {
        return RootMappingIncarnation::Unmapped;
    }
    let mut root = match roots.lock_in(spaces, index, mm, slot) {
        Ok(root) => root,
        Err(crate::mm::reservation::Refusal::Busy) => return RootMappingIncarnation::Busy,
        Err(_) => return RootMappingIncarnation::Unmapped,
    };
    match root.node(va) {
        Some((_, incarnation)) => RootMappingIncarnation::Mapped(incarnation),
        None => RootMappingIncarnation::Unmapped,
    }
}

/// Whether a delegated MM's root lets this prepared page be committed:
/// NotDelegated when the MM has no admitted root (its host arming decided), else
/// whether a node covers `page` and permits `access`, whoever backs the page.
/// A busy root names its reservation producer, never a Linux protection decline.
pub fn root_fault_admission<
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    roots: Option<&crate::mm::reservation::SharedReservations<Policy, Geometry>>,
    spaces: SpaceAccess<'_, Context>,
    slot: u32,
    mm_key: u64,
    page: u64,
    access: LeafAccess,
) -> RootFaultAdmission {
    let Some(roots) = roots else {
        return RootFaultAdmission::NotDelegated;
    };
    let Some(mm) = carrick_core_abi::ReservationMm::new(mm_key) else {
        return RootFaultAdmission::Unavailable;
    };
    let Some(index) = spaces.find(mm_key).map(|index| index.index()) else {
        return RootFaultAdmission::Unavailable;
    };
    if !roots.admitted(index, mm) {
        return RootFaultAdmission::NotDelegated;
    }
    let mut model = match roots.lock_in(spaces, index, mm, slot) {
        Ok(model) => model,
        Err(crate::mm::reservation::Refusal::Busy) => return RootFaultAdmission::Busy,
        Err(_) => return RootFaultAdmission::Unavailable,
    };
    let access = match access {
        LeafAccess::Read => ReservationProtection::READ,
        LeafAccess::Write => ReservationProtection::WRITE,
        LeafAccess::Execute => ReservationProtection::EXECUTE,
    };
    match model.mapping(page) {
        Some(mapping) => {
            if mapping.refuses(access) {
                RootFaultAdmission::Declined
            } else {
                RootFaultAdmission::Allowed
            }
        }
        None => RootFaultAdmission::Unmapped,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootFaultAdmission {
    Busy,
    NotDelegated,
    Allowed,
    Declined,
    Unmapped,
    Unavailable,
}

use core::num::NonZeroU64;

/// Why [`select_fault_window`] chose no supply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultWindowRefusal {
    /// The page lies in one of the MM's owed returns (#3312): its retired
    /// leaf still names a frame the carrier has not taken back. The fault
    /// settles the MM's owed returns, then reruns; it never supplies over it.
    OwedReturn,
    /// The reservation root refused the plan.
    Root(crate::mm::reservation::Refusal),
}

impl From<crate::mm::reservation::Refusal> for FaultWindowRefusal {
    fn from(refusal: crate::mm::reservation::Refusal) -> Self {
        Self::Root(refusal)
    }
}

/// Select physical supply from the exact reservation owner. The selected
/// window carries no descriptor authority; its generation is revalidated by
/// the shared grant target before any terminal becomes visible.
pub fn select_fault_window<
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    root: &mut crate::mm::reservation::Reservations<'_, Policy, Geometry, Context>,
    carrier: NonZeroU64,
    va: carrick_guest_arch::UserVa,
    max_len: carrick_guest_arch::GuestLen,
    protection: carrick_core_abi::ReservationProtection,
) -> Result<carrick_core_abi::PortalGrantWindow, FaultWindowRefusal> {
    use crate::mm::reservation::Refusal;
    if root.owed_return_at(va.raw() & !4095) {
        return Err(FaultWindowRefusal::OwedReturn);
    }
    // The mapping's own denial comes first: no plan covers a host-backed page,
    // but its protection still answers the access.
    if root
        .mapping(va.raw() & !4095)
        .is_some_and(|mapping| mapping.refuses(protection))
    {
        return Err(Refusal::Limit.into());
    }
    let plan = root.transfer_fault_plan(va.raw() & !4095, max_len.raw(), protection)?;
    let mapping = root.mapping(plan.range.start()).ok_or(Refusal::Stale)?;
    let host_backing = match mapping.host_backing {
        Some(source) => Some(
            source
                .advance(
                    plan.range
                        .start()
                        .checked_sub(mapping.range.start())
                        .ok_or(Refusal::Stale)?,
                )
                .ok_or(Refusal::Stale)?,
        ),
        None => None,
    };
    let sequence = root.next_transfer_sequence()?;
    Ok(carrick_core_abi::PortalGrantWindow {
        operation: carrick_core_abi::PortalOperation {
            carrier,
            mm: root.mm(),
            incarnation: NonZeroU64::new(root.incarnation().raw()).ok_or(Refusal::Stale)?,
            sequence,
        },
        mapping_incarnation: plan.mapping_incarnation,
        range: plan.range,
        protection: plan.protection,
        fault_page: plan.fault_page,
        host_backing,
        fork_sequence: None,
    })
}

/// Select a replacement for a leaf already classified as private COW by the
/// live MMU owner. Imported mappings are eligible; anonymous fault plans are
/// deliberately not used for an existing private leaf.
pub fn select_cow_supply_window<
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
>(
    root: &mut crate::mm::reservation::Reservations<'_, Policy, Geometry, Context>,
    operation: carrick_core_abi::PortalOperation,
    va: carrick_guest_arch::UserVa,
    fork_sequence: Option<NonZeroU64>,
) -> Result<carrick_core_abi::PortalGrantWindow, crate::mm::transaction::MmError> {
    use crate::mm::transaction::MmError;
    if operation.mm != root.mm() || operation.incarnation.get() != root.incarnation().raw() {
        return Err(MmError::Stale);
    }
    if root.fork_pending() && !root.fork_write_authorized(fork_sequence) {
        return Err(MmError::Busy);
    }
    let (mapping, mapping_incarnation) = root.node(va.raw()).ok_or(MmError::Fault)?;
    if !mapping
        .protection
        .permits(carrick_core_abi::ReservationProtection::READ_WRITE)
    {
        return Err(MmError::Fault);
    }
    let page = va.raw() & !4095;
    Ok(carrick_core_abi::PortalGrantWindow {
        operation,
        mapping_incarnation,
        range: carrick_core_abi::ReservationRange::new(
            page,
            page.checked_add(4096).ok_or(MmError::Invalid)?,
        )
        .ok_or(MmError::Invalid)?,
        protection: mapping.protection,
        fault_page: page,
        host_backing: None,
        fork_sequence,
    })
}

pub struct FileFaultVenue<
    'a,
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Slots: carrick_core_abi::GrantSlotVenue,
    Context: Copy + Send + Sync + zerocopy::FromZeros = carrick_sched_core::ThreadCtx,
> {
    pub roots: &'a crate::mm::reservation::SharedReservations<Policy, Geometry>,
    pub spaces: SpaceAccess<'a, Context>,
    pub slots: &'a Slots,
    pub worker: u32,
    pub mailbox: &'a FrameGrantMailbox,
}
impl<
    Policy: crate::mm::reservation::ReservationPolicy,
    Geometry: crate::mm::reservation::ReservationGeometry,
    Slots: carrick_core_abi::GrantSlotVenue,
    Context: Copy + Send + Sync + zerocopy::FromZeros,
> FileFaultVenue<'_, Policy, Geometry, Slots, Context>
{
    pub fn publish(&self, mm_key: u64, va: u64, access: u64) -> bool {
        self.try_publish(mm_key, va, access).unwrap_or(false)
    }

    pub fn try_publish(
        &self,
        mm_key: u64,
        va: u64,
        access: u64,
    ) -> Result<bool, crate::mm::reservation::Refusal> {
        let mut busy = false;
        let owner_source = core::cell::Cell::new(false);
        let mut run = || -> Option<bool> {
            let mm = carrick_core_abi::ReservationMm::new(mm_key)?;
            let index = self.spaces.find(mm_key)?;
            if !self.roots.admitted(index.index(), mm) {
                return None;
            }
            let mut root = match self
                .roots
                .lock_in(self.spaces, index.index(), mm, self.worker)
            {
                Ok(root) => root,
                Err(crate::mm::reservation::Refusal::Busy) => {
                    busy = true;
                    return None;
                }
                Err(_) => return None,
            };
            let (mapping, reservation_incarnation) = root.node(va)?;
            mapping.host_backing?;
            owner_source.set(true);
            let window = select_fault_window(
                &mut root,
                self.slots.carrier()?,
                carrick_guest_arch::UserVa::new(va),
                carrick_guest_arch::GuestLen::new(4096),
                carrick_core_abi::ReservationProtection::from_bits(access)?,
            )
            .ok()?;
            drop(root);
            let slot = self.slots.grant(self.worker as usize)?;
            let generation = next_frame_grant_generation();
            if !slot.publish_fault_selection(generation, window) {
                return Some(true);
            }
            if !self.mailbox.try_publish_request(FrameGrantRequest {
                mm_key,
                reservation_incarnation,
                request_generation: generation,
                fault_va: va,
                requested_len: window.range.len(),
                access,
            }) {
                slot.cancel_fault_selection(window, generation);
                if let Some(venue) = self.spaces.venue() {
                    venue.zone.notify_transfer_waiters(None, venue);
                }
            }
            Some(true)
        };
        let outcome = run();
        if busy {
            return Err(crate::mm::reservation::Refusal::Busy);
        }
        Ok(outcome.unwrap_or(owner_source.get()))
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;
    #[test]
    fn exhausted_frame_request_generation_refuses_without_reusing_one() {
        let counter = AtomicU64::new(u64::MAX - 1);
        let last = frame_grant_generation(&counter);
        let exhausted = frame_grant_generation(&counter);
        let repeated = frame_grant_generation(&counter);
        assert_ne!(repeated, 1, "exhaustion reused request incarnation one");
        assert_eq!(last, u64::MAX - 1);
        assert_eq!(exhausted, 0);
        assert_eq!(repeated, 0);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }
}
