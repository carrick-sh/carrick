//! Bounded host-to-owner UserTransfer records in the existing EL1 service ABI.
//! Physical storage custody outlives the request until exact completion has
//! settled. A dropped ticket never frees a slot or revokes its storage pin.
use crate::ReservationMm;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

// SELECT success carries the pre-selection Reservations observation in x16/x17.
use carrick_core_abi::*;
pub const MM_PORTAL_BIND_ESR: u64 = 0x4352_4d4d_4249_0004;
/// A closed initial root's one-publication identity, minted only by the
/// holder of its unpublished address-space publication. It authorizes the
/// BIND service to authenticate a root before its installation gate opens;
/// the service rechecks that it is still never-opened and exact.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct PortalClosedRootBind {
    carrier: NonZeroU64,
    mm: ReservationMm,
    ttbr0: u64,
}
impl PortalClosedRootBind {
    /// # Safety
    /// Only the exact unpublished initial address-space owner may mint this,
    /// after checking the still-closed slot and its MM/root identity.
    pub unsafe fn from_unpublished_owner(
        carrier: NonZeroU64,
        mm: ReservationMm,
        ttbr0: u64,
    ) -> Self {
        Self { carrier, mm, ttbr0 }
    }
    pub const fn carrier(self) -> NonZeroU64 {
        self.carrier
    }
    pub const fn mm(self) -> ReservationMm {
        self.mm
    }
    pub const fn ttbr0(self) -> u64 {
        self.ttbr0
    }
}
/// A proposal for one page of pending heap retirement, never user-copy authority.
/// The owner must authenticate the complete request and admitted incarnation
/// again before selecting any physical backing.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct PortalBackingMaintenance {
    handle: El1MmHandle,
    pending: crate::ReservationRequest,
    page: u64,
}
impl PortalBackingMaintenance {
    pub fn new(handle: El1MmHandle, pending: crate::ReservationRequest, page: u64) -> Option<Self> {
        (handle.mm() == pending.mm
            && pending.operation == crate::ReservationOperation::Retire
            && pending.protection == crate::ReservationProtection::NONE
            && pending.source.is_none()
            && page.is_multiple_of(4096)
            && pending.range.contains(page))
        .then_some(Self {
            handle,
            pending,
            page,
        })
    }
    pub const fn handle(self) -> El1MmHandle {
        self.handle
    }
    pub const fn pending(self) -> crate::ReservationRequest {
        self.pending
    }
    pub const fn page(self) -> u64 {
        self.page
    }
    pub fn words(self) -> [u64; 8] {
        [
            self.handle.carrier().get(),
            self.pending.mm.raw(),
            self.handle.incarnation().get(),
            self.pending.generation.raw(),
            self.pending.sequence.raw(),
            self.pending.range.start(),
            self.pending.range.end(),
            self.page,
        ]
    }
    pub fn decode(w: [u64; 8]) -> Option<Self> {
        let mm = crate::ReservationMm::new(w[1])?;
        // SAFETY: candidate only; the maintenance service authenticates it.
        let handle = unsafe {
            El1MmHandle::from_admitted_owner(NonZeroU64::new(w[0])?, mm, NonZeroU64::new(w[2])?)
        };
        Self::new(
            handle,
            crate::ReservationRequest {
                mm,
                generation: crate::ReservationGeneration::new(w[3])?,
                sequence: crate::ReservationSequence::new(w[4])?,
                range: crate::ReservationRange::new(w[5], w[6])?,
                protection: crate::ReservationProtection::NONE,
                operation: crate::ReservationOperation::Retire,
                source: None,
            },
            w[7],
        )
    }
}
pub const MM_PORTAL_MAINTENANCE_ESR: u64 = 0x4352_4d4d_424d_0001;

pub const MM_PORTAL_SELECT_ESR: u64 = 0x4352_4d4d_5345_0004;
pub const MM_PORTAL_SERVICE_ESR: u64 = 0x4352_4d4d_5452_0004;
pub const EL1_MM_PORTAL_OFFSET: u64 = crate::EL1_COUNTERS_OFFSET + 0xC_0000;
pub const EL1_MM_PORTAL_BASE: u64 = crate::EL1_REGION_BASE + EL1_MM_PORTAL_OFFSET;
pub use carrick_core_abi::PortalWaitEnrollment;

/// Who writes a caught signal's frame into a process's user memory, as the
/// carrier publishes it in [`MmPortalSlots`]. EL1 accepts a caught handler
/// only where its frame can be delivered.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum SignalFrameCustody {
    /// The carrier's delivery reaches every MM it runs, admitted to the MM
    /// portal owner or not (HVF and x86 until #2814 unifies delivery). The
    /// zero word, so a carrier that publishes nothing keeps it.
    #[default]
    Carrier,
    /// Only the MM portal owner writes frames, so only an owner-admitted MM
    /// can receive one (the soft carrier, #2645).
    AdmittedOwner,
}

impl SignalFrameCustody {
    const CARRIER: u64 = 0;
    const ADMITTED_OWNER: u64 = 1;

    /// Decode the published word. An unknown word fails closed to the
    /// narrower custody: a refused handler is a counted ENOSYS, an accepted
    /// undeliverable one is a wrong result.
    pub const fn from_word(word: u64) -> Self {
        match word {
            Self::CARRIER => Self::Carrier,
            _ => Self::AdmittedOwner,
        }
    }
    pub const fn word(self) -> u64 {
        match self {
            Self::Carrier => Self::CARRIER,
            Self::AdmittedOwner => Self::ADMITTED_OWNER,
        }
    }
    /// Whether a caught signal's frame reaches an MM; `admitted` is asked
    /// only when the owner alone writes frames.
    pub fn reaches(self, admitted: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Carrier => true,
            Self::AdmittedOwner => admitted(),
        }
    }
}

#[repr(C, align(64))]
pub struct MmPortalSlots {
    carrier: AtomicU64,
    executable: [carrick_core_abi::PortalExecutableSlot; crate::EL1_STACK_SLOTS as usize],
    /// [`SignalFrameCustody`] word; it sits in the padding before `forks`,
    /// so the record's size and every older offset are unchanged.
    signal_frames: AtomicU64,
    forks: [crate::PortalForkSlot; crate::EL1_STACK_SLOTS as usize],
    grants: [crate::PortalGrantSlot; crate::EL1_STACK_SLOTS as usize],
    slots: [PortalTransferSlot; crate::EL1_STACK_SLOTS as usize],
}
impl Default for MmPortalSlots {
    fn default() -> Self {
        Self::new()
    }
}
impl MmPortalSlots {
    pub const fn new() -> Self {
        Self {
            carrier: AtomicU64::new(0),
            executable: [const { carrick_core_abi::PortalExecutableSlot::new() };
                crate::EL1_STACK_SLOTS as usize],
            signal_frames: AtomicU64::new(SignalFrameCustody::Carrier.word()),
            forks: [const { crate::PortalForkSlot::new() }; crate::EL1_STACK_SLOTS as usize],
            grants: [const { crate::PortalGrantSlot::new() }; crate::EL1_STACK_SLOTS as usize],
            slots: [const { PortalTransferSlot::new() }; crate::EL1_STACK_SLOTS as usize],
        }
    }
    /// Authenticate the service receipt using the bound carrier and both
    /// actual retained-region views; no container dereference or global lookup.
    pub fn authenticate_wait<'a, C: crate::EntryContext>(
        &'a self,
        zone: &'a carrick_sched_core::ZoneTables<C>,
        receipt: PortalOwnerWait,
    ) -> Result<PortalWaitEnrollment<'a, C>, carrick_sched_core::object_wait::ObjectWaitError> {
        use carrick_sched_core::object_wait::ObjectWaitError;
        let portal_region =
            (self as *const Self as usize).checked_sub(EL1_MM_PORTAL_OFFSET as usize);
        let zone_region = (zone as *const _ as usize).checked_sub(crate::EL1_ZONE_OFFSET as usize);
        if portal_region.is_none()
            || portal_region != zone_region
            || self.carrier() != Some(receipt.handle().carrier())
        {
            return Err(ObjectWaitError::Stale);
        }
        PortalWaitEnrollment::for_owner(zone, receipt.handle(), receipt)
    }
    pub fn fork(&self, slot: usize) -> Option<&crate::PortalForkSlot> {
        self.forks.get(slot)
    }
    pub fn has_outstanding_transfer(&self, mm: ReservationMm) -> bool {
        self.slots.iter().any(|slot| slot.has_outstanding_for(mm))
            || self
                .grants
                .iter()
                .any(|slot| slot.has_outstanding_for(mm.raw()))
    }
    /// Bind this retained carrier region once. Independent custody objects
    /// must use distinct IDs even when their VM generations both start at one.
    pub fn bind_carrier(&self, carrier: NonZeroU64) -> bool {
        self.carrier
            .compare_exchange(0, carrier.get(), Ordering::AcqRel, Ordering::Acquire)
            .map_or_else(|current| current == carrier.get(), |_| true)
    }
    pub fn carrier(&self) -> Option<NonZeroU64> {
        NonZeroU64::new(self.carrier.load(Ordering::Acquire))
    }
    /// Publish this carrier's signal-frame custody once, before the first
    /// entry. Republishing the same custody is idempotent; a different one
    /// is refused.
    pub fn publish_signal_frame_custody(&self, custody: SignalFrameCustody) -> bool {
        self.signal_frames
            .compare_exchange(
                SignalFrameCustody::Carrier.word(),
                custody.word(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_or_else(|current| current == custody.word(), |_| true)
    }
    pub fn signal_frame_custody(&self) -> SignalFrameCustody {
        SignalFrameCustody::from_word(self.signal_frames.load(Ordering::Acquire))
    }
    pub fn executable(&self, slot: usize) -> Option<&carrick_core_abi::PortalExecutableSlot> {
        self.executable.get(slot)
    }
    pub fn grant(&self, slot: usize) -> Option<&crate::PortalGrantSlot> {
        self.grants.get(slot)
    }
    pub fn slot(&self, slot: usize) -> Option<&PortalTransferSlot> {
        self.slots.get(slot)
    }
}
const _: () =
    assert!(EL1_MM_PORTAL_OFFSET >= crate::EL1_COW_COPY_OFFSET + crate::EL1_COW_COPY_SIZE);
const _: () = assert!(
    EL1_MM_PORTAL_OFFSET + core::mem::size_of::<MmPortalSlots>() as u64 <= crate::EL1_STACKS_OFFSET
);

impl carrick_core_abi::GrantSlotVenue for MmPortalSlots {
    fn carrier(&self) -> Option<core::num::NonZeroU64> {
        MmPortalSlots::carrier(self)
    }
    fn grant(&self, slot: usize) -> Option<&carrick_core_abi::PortalGrantSlot> {
        MmPortalSlots::grant(self, slot)
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for MmPortalSlots {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                carrier: _,
                executable: _,
                signal_frames: _,
                forks: _,
                grants: _,
                slots: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.carrier,
            base_offset + ::core::mem::offset_of!(Self, carrier) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.executable,
            base_offset + ::core::mem::offset_of!(Self, executable) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.signal_frames,
            base_offset + ::core::mem::offset_of!(Self, signal_frames) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.forks,
            base_offset + ::core::mem::offset_of!(Self, forks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.grants,
            base_offset + ::core::mem::offset_of!(Self, grants) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.slots,
            base_offset + ::core::mem::offset_of!(Self, slots) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn mm_portal_slots() {
        assert_eq!(
            (size_of::<MmPortalSlots>(), align_of::<MmPortalSlots>()),
            (258112, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |MmPortalSlots {
                     carrier: _,
                     executable: _,
                     signal_frames: _,
                     forks: _,
                     grants: _,
                     slots: _,
                 }: MmPortalSlots| {};
        field!(MmPortalSlots, carrier, AtomicU64, 0, 8, 8);
        field!(
            MmPortalSlots,
            executable,
            [carrick_core_abi::PortalExecutableSlot; crate::EL1_STACK_SLOTS as usize],
            8,
            28672,
            8
        );
        field!(MmPortalSlots, signal_frames, AtomicU64, 28680, 8, 8);
        field!(
            MmPortalSlots,
            forks,
            [crate::PortalForkSlot; crate::EL1_STACK_SLOTS as usize],
            28736,
            49152,
            64
        );
        field!(
            MmPortalSlots,
            grants,
            [crate::PortalGrantSlot; crate::EL1_STACK_SLOTS as usize],
            77888,
            131072,
            64
        );
        field!(
            MmPortalSlots,
            slots,
            [PortalTransferSlot; crate::EL1_STACK_SLOTS as usize],
            208960,
            49152,
            64
        );
    }
}
