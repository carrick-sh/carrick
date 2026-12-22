//! Native projection of the sole neutral reservation owner.
use carrick_core::mm::reservation as owner;
use carrick_el1_abi::*;
pub use carrick_personality_linux::mm::LinuxReservationLayout as Layout;
pub use carrick_personality_linux::mm::LinuxReservationLayout;
use carrick_personality_linux::mm::LinuxReservationPolicy;
pub use owner::{
    Charges, DEFERRED_RETURNS, Decision, DeferredReturn, HOST_RESERVE, HostBankDecision,
    HostBankGrant, HostBankInstall, Mapping, MoveTarget, NoRootWait, Placement, PolicyChange,
    Refusal, ReservationFaultPlan, ReturnSlot, RootHolder, RootWait,
};
pub struct NativeReservationGeometry;
impl owner::ReservationGeometry for NativeReservationGeometry {
    const RESERVATIONS_OFFSET: usize = EL1_RESERVATIONS_OFFSET as usize;
    const ZONE_OFFSET: usize = EL1_ZONE_OFFSET as usize;
    const BOOTSTRAP_BASE: u64 = EL1_BOOTSTRAP_METADATA_BASE;
    const BOOTSTRAP_SIZE: u64 = EL1_BOOTSTRAP_METADATA_SIZE;
    const USER_VA_END: u64 = carrick_guest_arch::AARCH64_USER_VA_END;
    /// The AArch64 run root keeps its host VMA venue.
    const ROOT_HINT_VENUE: carrick_core_abi::AnonymousHintVenue =
        carrick_core_abi::AnonymousHintVenue::Host;
    fn authorizes_identity_write(address: u64, len: u64) -> bool {
        CarrickIdentityWriteRange::authorizes(address, len)
    }
    fn authorizes_internal_read(address: u64, len: u64) -> bool {
        CarrickInternalReadRange::authorizes(address, len)
    }
}
pub type SharedReservations =
    owner::SharedReservations<LinuxReservationPolicy, NativeReservationGeometry>;
const _: () = assert!(
    core::mem::size_of::<SharedReservations>()
        == core::mem::size_of::<owner::RetiredReservationTable>()
);
const _: () = assert!(
    core::mem::align_of::<SharedReservations>()
        == core::mem::align_of::<owner::RetiredReservationTable>()
);
const _: () =
    assert!(SharedReservations::LAYOUT_HASH == owner::RetiredReservationTable::LAYOUT_HASH);
/// The same reservation owner in CPL0's compact supervisor metadata geometry.
pub struct X86Cpl0ReservationGeometry;
impl owner::ReservationGeometry for X86Cpl0ReservationGeometry {
    const RESERVATIONS_OFFSET: usize = carrick_core_abi::X86_CPL0_RESERVATIONS_OFFSET as usize;
    const ZONE_OFFSET: usize = carrick_core_abi::X86_CPL0_ZONE_OFFSET as usize;
    const BOOTSTRAP_BASE: u64 = carrick_el1_abi::X86_CPL0_BOOTSTRAP_METADATA_BASE;
    const BOOTSTRAP_SIZE: u64 = carrick_el1_abi::X86_CPL0_BOOTSTRAP_METADATA_SIZE;
    const USER_VA_END: u64 = carrick_guest_arch::X86_64_USER_VA_END;
    /// Every x86 CPL0 MM, the run root included, is ring-only.
    const ROOT_HINT_VENUE: carrick_core_abi::AnonymousHintVenue =
        carrick_core_abi::AnonymousHintVenue::Ring;
    fn authorizes_identity_write(address: u64, len: u64) -> bool {
        CarrickIdentityWriteRange::authorizes(address, len)
    }
    fn authorizes_internal_read(address: u64, len: u64) -> bool {
        carrick_el1_abi::CarrickInternalReadRange::authorizes(address, len)
    }
}
pub type X86Cpl0Reservations =
    owner::SharedReservations<LinuxReservationPolicy, X86Cpl0ReservationGeometry>;
const _: () = assert!(
    core::mem::size_of::<X86Cpl0Reservations>()
        == core::mem::size_of::<owner::RetiredReservationTable>()
);
const _: () = assert!(
    core::mem::align_of::<X86Cpl0Reservations>()
        == core::mem::align_of::<owner::RetiredReservationTable>()
);
const _: () =
    assert!(X86Cpl0Reservations::LAYOUT_HASH == owner::RetiredReservationTable::LAYOUT_HASH);
pub type X86Cpl0Zone = carrick_sched_core::ZoneTables<carrick_sched_core::ParkedContextWords>;
/// The x86 host's view of the CPL0 table's node banks. CPL0's allocator
/// carves every bank from its bootstrap arena (it has no dynamic grants), so
/// the view resolves token-0 banks only and refuses a dynamic one.
pub type X86Cpl0ResolvedNodes = owner::ResolvedReservationNodes<
    carrick_core_abi::mm::residency::NoDynamicResidencyPin,
    LinuxReservationPolicy,
    X86Cpl0ReservationGeometry,
>;
/// One locked root of the x86 CPL0 table, as its release venue hands it out.
pub type X86Cpl0Root<'a> = owner::Reservations<
    'a,
    LinuxReservationPolicy,
    X86Cpl0ReservationGeometry,
    carrick_sched_core::ParkedContextWords,
>;
pub type X86Cpl0RootReleaseVenue<'a> = owner::RootReleaseVenue<
    'a,
    LinuxReservationPolicy,
    X86Cpl0ReservationGeometry,
    carrick_sched_core::ParkedContextWords,
>;
const _: () = assert!(
    carrick_core_abi::X86_CPL0_RESERVATIONS_OFFSET as usize
        + core::mem::size_of::<X86Cpl0Reservations>()
        <= carrick_core_abi::X86_CPL0_ZONE_OFFSET as usize
);
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn shared_x86_cpl0_guest() -> &'static X86Cpl0Reservations {
    let address = carrick_el1_abi::X86_CPL0_DYNAMIC_METADATA_BASE
        + carrick_core_abi::X86_CPL0_RESERVATIONS_OFFSET;
    // SAFETY: the carrier maps and retains this zeroed typed region before
    // CPL0 enters, and its image owner publishes the layout before EL0.
    unsafe { &*(address as *const X86Cpl0Reservations) }
}
pub type Reservations<'a> = owner::Reservations<
    'a,
    LinuxReservationPolicy,
    NativeReservationGeometry,
    Aarch64ParkedContext,
>;
pub type ResolvedReservationNodes<P> =
    owner::ResolvedReservationNodes<P, LinuxReservationPolicy, NativeReservationGeometry>;
pub type RootReleaseVenue<'a> = owner::RootReleaseVenue<
    'a,
    LinuxReservationPolicy,
    NativeReservationGeometry,
    Aarch64ParkedContext,
>;
pub type ClaimedPreparedCopy<'a> =
    owner::ClaimedPreparedCopy<'a, LinuxReservationPolicy, NativeReservationGeometry>;
pub const RESERVATIONS_OFFSET: usize = EL1_RESERVATIONS_OFFSET as usize;
const _: () = assert!(
    core::mem::size_of::<Counters>() <= (EL1_RESERVATIONS_OFFSET - EL1_COUNTERS_OFFSET) as usize
);
const _: () = assert!(
    RESERVATIONS_OFFSET + core::mem::size_of::<SharedReservations>()
        <= EL1_RESERVATIONS_END as usize
);
pub fn shared_host() -> Option<&'static SharedReservations> {
    let base = get_el1_region_host_ptr();
    if base == 0 {
        return None;
    }
    Some(unsafe { &*((base + RESERVATIONS_OFFSET) as *const SharedReservations) })
}
#[cfg(target_os = "none")]
pub fn shared_guest() -> &'static SharedReservations {
    unsafe { &*((EL1_REGION_BASE as usize + RESERVATIONS_OFFSET) as *const SharedReservations) }
}
