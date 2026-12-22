//! The one answer a refused service step gives (#3398 P0-4, shared with #3312).
//!
//! A step that cannot proceed says *why* by type, never by a guest refusal
//! standing in for contention or a broken invariant. AGENTS.md's rules map
//! one to one onto the arms:
//!
//! - contention is "not now": [`ServiceRefusal::NotNow`] carries the exact
//!   release to enrol on, and the caller probes once after it;
//! - a step whose cause is already gone reruns at once
//!   ([`ServiceRefusal::Rerun`]); it carries no wait, so a caller may take it
//!   only where its rerun cannot meet the same refusal again;
//! - only a guest-visible refusal is the guest's ([`ServiceRefusal::Guest`]),
//!   in neutral terms its personality maps (an error number, a fault cause);
//! - a broken invariant (`Stale`, `Invalid`, `Quarantined`) is fatal
//!   ([`ServiceRefusal::Broken`]), never forwarded or answered.
use crate::PortalOwnerWait;

/// Why a service step refused, and so what its caller does next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceRefusal {
    /// Contention: enrol on this release, then probe once.
    NotNow(ServiceWait),
    /// Nothing the caller owns changed and the cause is gone: rerun now.
    Rerun,
    /// The refusal the guest itself sees, which its personality maps.
    Guest(GuestRefusal),
    /// A broken invariant: fatal.
    Broken(BrokenReason),
}

impl ServiceRefusal {
    /// Whether this refusal ends the run rather than the step.
    pub const fn is_fatal(self) -> bool {
        matches!(self, Self::Broken(_))
    }
}

/// The exact release a "not now" waits on: the owner's admitted revision of
/// the MM it contended on. It holds no guard and grants no access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceWait(pub PortalOwnerWait);

/// What the guest is answered, in personality-neutral terms: the shared
/// kernel names no personality's errno or signal (#366).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestRefusal {
    /// A call's error, as the personality's positive error number.
    Errno(core::num::NonZeroU16),
    /// A user access the address space refuses, for this cause (a Linux
    /// personality answers it with `SIGSEGV` and the cause's `si_code`).
    Fault(carrick_guest_arch::SegvCause),
}

/// The invariant a fatal refusal broke. The code is stable: diagnostics and
/// the census record it, never the variant's name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum BrokenReason {
    /// A native owner's fault reached supply with no reservation roots.
    FaultSupplyNoRoots = 1,
    /// The reservation root refused its own MM for a reason other than
    /// contention.
    FaultSupplyRootRefused = 2,
    /// The root contended with no release source to enrol on.
    FaultSupplyNoWaitSource = 3,
    /// The owner's portal is bound to no carrier.
    FaultSupplyNoCarrier = 4,
    /// The root's transfer sequence is exhausted.
    FaultSupplySequenceExhausted = 5,
    /// The root just locked for the fault refused its own operation's MM,
    /// incarnation or fork state.
    FaultSupplyWindow = 6,
    /// The CPU has no fault-selection lane.
    FaultSupplyNoLane = 7,
    /// The CPU's lane held another selection: with the selection a linear
    /// value moved off the lane before its thread leaves the CPU, only a
    /// second publication by the same thread can find it occupied.
    FaultSupplyLaneOccupied = 8,
    /// An owed return's range holds a live, prepared or foreign terminal at
    /// settlement: a page was published over a retired leaf before its
    /// return settled (#3312).
    OwedReturnLiveTerminal = 10,
    /// An owed return's table word could not be read under the exclusion.
    OwedReturnUnreadable = 11,
    /// An owed return's journaled range is unaligned or overflows.
    OwedReturnBadRange = 12,
    /// A fault that still awaits physical supply reached host service or an
    /// untyped owner fallback without a selected supply window (#3424).
    FaultSupplyUnselected = 9,
    /// A retired terminal changed between the settlement's observation and
    /// its clear, under the exclusion that forbids it.
    OwedReturnChangedUnderExclusion = 13,
    /// Copy-on-write resolution failed with an internal ring/residency error.
    FaultSupplyCowRefused = 14,
}

impl BrokenReason {
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Decode a recorded invariant code.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::FaultSupplyNoRoots),
            2 => Some(Self::FaultSupplyRootRefused),
            3 => Some(Self::FaultSupplyNoWaitSource),
            4 => Some(Self::FaultSupplyNoCarrier),
            5 => Some(Self::FaultSupplySequenceExhausted),
            6 => Some(Self::FaultSupplyWindow),
            7 => Some(Self::FaultSupplyNoLane),
            8 => Some(Self::FaultSupplyLaneOccupied),
            9 => Some(Self::FaultSupplyUnselected),
            10 => Some(Self::OwedReturnLiveTerminal),
            11 => Some(Self::OwedReturnUnreadable),
            12 => Some(Self::OwedReturnBadRange),
            13 => Some(Self::OwedReturnChangedUnderExclusion),
            14 => Some(Self::FaultSupplyCowRefused),
            _ => None,
        }
    }
}

/// Classify a native guest fault that reached host fault supply without a
/// selected supply request (`ServiceFaultSupply`).
///
/// A fault that still awaits supply (`FaultCause::awaits_supply()`: a
/// translation fault, or a host-owned page this address space's host does not
/// back) is a broken ring invariant (`FaultSupplyUnselected`), never a guest
/// `SIGSEGV`. A declined or non-supply fault declines to the guest with its
/// policy cause (`fault.cause.segv()`).
pub const fn unselected_fault_supply_refusal(
    fault: carrick_guest_arch::FaultInfo,
) -> ServiceRefusal {
    if fault.cause.awaits_supply() {
        ServiceRefusal::Broken(BrokenReason::FaultSupplyUnselected)
    } else {
        ServiceRefusal::Guest(GuestRefusal::Fault(fault.cause.segv()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_broken_invariant_is_fatal() {
        assert!(ServiceRefusal::Broken(BrokenReason::FaultSupplyNoRoots).is_fatal());
        assert!(!ServiceRefusal::Rerun.is_fatal());
        assert!(
            !ServiceRefusal::Guest(GuestRefusal::Fault(carrick_guest_arch::SegvCause::Access))
                .is_fatal()
        );
    }

    #[test]
    fn broken_reason_codes_are_distinct_and_stable() {
        let all = [
            BrokenReason::FaultSupplyNoRoots,
            BrokenReason::FaultSupplyRootRefused,
            BrokenReason::FaultSupplyNoWaitSource,
            BrokenReason::FaultSupplyNoCarrier,
            BrokenReason::FaultSupplySequenceExhausted,
            BrokenReason::FaultSupplyWindow,
            BrokenReason::FaultSupplyNoLane,
            BrokenReason::FaultSupplyLaneOccupied,
            BrokenReason::FaultSupplyUnselected,
            BrokenReason::OwedReturnLiveTerminal,
            BrokenReason::OwedReturnUnreadable,
            BrokenReason::OwedReturnBadRange,
            BrokenReason::OwedReturnChangedUnderExclusion,
            BrokenReason::FaultSupplyCowRefused,
        ];
        for reason in all {
            assert_eq!(BrokenReason::from_code(reason.code()), Some(reason));
        }
        assert_eq!(BrokenReason::from_code(15), None);
    }

    #[test]
    fn unselected_fault_supply_is_broken_when_awaiting_supply_and_guest_when_declined() {
        use carrick_guest_arch::{Access, FaultCause, FaultInfo, SegvCause, UserVa};
        let translation = FaultInfo {
            address: UserVa::new(0x1000),
            access: Access::Read,
            cause: FaultCause::Translation,
        };
        assert_eq!(
            unselected_fault_supply_refusal(translation),
            ServiceRefusal::Broken(BrokenReason::FaultSupplyUnselected)
        );
        let declined_unmapped = FaultInfo {
            address: UserVa::new(0x1000),
            access: Access::Read,
            cause: FaultCause::Declined(SegvCause::Unmapped),
        };
        assert_eq!(
            unselected_fault_supply_refusal(declined_unmapped),
            ServiceRefusal::Guest(GuestRefusal::Fault(SegvCause::Unmapped))
        );
        let declined_access = FaultInfo {
            address: UserVa::new(0x1000),
            access: Access::Write,
            cause: FaultCause::Declined(SegvCause::Access),
        };
        assert_eq!(
            unselected_fault_supply_refusal(declined_access),
            ServiceRefusal::Guest(GuestRefusal::Fault(SegvCause::Access))
        );
    }
}
