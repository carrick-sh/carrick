//! The executor seat's transition kernel (#3948 design v2 §B.1, L1 #3951).
//!
//! One executor seat runs one guest CPU for one task at a time. Every ISA and
//! backend drives the same seat machine; this module owns its phases, the
//! typed inputs a seat may see, and the one [`step`] that maps a phase and an
//! input to the next phase and the action the venue performs. It is
//! `no_std`, alloc-free and holds no lock: the kernel scheduler stays the
//! single authority that grants and settles leases, and this kernel only
//! refuses an input a phase cannot take, as a typed [`InvariantKind`].
//!
//! ```text
//! Unclaimed -claim-> Idle{Unarmed}
//! Idle{Unarmed} -arm (before the final runnable + shutdown probe)-> Idle{Armed}
//! Idle{Armed} -disarm-> Idle{Unarmed}
//! Idle{Armed} -enter-> IdleInGuest -stop-> IdleSettling
//! IdleSettling -settle(slot | service | root exit)-> Idle{Unarmed}
//! Idle{Unarmed} -grant(lease)-> Loading -loaded-> Loaded
//! Loaded -ingress-> Loaded            Loaded -arm+recheck-> Armed
//! Armed -proven pre-entry refusal-> Loaded (custody intact)
//! Armed -run-> Stopped
//! Stopped -settle-> Loaded (resume same seat, owed reschedule carried)
//!                 | Releasing (op handed off) | Releasing (terminal published)
//! Releasing -published-> Idle{Unarmed}
//! any (but Dead) -broken invariant-> Dead
//! ```
//!
//! Owners: the pool and the idle owner drive the idle arm, entry and settle;
//! the lane drives grant, load, ingress, arm, refusal and run; the operation
//! owner publishes a parked operation before `Releasing` ends; the retirement
//! receipt owner publishes a terminal. A seat in `Dead` takes no input.

use crate::refusal::InvariantKind;

/// The domain every seat invariant refusal names.
pub const SEAT_INVARIANT_DOMAIN: &str = "sched-core.seat";

/// Whether an idle seat has armed its wake before its last runnable probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum IdleArm {
    Unarmed,
    Armed,
}

/// One executor seat's phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SeatPhase {
    /// Not yet claimed from its factory.
    Unclaimed,
    /// Claimed, holding no task lease.
    Idle(IdleArm),
    /// The idle peer runs in the guest (the zone's own scheduler).
    IdleInGuest,
    /// The idle peer stopped; its envelope must settle before a load.
    IdleSettling,
    /// A lease was granted; the task's state is being loaded.
    Loading,
    /// A task is loaded and not armed for entry.
    Loaded,
    /// Armed and re-checked: the next input enters the guest or refuses.
    Armed,
    /// The loaded task stopped; its envelope must settle.
    Stopped,
    /// The seat is giving up its task: a parked operation or a terminal is
    /// published to its owner before the seat is idle again.
    Releasing,
    /// A broken invariant retired the seat.
    Dead,
}

/// How an idle stop settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdleSettlement {
    /// The zone owner settled the switched record and installed space.
    SettledSlot,
    /// An idle native service ran with no task lease.
    ServiceReceipt,
    /// A root exit was published to its exact exiting owner, who is woken.
    RootExitReceipt,
}

/// How a loaded stop settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopSettlement {
    /// Resume the same task on this seat; an owed reschedule or kick
    /// survives the resume.
    ResumeSameSeat { owed_resched: bool },
    /// The operation left the seat (Busy or blocked): it is handed to its
    /// owner, then the seat releases.
    HandOff,
    /// The task or process ended: its receipt is published, then the seat
    /// releases.
    Terminal,
}

/// One typed input to a seat.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatInput {
    Claim,
    ArmIdle,
    DisarmIdle,
    EnterIdle,
    IdleStop,
    SettleIdle(IdleSettlement),
    Grant,
    LoadComplete,
    Ingress,
    ArmLoaded,
    /// A proven pre-entry refusal (for example a Busy admission): custody
    /// and the entry and retirement effects are untouched.
    RefuseEntry,
    Run,
    Settle(StopSettlement),
    /// The handed-off operation or the terminal receipt is published.
    Published,
    BrokenInvariant,
}

/// What the venue does after a transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatAction {
    /// Nothing beyond the phase change.
    None,
    /// Probe for runnable work and shutdown once, after arming.
    ProbeRunnable,
    /// Enter the guest.
    EnterGuest,
    /// Apply this idle settlement.
    ApplyIdleSettlement(IdleSettlement),
    /// Load the granted task.
    LoadTask,
    /// Re-enter the loaded task; carry an owed reschedule.
    Resume { owed_resched: bool },
    /// Publish the parked operation to its owner.
    PublishHandOff,
    /// Publish the terminal receipt.
    PublishTerminal,
    /// Return the seat to its pool's idle set.
    ReturnToPool,
    /// Quarantine or return the lease, drain waits and retire the binding.
    Retire,
}

const fn refuse(code: u16) -> InvariantKind {
    InvariantKind {
        domain: SEAT_INVARIANT_DOMAIN,
        code,
    }
}

/// The input does not apply to the phase.
pub const SEAT_INPUT_OUT_OF_PHASE: InvariantKind = refuse(1);
/// A dead seat took an input.
pub const SEAT_DEAD: InvariantKind = refuse(2);
/// A lease was granted to an armed idle seat (it must disarm first).
pub const SEAT_GRANT_WHILE_ARMED: InvariantKind = refuse(3);

/// The one seat transition: the next phase and the action the venue takes,
/// or the invariant `input` breaks in `phase`. A refusal leaves the caller's
/// phase unchanged.
pub const fn step(
    phase: SeatPhase,
    input: SeatInput,
) -> Result<(SeatPhase, SeatAction), InvariantKind> {
    use SeatAction as A;
    use SeatInput as I;
    use SeatPhase as P;
    Ok(match (phase, input) {
        (P::Dead, _) => return Err(SEAT_DEAD),
        (_, I::BrokenInvariant) => (P::Dead, A::Retire),
        (P::Unclaimed, I::Claim) => (P::Idle(IdleArm::Unarmed), A::None),
        (P::Idle(IdleArm::Unarmed), I::ArmIdle) => (P::Idle(IdleArm::Armed), A::ProbeRunnable),
        (P::Idle(IdleArm::Armed), I::DisarmIdle) => (P::Idle(IdleArm::Unarmed), A::None),
        (P::Idle(IdleArm::Armed), I::EnterIdle) => (P::IdleInGuest, A::EnterGuest),
        (P::Idle(IdleArm::Armed), I::Grant) => return Err(SEAT_GRANT_WHILE_ARMED),
        (P::IdleInGuest, I::IdleStop) => (P::IdleSettling, A::None),
        (P::IdleSettling, I::SettleIdle(settlement)) => (
            P::Idle(IdleArm::Unarmed),
            A::ApplyIdleSettlement(settlement),
        ),
        (P::Idle(IdleArm::Unarmed), I::Grant) => (P::Loading, A::LoadTask),
        (P::Loading, I::LoadComplete) => (P::Loaded, A::None),
        (P::Loaded, I::Ingress) => (P::Loaded, A::None),
        (P::Loaded, I::ArmLoaded) => (P::Armed, A::ProbeRunnable),
        (P::Armed, I::RefuseEntry) => (P::Loaded, A::None),
        (P::Armed, I::Run) => (P::Stopped, A::EnterGuest),
        (P::Stopped, I::Settle(StopSettlement::ResumeSameSeat { owed_resched })) => {
            (P::Loaded, A::Resume { owed_resched })
        }
        (P::Stopped, I::Settle(StopSettlement::HandOff)) => (P::Releasing, A::PublishHandOff),
        (P::Stopped, I::Settle(StopSettlement::Terminal)) => (P::Releasing, A::PublishTerminal),
        (P::Releasing, I::Published) => (P::Idle(IdleArm::Unarmed), A::ReturnToPool),
        _ => return Err(SEAT_INPUT_OUT_OF_PHASE),
    })
}

#[cfg(test)]
mod tests;

/// #3958 interim, **deleted at L4** (#3948's seat machine gives the loaded
/// lease a `MaintenanceRoot` subject instead): which scheduler release a
/// ring-owned thread-group leader's raw `exit` performs on its record.
///
/// ```text
/// LoadedHome(L) -retire, L is the slot's host record and nothing is
///     switched in-> Vacate: release_host_home empties the slot's host
///     record; the lease stays loaded as the process's carrier lease
/// Switched(L) -retire, L is the slot's switched-in record-> Switched:
///     release_current frees the running record
/// ```
///
/// The transition, not the slot it happens to find, selects the release:
/// a `Vacate` refuses a slot with a switched-in record, a `Switched`
/// refuses one whose current record is not the leader. Owner: the ring
/// scheduler's slot binding, the owner that sets `host_record`. Only the
/// process's close undoes a vacated home.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingLeaderHome {
    /// The leader is its slot's loaded home record: its release vacates
    /// the home and leaves the lease loaded.
    Vacate,
    /// The leader is switched in: an ordinary current-record release.
    Switched,
}

impl RingLeaderHome {
    /// The one transition: which release a ring-owned leader's raw exit
    /// performs, decided from whether its record is the slot's loaded home
    /// (host record, nothing switched in).
    pub const fn retire(loaded_home: bool) -> Self {
        if loaded_home {
            Self::Vacate
        } else {
            Self::Switched
        }
    }

    /// Whether the release must leave the slot with no host record.
    pub const fn vacates_home(self) -> bool {
        matches!(self, Self::Vacate)
    }
}
