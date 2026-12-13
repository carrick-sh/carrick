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

/// Pure decisions for an operation parked after its execution seat yields.
/// Exact registration and load admission remain with their existing owners.
pub mod op;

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

/// The ring's authority for one raw `exit` on a slot (#3948 L4d): which
/// scheduler release the exiting record takes, read from the slot's owner.
///
/// ```text
/// Home(S, R):     slot S has nothing switched in, R is S's host record,
///                 R's claim is Free and R is homed on S
///                 -release-> release_host_home_with: S's host record is
///                 emptied; the lease stays loaded as the carrier lease
/// Switched(S, R): R is the record switched in on S and holds S's on-CPU
///                 claim
///                 -release-> release_current_with: the running record is
///                 freed (or requeued with its operation custody)
/// ```
///
/// Only [`crate::ZoneTables::exit_release`] mints one, from the slot the caller
/// runs on. It names the exact record incarnation, so no caller can build
/// one from a record number or a host stop subject:
///
/// ```compile_fail,E0451
/// use carrick_sched_core::{RecordRef, SlotId, seat::SlotExitRelease};
/// let _ = SlotExitRelease {
///     owner: core::ptr::null(),
///     slot: SlotId::new(0),
///     record: RecordRef::PLACEHOLDER,
///     route: unreachable!(),
/// };
/// ```
///
/// It is neither `Clone` nor `Copy`: one mint authorises one release.
///
/// ```compile_fail,E0599
/// fn twice(proof: carrick_sched_core::seat::SlotExitRelease) {
///     let _ = proof.clone();
/// }
/// ```
///
/// It is `!Send`: a proof never leaves the lane whose slot minted it.
///
/// ```compile_fail,E0277
/// fn send<T: Send>(_: T) {}
/// fn off_lane(proof: carrick_sched_core::seat::SlotExitRelease) {
///     send(proof);
/// }
/// ```
///
/// [`crate::ZoneTables::release_exit_with`] revalidates the same facts before any
/// terminal mutation. A proof whose route no longer holds is refused; a
/// `Switched` proof never falls back to a home release, nor the reverse.
/// Owner: the ring scheduler's slot binding, the owner that sets
/// `host_record` and `current`.
#[derive(Debug, Eq, PartialEq)]
pub struct SlotExitRelease {
    // Slot and record numbers are local to a zone. Compare the issuing
    // slot by identity only, never dereference it or send it off lane.
    owner: *const crate::ZoneSlot,
    slot: crate::SlotId,
    record: crate::RecordRef,
    route: ExitRoute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExitRoute {
    Home,
    Switched,
}

/// Why a slot has no exit release to mint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitReleaseRefusal {
    /// Nothing is switched in and the slot has no host record.
    NoRecord,
    /// The slot's record does not hold the claim its route requires.
    Claim,
}

impl SlotExitRelease {
    /// The slot whose owner minted this proof.
    pub const fn slot(&self) -> crate::SlotId {
        self.slot
    }

    /// The exact record incarnation the release retires.
    pub const fn record(&self) -> crate::RecordRef {
        self.record
    }

    /// Whether the release vacates the slot's loaded home record.
    pub const fn vacates_home(&self) -> bool {
        matches!(self.route, ExitRoute::Home)
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> crate::ZoneTables<C> {
    /// Mint the exit release for the record `slot` runs now. The switched-in
    /// record must hold the slot's `OnCpu` claim; with nothing switched in,
    /// the slot's host record must be unclaimed and homed here.
    pub fn exit_release(&self, slot: crate::SlotId) -> Result<SlotExitRelease, ExitReleaseRefusal> {
        let lane = self.slot(slot);
        let (id, route) = match lane.current() {
            Some(id) => (id, ExitRoute::Switched),
            None => (
                lane.host_record().ok_or(ExitReleaseRefusal::NoRecord)?,
                ExitRoute::Home,
            ),
        };
        let record = self.record(id);
        let held = match route {
            ExitRoute::Home => record.claim() == crate::Claim::Free && record.home() == Some(slot),
            ExitRoute::Switched => {
                matches!(record.claim(), crate::Claim::OnCpu { slot: owner, .. } if owner == slot)
            }
        };
        if !held {
            return Err(ExitReleaseRefusal::Claim);
        }
        Ok(SlotExitRelease {
            owner: core::ptr::from_ref(lane),
            slot,
            record: self.record_ref(id),
            route,
        })
    }

    /// Whether the facts `proof` was minted from still hold: the exact
    /// incarnation and, for a switched record, that it is still current
    /// with an on-CPU claim (a preemption request raised since the mint
    /// keeps it on its CPU). A home's slot facts are
    /// [`Self::release_host_home_with`]'s own refusal checks.
    fn exit_release_holds(&self, proof: &SlotExitRelease) -> bool {
        // A loaded home record is unclaimed, so compare the incarnation
        // itself: `live` would refuse every home.
        let record = self.record(proof.record.id);
        if !core::ptr::eq(proof.owner, self.slot(proof.slot))
            || record.incarnation() != proof.record.incarnation
        {
            return false;
        }
        match proof.route {
            ExitRoute::Home => true,
            ExitRoute::Switched => {
                self.slot(proof.slot).current() == Some(proof.record.id)
                    && self.running_record(proof.slot, proof.record.id).is_some()
            }
        }
    }

    /// Release the exiting record by its proof's route, after revalidating
    /// it and before any terminal mutation. `None` changes nothing. The
    /// commits are the existing ones: [`Self::release_host_home_with`] and
    /// [`Self::release_current_with`].
    pub fn release_exit_with(
        &self,
        proof: SlotExitRelease,
        wait: &impl crate::LockWait<C>,
        finish: impl crate::RecordRelease,
        passes: &crate::OwedPasses,
    ) -> Option<crate::CurrentRelease> {
        if !self.exit_release_holds(&proof) {
            return None;
        }
        match proof.route {
            ExitRoute::Home => self
                .release_host_home_with(proof.slot, proof.record.id, finish)
                .then_some(crate::CurrentRelease::Released),
            ExitRoute::Switched => {
                self.release_current_with(proof.slot, proof.record.id, wait, finish, passes)
            }
        }
    }
}
