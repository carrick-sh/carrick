//! One stopped epoch per real guest entry, and the linear receipt of the
//! crossing a stop carries (#3948 L4b, design `executor-l4-l5a.md` §2.2).
//!
//! A seat owns one [`StopIssuer`]. Each real entry that returns publishes a
//! fresh [`StopEpoch`] with its crossing authority unspent. The leaf
//! authenticates the stop and then moves that authority into a
//! [`CrossingReceipt`]: `Stopped(Unissued) -> Stopped(Issued)`. Re-reading
//! the exit or supplying frame parts cannot issue a second receipt for the
//! same stop.
//!
//! The receipt is discharged once, at frame commit. The seat admits a
//! discharge in exactly two phases: on the stop that issued the receipt, or
//! on a task image loaded and not yet entered (a retained operation's
//! resume). A receipt held across a guest entry of its own seat is stale: its
//! frame location belongs to the guest again.
//!
//! The ISA's frame payload and its seal are the leaf's
//! ([`IsaLeaf::Crossing`], [`IsaLeaf::Seal`]). Every mutating transition
//! demands `&I::Seal`, which only the leaf's own crate can construct, so a
//! receipt of a leaf cannot be minted, advanced or discharged outside it.
//!
//! A foreign crate can neither build a receipt nor reach its epoch's inside:
//! ```compile_fail,E0451
//! use carrick_hal::carrier::stop::{CrossingReceipt, IsaLeaf};
//! struct Leaf;
//! impl IsaLeaf for Leaf {
//!     type Seal = ();
//!     type Crossing = u64;
//! }
//! let forged: CrossingReceipt<Leaf> = CrossingReceipt { ..panic!() };
//! ```
//! A receipt is linear, never `Clone`:
//! ```compile_fail,E0599
//! use carrick_hal::carrier::stop::{CrossingReceipt, IsaLeaf};
//! fn twice<I: IsaLeaf>(receipt: &CrossingReceipt<I>) -> CrossingReceipt<I>
//! where
//!     I::Crossing: Clone,
//! {
//!     receipt.clone()
//! }
//! ```
//! A stop epoch has no public constructor:
//! ```compile_fail,E0423
//! use carrick_hal::carrier::stop::StopEpoch;
//! let _ = StopEpoch(core::num::NonZeroU64::MIN);
//! ```
use core::marker::PhantomData;
use core::num::NonZeroU64;

/// The ISA mechanics below the stop envelope: the frame payload one crossing
/// carries, and the private seal of the leaf that authenticates stops.
pub trait IsaLeaf {
    /// A value only the leaf's own crate can construct.
    type Seal;
    /// The authenticated crossing a receipt carries (the ISA's frame parts).
    type Crossing;
}

/// The identity of one stop of one seat. It orders a seat's stops and names
/// a receipt's issuance; a number alone confers no authority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StopEpoch(NonZeroU64);

impl StopEpoch {
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Issue {
    Unissued,
    Issued,
    Discharged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// A seat that has neither loaded nor stopped yet: nothing may be
    /// issued or discharged.
    Vacant,
    /// A task image was loaded and the guest has not run since. It
    /// completes at most one parked crossing before the guest runs:
    /// `discharged` records that one frame commit.
    Reloaded {
        discharged: bool,
    },
    Stopped {
        epoch: StopEpoch,
        issue: Issue,
    },
}

/// Why a stop issued no receipt. The seat's phase is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssueRefusal {
    /// The seat has not stopped since its last load or detach.
    NotStopped,
    /// This stop's crossing authority already moved into a receipt.
    AlreadyIssued(StopEpoch),
}

impl core::fmt::Display for IssueRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStopped => f.write_str("crossing refused: the seat holds no stop"),
            Self::AlreadyIssued(epoch) => write!(
                f,
                "crossing refused: stop epoch {} already issued its receipt",
                epoch.raw()
            ),
        }
    }
}

/// Why a receipt was not discharged. The seat's phase is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DischargeRefusal {
    /// The seat entered the guest after this receipt's stop and has not
    /// loaded a task image since: the frame is the guest's again.
    Stale {
        receipt: StopEpoch,
        current: Option<StopEpoch>,
    },
    /// The loaded image already committed one parked crossing's frame; a
    /// second commit would overwrite that answer before the guest saw it.
    LoadSpent { receipt: StopEpoch },
}

impl core::fmt::Display for DischargeRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stale { receipt, current } => write!(
                f,
                "crossing receipt of stop epoch {} is stale (seat stop epoch {:?})",
                receipt.raw(),
                current.map(StopEpoch::raw)
            ),
            Self::LoadSpent { receipt } => write!(
                f,
                "crossing receipt of stop epoch {} refused: this load already completed its crossing",
                receipt.raw()
            ),
        }
    }
}

/// The seat's stop epochs were exhausted (2^64 entries).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopEpochExhausted;

/// One seat's stop-authority owner.
pub struct StopIssuer<I: IsaLeaf> {
    last: u64,
    phase: Phase,
    leaf: PhantomData<fn() -> I>,
}

impl<I: IsaLeaf> Default for StopIssuer<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: IsaLeaf> StopIssuer<I> {
    pub const fn new() -> Self {
        Self {
            last: 0,
            phase: Phase::Vacant,
            leaf: PhantomData,
        }
    }

    /// A real guest entry returned: publish its stop, authority unspent.
    pub fn publish_stop(&mut self, _seal: &I::Seal) -> Result<StopEpoch, StopEpochExhausted> {
        let next = self
            .last
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(StopEpochExhausted)?;
        self.last = next.get();
        let epoch = StopEpoch(next);
        self.phase = Phase::Stopped {
            epoch,
            issue: Issue::Unissued,
        };
        Ok(epoch)
    }

    /// A task image was loaded: no stop of this seat is current.
    pub fn publish_load(&mut self, _seal: &I::Seal) {
        self.phase = Phase::Reloaded { discharged: false };
    }

    /// The epoch a receipt would be issued for now. Effect-free.
    pub fn issuable(&self) -> Result<StopEpoch, IssueRefusal> {
        match self.phase {
            Phase::Stopped {
                epoch,
                issue: Issue::Unissued,
            } => Ok(epoch),
            Phase::Stopped { epoch, .. } => Err(IssueRefusal::AlreadyIssued(epoch)),
            Phase::Vacant | Phase::Reloaded { .. } => Err(IssueRefusal::NotStopped),
        }
    }

    /// Move the current stop's unspent authority into the receipt of
    /// `crossing`, which the leaf authenticated against this stop. A refusal
    /// hands `crossing` back and changes nothing.
    pub fn issue(
        &mut self,
        _seal: &I::Seal,
        crossing: I::Crossing,
    ) -> Result<CrossingReceipt<I>, (IssueRefusal, I::Crossing)> {
        let epoch = match self.issuable() {
            Ok(epoch) => epoch,
            Err(refusal) => return Err((refusal, crossing)),
        };
        self.phase = Phase::Stopped {
            epoch,
            issue: Issue::Issued,
        };
        Ok(CrossingReceipt { epoch, crossing })
    }

    /// Whether `receipt` may be discharged on this seat now. Effect-free.
    pub fn admits(&self, receipt: &CrossingReceipt<I>) -> Result<(), DischargeRefusal> {
        match self.phase {
            Phase::Reloaded { discharged: false } => Ok(()),
            Phase::Reloaded { discharged: true } => Err(DischargeRefusal::LoadSpent {
                receipt: receipt.epoch,
            }),
            Phase::Stopped {
                epoch,
                issue: Issue::Issued,
            } if epoch == receipt.epoch => Ok(()),
            Phase::Stopped { epoch, .. } => Err(DischargeRefusal::Stale {
                receipt: receipt.epoch,
                current: Some(epoch),
            }),
            Phase::Vacant => Err(DischargeRefusal::Stale {
                receipt: receipt.epoch,
                current: None,
            }),
        }
    }

    /// Consume `receipt` at its frame commit. A refusal hands it back and
    /// changes nothing.
    pub fn discharge(
        &mut self,
        _seal: &I::Seal,
        receipt: CrossingReceipt<I>,
    ) -> Result<I::Crossing, (DischargeRefusal, CrossingReceipt<I>)> {
        if let Err(refusal) = self.admits(&receipt) {
            return Err((refusal, receipt));
        }
        self.phase = match self.phase {
            Phase::Stopped { epoch, .. } => Phase::Stopped {
                epoch,
                issue: Issue::Discharged,
            },
            Phase::Reloaded { .. } => Phase::Reloaded { discharged: true },
            Phase::Vacant => Phase::Vacant,
        };
        Ok(receipt.crossing)
    }
}

/// The one reply right of a stopped crossing: non-`Clone`, issued once per
/// stop by its seat's [`StopIssuer`], consumed once at frame commit.
#[must_use = "a crossing receipt is the stopped call's only reply right"]
pub struct CrossingReceipt<I: IsaLeaf> {
    epoch: StopEpoch,
    crossing: I::Crossing,
}

/// A receipt shows its stop, never its crossing.
impl<I: IsaLeaf> core::fmt::Debug for CrossingReceipt<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CrossingReceipt")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl<I: IsaLeaf> CrossingReceipt<I> {
    /// The stop this receipt was issued for.
    pub const fn epoch(&self) -> StopEpoch {
        self.epoch
    }

    /// The authenticated crossing, read-only.
    pub const fn crossing(&self) -> &I::Crossing {
        &self.crossing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSeal(());
    struct TestLeaf;
    impl IsaLeaf for TestLeaf {
        type Seal = TestSeal;
        type Crossing = u64;
    }
    const SEAL: TestSeal = TestSeal(());
    const FIRST: u64 = 0xa5a5_0000_0000_0001;
    const SECOND: u64 = 0x5a5a_ffff_0000_0002;

    #[test]
    fn a_stop_issues_exactly_one_receipt_and_a_refusal_changes_nothing() {
        let mut stops = StopIssuer::<TestLeaf>::new();
        assert_eq!(stops.issuable(), Err(IssueRefusal::NotStopped));
        let (refusal, returned) = stops.issue(&SEAL, FIRST).expect_err("no stop yet");
        assert_eq!((refusal, returned), (IssueRefusal::NotStopped, FIRST));

        let epoch = stops.publish_stop(&SEAL).unwrap();
        assert_eq!(stops.issuable(), Ok(epoch));
        let receipt = stops.issue(&SEAL, FIRST).expect("first issue");
        assert_eq!((receipt.epoch(), *receipt.crossing()), (epoch, FIRST));

        let (refusal, returned) = stops.issue(&SEAL, SECOND).expect_err("second issue");
        assert_eq!(
            (refusal, returned),
            (IssueRefusal::AlreadyIssued(epoch), SECOND)
        );
        // The refused issue left the outstanding receipt dischargeable.
        assert_eq!(stops.admits(&receipt), Ok(()));
        assert_eq!(stops.discharge(&SEAL, receipt).ok(), Some(FIRST));
        // A discharged stop still issues nothing more.
        assert_eq!(stops.issuable(), Err(IssueRefusal::AlreadyIssued(epoch)));
    }

    #[test]
    fn a_receipt_held_across_an_entry_is_stale_until_a_load() {
        let mut stops = StopIssuer::<TestLeaf>::new();
        let first = stops.publish_stop(&SEAL).unwrap();
        let held = stops.issue(&SEAL, FIRST).expect("issue");
        // A seat that never loaded or stopped admits no receipt at all.
        assert_eq!(
            StopIssuer::<TestLeaf>::new().admits(&held),
            Err(DischargeRefusal::Stale {
                receipt: first,
                current: None,
            })
        );
        let second = stops.publish_stop(&SEAL).unwrap();
        assert!(second > first);
        let stale = DischargeRefusal::Stale {
            receipt: first,
            current: Some(second),
        };
        assert_eq!(stops.admits(&held), Err(stale));
        let (refusal, held) = stops.discharge(&SEAL, held).expect_err("stale");
        assert_eq!(refusal, stale);
        // The refusal spent nothing: this stop still issues its own receipt.
        let fresh = stops.issue(&SEAL, SECOND).expect("fresh issue");
        assert_eq!(stops.discharge(&SEAL, fresh).ok(), Some(SECOND));
        assert_eq!(stops.admits(&held), Err(stale));

        // A retained operation resumes on a loaded, not yet entered, image.
        // The phase is seat-local: a load admits a receipt retained across
        // another task's use of the yielded seat. That a receipt was not
        // held across its own task's re-entry is the per-continuation
        // grant's to refuse (W4/W5, #4050/#4052), not this seat's.
        stops.publish_load(&SEAL);
        assert_eq!(stops.issuable(), Err(IssueRefusal::NotStopped));
        assert_eq!(stops.discharge(&SEAL, held).ok(), Some(FIRST));
    }

    /// One load completes at most one parked crossing (#4049 review P0-3):
    /// the loaded image goes back to the guest after one frame commit, so a
    /// second receipt discharged onto it would overwrite that answer.
    #[test]
    fn a_load_discharges_one_receipt_then_refuses_without_change() {
        let mut stops = StopIssuer::<TestLeaf>::new();
        let first = stops.publish_stop(&SEAL).unwrap();
        let stale = stops.issue(&SEAL, FIRST).expect("first issue");
        let second = stops.publish_stop(&SEAL).unwrap();
        let current = stops.issue(&SEAL, SECOND).expect("second issue");
        stops.publish_load(&SEAL);
        assert_eq!(stops.admits(&current), Ok(()));
        assert_eq!(stops.discharge(&SEAL, current).ok(), Some(SECOND));

        let spent = stops.admits(&stale).expect_err("one load, one discharge");
        assert_eq!(spent, DischargeRefusal::LoadSpent { receipt: first });
        assert!(
            spent.to_string().contains("already completed its crossing"),
            "refused for the spent load: {spent}"
        );
        let (refusal, stale) = stops.discharge(&SEAL, stale).expect_err("spent load");
        assert_eq!(refusal, spent);
        // Twice: the refusal changed nothing.
        assert_eq!(stops.admits(&stale), Err(spent));
        assert_eq!(stops.issuable(), Err(IssueRefusal::NotStopped));
        // The next stop of the loaded image is a stop like any other: the
        // stale receipt is stale against it, and it issues its own receipt.
        let third = stops.publish_stop(&SEAL).unwrap();
        assert!(third > second);
        assert_eq!(
            stops.admits(&stale),
            Err(DischargeRefusal::Stale {
                receipt: first,
                current: Some(third),
            })
        );
        assert_eq!(stops.issuable(), Ok(third));
        // A fresh load admits a retained receipt again.
        stops.publish_load(&SEAL);
        assert_eq!(stops.discharge(&SEAL, stale).ok(), Some(FIRST));
        assert_eq!(
            stops.issuable(),
            Err(IssueRefusal::NotStopped),
            "a load that discharged still holds no stop"
        );
    }

    #[test]
    fn decide_loaded_reschedule_covers_saveable_transient_off_leader_and_shutdown() {
        // Shutdown always preempts, regardless of save point or need_resched.
        for sp in [
            LeaderSavePoint::Saveable,
            LeaderSavePoint::DeferredTransient(TransientSaveReason::InFlightEvent),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::FaultStack),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::IstStack),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::SyscallPrologue),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::SuspendedRingOperation),
            LeaderSavePoint::DeferredTransient(TransientSaveReason::OffLeaderContext),
        ] {
            assert_eq!(
                decide_loaded_reschedule(true, false, sp),
                RescheduleDecision::PreemptNow
            );
            assert_eq!(
                decide_loaded_reschedule(true, true, sp),
                RescheduleDecision::PreemptNow
            );
            assert_eq!(
                decide_loaded_reschedule(false, false, sp),
                RescheduleDecision::Continue
            );
        }
        assert_eq!(
            decide_loaded_reschedule(false, true, LeaderSavePoint::Saveable),
            RescheduleDecision::PreemptNow
        );
        for transient in [
            TransientSaveReason::InFlightEvent,
            TransientSaveReason::FaultStack,
            TransientSaveReason::IstStack,
            TransientSaveReason::SyscallPrologue,
            TransientSaveReason::SuspendedRingOperation,
        ] {
            assert_eq!(
                decide_loaded_reschedule(
                    false,
                    true,
                    LeaderSavePoint::DeferredTransient(transient)
                ),
                RescheduleDecision::DeferAndEnrol(transient)
            );
        }
        assert_eq!(
            decide_loaded_reschedule(
                false,
                true,
                LeaderSavePoint::DeferredTransient(TransientSaveReason::OffLeaderContext)
            ),
            RescheduleDecision::Continue
        );
    }
}

/// Why a loaded carrier seat cannot save the lease leader's image at this
/// exact stop (#2991).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransientSaveReason {
    /// An architectural event (exception, interrupt, or NMI) is injected or
    /// pending on the stopped vCPU, or an interrupt shadow (`STI`/`MOV SS`) is
    /// active: detaching here would wipe `CR2` or strand the event on the
    /// physical CPU.
    InFlightEvent,
    /// Stopped on the per-CPU TSS `RSP0` fault stack or with an outer user
    /// fault frame still live (`fault_active != 0`).
    FaultStack,
    /// Stopped on a per-CPU IST emergency stack.
    IstStack,
    /// Stopped in Ring 0 with user `GS_BASE` still live (syscall/IRQ entry
    /// or exit prologue/epilogue outside kernel `swapgs`).
    SyscallPrologue,
    /// Stopped mid-operation inside the ring kernel (e.g. an EL1 COW fault).
    SuspendedRingOperation,
    /// The carrier is not currently running the lease leader's own context
    /// (another thread-group member, forked child, idle frame, or maintenance root).
    OffLeaderContext,
}

/// Whether the loaded lease leader can be saved and migrated from this exact
/// stop (#2991).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaderSavePoint {
    /// Reloadable user-mode or private-kernel-stack save point.
    Saveable,
    /// Non-saveable stop; a reschedule must defer to the next save point.
    DeferredTransient(TransientSaveReason),
}

impl LeaderSavePoint {
    pub const fn is_saveable(self) -> bool {
        matches!(self, Self::Saveable)
    }
}

/// Neutral reschedule verdict at a loaded carrier boundary (#2991).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RescheduleDecision {
    /// Save the loaded lease now and yield the carrier seat.
    PreemptNow,
    /// Keep the loaded lease for this entry, enrol a deferred reschedule kick
    /// so the guest surfaces immediately on leaving the transient window, and
    /// re-evaluate at the next stop.
    DeferAndEnrol(TransientSaveReason),
    /// Enter the guest normally (no reschedule owed, or off-leader context).
    Continue,
}

/// One ISA-neutral reschedule state transition for every loaded carrier lane
/// (#2991).
pub const fn decide_loaded_reschedule(
    shutdown_requested: bool,
    need_resched: bool,
    save_point: LeaderSavePoint,
) -> RescheduleDecision {
    if shutdown_requested {
        return RescheduleDecision::PreemptNow;
    }
    if !need_resched {
        return RescheduleDecision::Continue;
    }
    match save_point {
        LeaderSavePoint::Saveable => RescheduleDecision::PreemptNow,
        LeaderSavePoint::DeferredTransient(TransientSaveReason::OffLeaderContext) => {
            RescheduleDecision::Continue
        }
        LeaderSavePoint::DeferredTransient(reason) => RescheduleDecision::DeferAndEnrol(reason),
    }
}
