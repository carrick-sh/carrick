//! A parked anonymous call's reprobe against an owed-return settlement in
//! flight (#3260).
//!
//! One MM's reservation root is a lock. A settlement doorbell's claim is a
//! word in the shared table: a claimant takes it under the root
//! (`claim_return_settlement`), and the carrier's epilogue releases it
//! without the root (`release_return_settlement`) and then publishes the
//! MM's `Reservations` release. Every root guard locked through the zone's
//! release venue publishes `Reservations` when it drops, so that a call
//! whose root lock met `Busy` reruns.
//!
//! A conflicting anonymous call parked on its MM reprobes through
//! `coordinate_anonymous_edit_wait`: it observes `Reservations`, probes
//! (`probe_parked_anonymous_edit`, or `drive_return_settlement` on its
//! first lap), and parks on what it observed. Main's probe locks the root,
//! finds the claim held, answers `Reservations` and drops the root, and
//! that drop publishes the very release the call observed: the park sees
//! `Changed`, and the call reprobes until the settlement ends, waking
//! every other waiter of the MM on each lap.
//!
//! The model's steps are those production calls. A peer (actor 0) claims
//! the settlement under the root once and releases it once. Two calls
//! (actors 1 and 2) each overlap the owed return, so each needs it
//! settled: a call that finds no claim and nothing settled drives the
//! settlement itself, as `drive_return_settlement` does. Each call's lap is
//! split where production can be interleaved: the observation and the
//! claim check, the root lock, the classification under the root (and its
//! drop), and the park's recheck.
//!
//! The correct construction checks the claim word lock-free, before it
//! takes the editor or the root: a held claim parks the call on
//! `Reservations` with nothing taken and nothing published, and the
//! claim's release is the publication that wakes it. Three rejected
//! constructions are seeded mutants, with the release that forgets to
//! publish:
//!
//! - **`UnderRootOnly`** (main): the claim is read only under the root, and
//!   the park cites the observation before the probe; the probe's own root
//!   drop moved it, so the rerun is self-funded (I4).
//! - **`ReobserveAfterUnlock`**: as main, but the park re-observes after
//!   the root drop. No self-funded rerun, but two calls wake each other on
//!   every lap while the claim stays held: an unbounded reprobe cycle,
//!   killed by the lap bound.
//! - **`WaitersBit`**: a root drop publishes only when a contended locker
//!   set a waiters bit. A call that classifies while its peer contends
//!   still funds its own rerun (I4).
//! - **`SilentRelease`**: the epilogue releases the claim and publishes
//!   nothing: a call parked on it is never woken (I1).
//! - **`PublishBeforeRelease`**: the epilogue publishes, then clears the
//!   word: a call that observes between the two reads the claim held and
//!   sleeps on an observation nothing moves again (I1).
//! - **`CheckBeforeObserve`**: the probe reads the claim word before the
//!   coordinator samples the revision: a claimant's root drop between the
//!   two lands before the sample, so the call's own root drop is all that
//!   moves what it cites (I4, self-funded).
//!
//! The two orders the check depends on are separate steps, so the
//! explorer interleaves peers between them: the epilogue clears the word,
//! then publishes; the coordinator samples the revision, then the probe
//! reads the word.
//!
//! The correct protocol is explored to closure, so its liveness is judged,
//! and its state count is pinned.

use std::vec::Vec;

use crate::explore::{Bound, Coverage, Protocol, explore, mutants_killed, replay_line};
use crate::ledger::WaitLedger;
use crate::{Class, Effects, InvariantId, ObjectId, OpKind, WaitId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mutant {
    UnderRootOnly,
    ReobserveAfterUnlock,
    WaitersBit,
    SilentRelease,
    PublishBeforeRelease,
    CheckBeforeObserve,
}
crate::mutants!(Mutant {
    UnderRootOnly,
    ReobserveAfterUnlock,
    WaitersBit,
    SilentRelease,
    PublishBeforeRelease,
    CheckBeforeObserve,
});

use crate::Mutant as _;
use crate::mutant;

/// The MM's `Reservations` cause.
const RESERVATIONS: WaitId = WaitId::software(1);
const PEER: usize = 0;
const CALLS: usize = 2;
/// Wakes one call may take while the claim word stays the same. A held
/// claim's waiter parks without touching the root, so only a call that
/// locked the root in the gap before a claim appeared publishes during it,
/// once: one wake. A free claim's waiters wait on the root lock, and each
/// lock holder that does not settle leaves at most one more. Two bounds
/// both; a reprobe cycle exceeds any.
const LAP_BOUND: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Holder {
    Peer,
    Call(usize),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Peer {
    Idle,
    Claimed,
    /// The epilogue's first half is done: the word cleared (or, under
    /// `PublishBeforeRelease`, the release published).
    Half,
    Released,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    /// The coordinator's observation is next.
    Observe,
    /// Observed at `seen` (or, under `CheckBeforeObserve`, read the claim
    /// word as `held`); the probe's claim check is next.
    Check { seen: u64, held: bool },
    /// Observed at `seen`; the root lock is next.
    Lock { seen: u64 },
    /// Holds the root; the classification and the root's drop are next.
    Held { seen: u64 },
    /// Answered `Reservations` with the root dropped; the park's recheck
    /// of `cite` is next.
    Parking { cite: u64 },
    /// Holds the claim it took; its doorbell settles and releases it.
    Driving,
    /// Its replay is served.
    Served,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct Mm {
    root: Option<Holder>,
    /// `WaitersBit` only: a locker met the root held.
    waiters: bool,
    claim: Option<Holder>,
    settled: bool,
    peer: Peer,
    revision: u64,
    calls: [Phase; CALLS],
    /// Wakes each call took since the claim word last changed.
    laps: [u8; CALLS],
    parked_on_claim_woken: bool,
    gap_rerun: bool,
    drove: bool,
    lock_woken: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Op {
    /// The peer claims under the root, and drops it.
    Claim {
        publish: bool,
    },
    /// The peer's epilogue, first half: the word cleared.
    Release,
    /// The peer's epilogue, second half: `Reservations` published.
    ReleasePublish,
    Observe(usize),
    Check(usize),
    Lock(usize),
    /// `WaitersBit` only: a locker that met the root held sets the bit.
    Contend(usize),
    Classify {
        call: usize,
        publish: bool,
    },
    Park(usize),
    Drive(usize),
}

#[derive(Debug)]
pub(super) enum Violation {
    /// A call took more than [`LAP_BOUND`] wakes while the claim word
    /// stayed the same: a reprobe cycle.
    ReprobeCycle,
    /// The root's holder and the phases disagree.
    RootOwner,
    RevisionOverflow,
}

pub(super) struct SettlementWait;

impl SettlementWait {
    /// One `Reservations` publication: the revision moves, and every
    /// parked call replays from its observation.
    fn publish(s: &mut Mm, ledger: &mut WaitLedger) -> Result<(), Violation> {
        let next = s
            .revision
            .checked_add(1)
            .ok_or(Violation::RevisionOverflow)?;
        s.revision = next;
        ledger.advance_to(RESERVATIONS, next);
        for call in 0..CALLS {
            if let Some(park) = ledger.parked(call + 1)
                && park.woken.is_none()
            {
                if matches!(s.calls[call], Phase::Check { .. }) && s.claim.is_some() {
                    s.parked_on_claim_woken = true;
                }
                if matches!(s.calls[call], Phase::Lock { .. }) {
                    s.lock_woken = true;
                }
                s.calls[call] = Phase::Observe;
                s.laps[call] = s.laps[call].saturating_add(1);
            }
        }
        ledger.wake(RESERVATIONS);
        Ok(())
    }

    fn claim_changed(s: &mut Mm) {
        s.laps = [0; CALLS];
    }

    /// The park's recheck of what it cites (`park_object_rechecked`):
    /// moved, and the coordinator reruns; else it parks.
    fn park(s: &mut Mm, call: usize, cite: u64, ledger: &WaitLedger) -> Class {
        if ledger.epoch(RESERVATIONS) > cite {
            s.calls[call] = Phase::Observe;
            Class::Rerun(RESERVATIONS.at(cite))
        } else {
            Class::NotNow(RESERVATIONS.at(cite))
        }
    }

    fn checks_claim_first() -> bool {
        !mutant::is(Mutant::UnderRootOnly)
            && !mutant::is(Mutant::ReobserveAfterUnlock)
            && !mutant::is(Mutant::WaitersBit)
    }

    /// Whether a root guard's drop publishes `Reservations` now.
    fn drop_publishes(s: &Mm) -> bool {
        !mutant::is(Mutant::WaitersBit) || s.waiters
    }

    fn unlock(s: &mut Mm, publish: bool, ledger: &mut WaitLedger) -> Result<(), Violation> {
        s.root = None;
        s.waiters = false;
        if publish {
            Self::publish(s, ledger)?;
        }
        Ok(())
    }

    fn effects(publish: bool) -> Effects {
        if publish {
            Effects::publish(RESERVATIONS)
        } else {
            Effects::NONE
        }
    }
}

impl Protocol for SettlementWait {
    type State = Mm;
    type Op = Op;
    type Violation = Violation;
    const NAME: &'static str = "settlement-wait";

    fn nonblocking(&self, _: Op) -> bool {
        // An anonymous mmap's caller never asked not to wait.
        false
    }

    fn init(&self) -> Mm {
        Mm {
            root: None,
            waiters: false,
            claim: None,
            settled: false,
            peer: Peer::Idle,
            revision: 0,
            calls: [Phase::Observe; CALLS],
            laps: [0; CALLS],
            parked_on_claim_woken: false,
            gap_rerun: false,
            drove: false,
            lock_woken: false,
        }
    }

    fn enabled(&self, s: &Mm, out: &mut Vec<Op>) {
        match s.peer {
            Peer::Idle if s.root.is_none() && s.claim.is_none() && !s.settled => {
                out.push(Op::Claim {
                    publish: Self::drop_publishes(s),
                });
            }
            Peer::Claimed => out.push(Op::Release),
            Peer::Half => out.push(Op::ReleasePublish),
            Peer::Idle | Peer::Released => {}
        }
        for (call, phase) in s.calls.iter().enumerate() {
            match phase {
                Phase::Observe => out.push(Op::Observe(call)),
                Phase::Check { .. } => out.push(Op::Check(call)),
                Phase::Lock { .. } => {
                    if mutant::is(Mutant::WaitersBit) && s.root.is_some() && !s.waiters {
                        out.push(Op::Contend(call));
                    } else {
                        out.push(Op::Lock(call));
                    }
                }
                Phase::Held { .. } => out.push(Op::Classify {
                    call,
                    publish: Self::drop_publishes(s),
                }),
                Phase::Parking { .. } => out.push(Op::Park(call)),
                Phase::Driving => out.push(Op::Drive(call)),
                Phase::Served => {}
            }
        }
    }

    fn actor(&self, op: Op) -> usize {
        match op {
            Op::Claim { .. } | Op::Release | Op::ReleasePublish => PEER,
            Op::Observe(call)
            | Op::Check(call)
            | Op::Lock(call)
            | Op::Contend(call)
            | Op::Classify { call, .. }
            | Op::Park(call)
            | Op::Drive(call) => call + 1,
        }
    }

    fn kind(&self, op: Op) -> OpKind {
        match op {
            Op::Claim { publish } => OpKind::Commit(Self::effects(publish)),
            // The half that publishes is the one the explorer drains.
            Op::Release if mutant::is(Mutant::PublishBeforeRelease) => {
                OpKind::Finish(Effects::publish(RESERVATIONS))
            }
            Op::Release => OpKind::Begin,
            Op::ReleasePublish
                if mutant::is(Mutant::SilentRelease)
                    || mutant::is(Mutant::PublishBeforeRelease) =>
            {
                OpKind::Finish(Effects::NONE)
            }
            Op::ReleasePublish => OpKind::Finish(Effects::publish(RESERVATIONS)),
            Op::Observe(_) | Op::Check(_) | Op::Lock(_) | Op::Contend(_) | Op::Park(_) => {
                OpKind::Begin
            }
            Op::Classify { publish, .. } => OpKind::Finish(Self::effects(publish)),
            Op::Drive(_) => OpKind::Finish(Effects::publish(RESERVATIONS)),
        }
    }

    fn step(&self, s: &mut Mm, op: Op, ledger: &mut WaitLedger) -> Result<Class, Violation> {
        Ok(match op {
            Op::Claim { publish } => {
                s.claim = Some(Holder::Peer);
                s.peer = Peer::Claimed;
                Self::claim_changed(s);
                // The claimant's root guard drops after the claim.
                s.root = Some(Holder::Peer);
                Self::unlock(s, publish, ledger)?;
                Class::Done
            }
            Op::Release => {
                s.peer = Peer::Half;
                if mutant::is(Mutant::PublishBeforeRelease) {
                    Self::publish(s, ledger)?;
                } else {
                    s.claim = None;
                    s.settled = true;
                    Self::claim_changed(s);
                }
                Class::Done
            }
            Op::ReleasePublish => {
                s.peer = Peer::Released;
                if mutant::is(Mutant::PublishBeforeRelease) {
                    s.claim = None;
                    s.settled = true;
                    Self::claim_changed(s);
                } else if !mutant::is(Mutant::SilentRelease) {
                    Self::publish(s, ledger)?;
                }
                Class::Done
            }
            Op::Observe(call) => {
                // The coordinator samples the revision (or, under
                // `CheckBeforeObserve`, the probe reads the word first).
                s.calls[call] = Phase::Check {
                    seen: ledger.epoch(RESERVATIONS),
                    held: s.claim.is_some(),
                };
                Class::Done
            }
            Op::Check(call) => {
                let Phase::Check { seen, held } = s.calls[call] else {
                    unreachable!("a check follows an observation");
                };
                let (seen, held) = if mutant::is(Mutant::CheckBeforeObserve) {
                    (ledger.epoch(RESERVATIONS), held)
                } else {
                    (seen, s.claim.is_some())
                };
                if Self::checks_claim_first() && held {
                    // Nothing taken, nothing published: the claim's
                    // release is the wake. The park rechecks what it
                    // cites, so a claimant's root drop since the sample
                    // reruns the call (the claimant pays).
                    return Ok(Self::park(s, call, seen, ledger));
                }
                s.calls[call] = Phase::Lock { seen };
                Class::Done
            }
            Op::Lock(call) => {
                let Phase::Lock { seen } = s.calls[call] else {
                    unreachable!("a lock follows an observation");
                };
                if s.root.is_none() {
                    s.root = Some(Holder::Call(call));
                    s.calls[call] = Phase::Held { seen };
                    Class::Done
                } else {
                    // `lock_root` met `Busy`: park on the holder's drop.
                    Self::park(s, call, seen, ledger)
                }
            }
            Op::Contend(_) => {
                s.waiters = true;
                Class::Done
            }
            Op::Classify { call, publish } => {
                let Phase::Held { seen } = s.calls[call] else {
                    unreachable!("a classification holds the root");
                };
                if s.settled {
                    s.calls[call] = Phase::Served;
                } else if s.claim.is_some() {
                    if s.claim == Some(Holder::Peer) && s.revision > seen {
                        s.gap_rerun = true;
                    }
                    let cite = if mutant::is(Mutant::ReobserveAfterUnlock) {
                        None
                    } else {
                        Some(seen)
                    };
                    Self::unlock(s, publish, ledger)?;
                    s.calls[call] = Phase::Parking {
                        cite: cite.unwrap_or(ledger.epoch(RESERVATIONS)),
                    };
                    return Ok(Class::Done);
                } else {
                    // No settlement in flight: this call drives one.
                    s.claim = Some(Holder::Call(call));
                    Self::claim_changed(s);
                    s.calls[call] = Phase::Driving;
                    s.drove = true;
                }
                Self::unlock(s, publish, ledger)?;
                Class::Done
            }
            Op::Park(call) => {
                let Phase::Parking { cite } = s.calls[call] else {
                    unreachable!("a park follows a classification");
                };
                Self::park(s, call, cite, ledger)
            }
            Op::Drive(call) => {
                // The doorbell settles at the carrier, whose epilogue
                // releases the claim and publishes.
                s.claim = None;
                s.settled = true;
                s.calls[call] = Phase::Served;
                Self::claim_changed(s);
                Self::publish(s, ledger)?;
                Class::Done
            }
        })
    }

    fn check(&self, s: &Mm) -> Result<(), Violation> {
        for (call, phase) in s.calls.iter().enumerate() {
            if matches!(phase, Phase::Held { .. }) != (s.root == Some(Holder::Call(call))) {
                return Err(Violation::RootOwner);
            }
            if s.laps[call] > LAP_BOUND {
                return Err(Violation::ReprobeCycle);
            }
        }
        if s.root == Some(Holder::Peer) {
            return Err(Violation::RootOwner);
        }
        Ok(())
    }

    fn invariant(&self, violation: &Violation) -> &'static str {
        match violation {
            Violation::ReprobeCycle => "reprobe-cycle",
            Violation::RootOwner => "root-owner",
            Violation::RevisionOverflow => "revision-overflow",
        }
    }

    fn reads(&self, _: &Mm, _: Op, _: ObjectId) -> bool {
        // No adversarial corruption in this model.
        false
    }

    fn reached(&self, s: &Mm, _: &WaitLedger, coverage: &mut Coverage) {
        if s.parked_on_claim_woken {
            coverage.note("parked on the held claim, then woken");
        }
        if s.gap_rerun {
            coverage.note("a claim taken in the probe's gap met under the root");
        }
        if s.drove {
            coverage.note("a call drove the settlement itself");
        }
        if s.lock_woken {
            coverage.note("parked on the held root, then woken by its drop");
        }
        if s.calls.iter().all(|phase| *phase == Phase::Served) {
            coverage.note("both calls served");
        }
        if s.peer == Peer::Released && s.calls.iter().all(|phase| *phase == Phase::Served) {
            coverage.note("both calls served after the peer's settlement");
        }
    }
}

/// Past the longest trace of the correct protocol.
const CLOSED_DEPTH: usize = 48;

#[test]
fn the_settlement_wait_closes_live_with_its_known_state_count_and_coverage() {
    let report = explore(&SettlementWait, Bound::depth(CLOSED_DEPTH))
        .expect("the settlement-wait protocol keeps I1 to I5");
    std::println!(
        "settlement-wait: {} states, {} transitions, {} quiescent; coverage {:?}",
        report.states,
        report.transitions,
        report.quiescent,
        report.coverage.shapes().collect::<Vec<_>>()
    );
    assert!(report.liveness_judged(), "{report:?}");
    for shape in [
        "parked on the held claim, then woken",
        "a claim taken in the probe's gap met under the root",
        "a call drove the settlement itself",
        "parked on the held root, then woken by its drop",
        "both calls served",
        "both calls served after the peer's settlement",
    ] {
        assert!(report.coverage.has(shape), "missing coverage: {shape}");
    }
    assert_eq!(
        (report.states, report.quiescent),
        (SETTLEMENT_WAIT_STATES, SETTLEMENT_WAIT_QUIESCENT),
        "the known answer moved"
    );
}

/// The closed protocol's distinct states and quiescent states. A pin: a
/// change that moves either must say why.
const SETTLEMENT_WAIT_STATES: usize = 12641;
const SETTLEMENT_WAIT_QUIESCENT: usize = 664;

#[test]
fn each_rejected_settlement_wait_is_killed_by_its_invariant_at_its_shortest_depth() {
    let cases = [
        (
            Mutant::UnderRootOnly,
            Mutant::UnderRootOnly.name(),
            InvariantId::I4,
        ),
        (
            Mutant::ReobserveAfterUnlock,
            Mutant::ReobserveAfterUnlock.name(),
            InvariantId::Protocol("reprobe-cycle"),
        ),
        (
            Mutant::WaitersBit,
            Mutant::WaitersBit.name(),
            InvariantId::I4,
        ),
        (
            Mutant::SilentRelease,
            Mutant::SilentRelease.name(),
            InvariantId::I1,
        ),
        (
            Mutant::PublishBeforeRelease,
            Mutant::PublishBeforeRelease.name(),
            InvariantId::I1,
        ),
        (
            Mutant::CheckBeforeObserve,
            Mutant::CheckBeforeObserve.name(),
            InvariantId::I4,
        ),
    ];
    assert_eq!(cases.len(), Mutant::ALL.len());
    let found = mutants_killed(&cases, |which| {
        mutant::with(which, || {
            explore(&SettlementWait, Bound::depth(CLOSED_DEPTH))
        })
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for counterexample in &found {
        std::println!("{counterexample:?}");
        let line = counterexample.replay_line();
        let replayed = replay_line::<SettlementWait, Mutant>(&SettlementWait, &line);
        if let Err(replayed) = replayed {
            assert_eq!(replayed.invariant, counterexample.invariant);
        }
    }
    let lengths: Vec<usize> = found.iter().map(|c| c.trace.len()).collect();
    assert_eq!(
        lengths, SETTLEMENT_WAIT_KILL_LENGTHS,
        "the shortest kills moved"
    );
}

/// Each rejected construction's shortest kill. Derived by hand before the
/// first run with one observe-and-check step, then measured; splitting the
/// coordinator's sample from the probe's read (and the epilogue's clear
/// from its publish) adds one step to each:
/// - UnderRootOnly: the peer claims, a call observes, checks nothing,
///   locks, classifies (its drop publishes), and its park reruns on its
///   own publication: 6 (I4, self-funded);
/// - ReobserveAfterUnlock: the two calls alternate root holds while the
///   claim stays held, each drop waking the other, until one call takes
///   its third wake on one claim word: 28 (reprobe-cycle);
/// - WaitersBit: the peer claims (no waiter, no publication), both calls
///   observe, one locks, the other sets the bit, and the holder classifies
///   (its drop publishes for the bit) and its park reruns on its own
///   publication: 9 (I4);
/// - SilentRelease: the peer claims, a call observes and parks on the
///   claim, the release clears it and publishes nothing: 4 (I1, R1: the
///   parked call's check now answers, and nothing wakes it);
/// - PublishBeforeRelease: the peer claims and publishes first, a call
///   observes after the publication and parks on the still-held claim,
///   and the clear publishes nothing: 5 (I1);
/// - CheckBeforeObserve: a call reads the word free, the peer claims (its
///   drop publishes), the call samples after that, locks, meets the claim
///   under the root and parks citing a revision only its own drop moved:
///   6 (I4, self-funded).
const SETTLEMENT_WAIT_KILL_LENGTHS: [usize; 6] = [6, 28, 9, 4, 5, 6];
