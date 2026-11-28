//! The wait ledger: ghost state that records every actor's waits, so the
//! harness checks I1 to I5 for every protocol the same way.
//!
//! It is also the model of the wait queue, and it owns every wait's epoch
//! (its revision), so an epoch only ever moves forward, by
//! [`WaitLedger::advance_to`]. A protocol's step calls the production pair the
//! ledger models: [`advance_to`](WaitLedger::advance_to) where production bumps
//! the queue's revision (passing the production value, so a reused or
//! decreasing revision is refused with [`Violation::RevisionReused`]), and
//! [`wake`](WaitLedger::wake) where it wakes the queue
//! ([`publish`](WaitLedger::publish) does both). The ledger never
//! wakes anyone on its own: a step that advances without waking leaves its
//! waiter parked on a moved epoch (I1, checked by
//! [`WaitLedger::check_wakes`]), and inside an accounted step every declared
//! [`Effects`] entry of a `Done` step must happen while no undeclared wait
//! may advance or wake (I1/I3/I4). A bare [`WaitLedger::wake`] between steps
//! is legal for adapters (such as loom) whose send is split from its
//! publication, but only to deliver a publication still owed a send: a
//! bare wake of a wait with none owed is
//! [`Violation::WakeWithoutPublication`] (I4, polling). It is plain data,
//! compared and hashed with the protocol's state.
//!
//! **Hardware waits follow the same rules** (a [`WaitId::hardware`] vector
//! has no exception): sending a vector is the wake of a publication on the
//! vector's wait, so the sender reports the publication first
//! ([`advance_to`](WaitLedger::advance_to) in the step that makes the work
//! visible, the wake when the vector is sent). A vector sent with nothing
//! published is a spurious interrupt, refused as polling, and a drain that
//! clears a pending vector changes protocol state but publishes nothing.
//!
//! The queue it models wakes everyone (wake-all). A wake-one queue, whose
//! woken waiter passes the wake on, is outside it: I1 as stated would call
//! the waiters it leaves parked lost. Such a protocol states its own
//! hand-off invariant until the ledger models it (#3198).

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::String;

use crate::{Class, Effect, Effects, Enrolment, InvariantId, ObjectId, OpKind, WaitId};

/// The waker [`WaitLedger::wake`] records outside any accounted step: an
/// adapter's split send.
pub const BETWEEN_STEPS: usize = usize::MAX;

/// Who advanced a wait: an actor's step, or an adapter between steps. Typed,
/// so no actor id aliases the between-step origin.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Advancer {
    Actor(usize),
    BetweenSteps,
}

/// The step that woke a parked actor.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Waker {
    pub actor: usize,
    pub kind: OpKind,
}

/// One parked actor.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Park {
    /// The wait it enrolled on.
    pub wait: WaitId,
    /// The epoch of the wait it observed before it parked.
    pub epoch: u64,
    /// The step whose wake claimed it, if one has.
    pub woken: Option<Waker>,
}

/// A ledger contract violation recorded when an adapter misuses a wait
/// revision.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Violation {
    /// [`WaitLedger::advance_to`] received a revision not strictly greater
    /// than the wait's current epoch.
    RevisionReused {
        wait: WaitId,
        last: u64,
        revision: u64,
    },
    /// [`WaitLedger::wake`] ran between steps on a wait with no publication
    /// owed a send: a spurious wake, which is polling (I4).
    WakeWithoutPublication { wait: WaitId },
}

impl Violation {
    fn into_broken(self) -> Broken {
        match self {
            Self::RevisionReused {
                wait,
                last,
                revision,
            } => (
                InvariantId::I1,
                format!(
                    "{self:?}: {wait:?} was at epoch {last}, and advance_to was given {revision}"
                ),
            ),
            Self::WakeWithoutPublication { wait } => (
                InvariantId::I4,
                format!("{self:?}: a send between steps woke {wait:?} with no publication owed"),
            ),
        }
    }
}

/// The ledger. See the module documentation.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct WaitLedger {
    /// Every wait's epoch; absent is zero.
    epochs: BTreeMap<WaitId, u64>,
    /// For each wait, the last revision each advancer wrote, so a rerun is
    /// paid only by someone else's advance (I4).
    advancers: BTreeMap<WaitId, BTreeMap<Advancer, u64>>,
    /// Waits advanced with no wake since: the publications whose send is
    /// still owed. A wake between steps must deliver one of them.
    unsent: BTreeSet<WaitId>,
    /// Every revision each wait has held past zero, so an observation must
    /// name one (a rerun citing a revision a jump skipped is unpaid).
    held: BTreeMap<WaitId, BTreeSet<u64>>,
    parked: BTreeMap<usize, Park>,
    closed: BTreeSet<WaitId>,
    corrupted: BTreeSet<ObjectId>,
    /// The stale observations each actor's reruns have been paid by: one
    /// observation pays one rerun.
    paid: BTreeMap<usize, BTreeSet<Enrolment>>,
    ended: bool,
    /// Sticky violation recorded by [`Self::advance_to`].
    violation: Option<Violation>,
    /// The step running now, for [`Waker`].
    stepping: Option<Waker>,
    /// The waits the running step advanced.
    advanced: BTreeSet<WaitId>,
    /// The waits the running step called [`Self::wake`] on, whether or not
    /// anyone was parked there: rule 4 judges the call, not its luck.
    called: BTreeSet<WaitId>,
}

/// A harness invariant the ledger found broken.
pub type Broken = (InvariantId, String);

/// What the explorer knows about one step, for [`WaitLedger::account`].
pub(crate) struct Facts {
    pub actor: usize,
    pub kind: OpKind,
    pub class: Class,
    /// The protocol state equals its value before the step.
    pub state_unchanged: bool,
    /// The step reads an object a `Corrupt` step corrupted.
    pub reads_corruption: bool,
    /// The step panicked (its class is then `Broken`).
    pub panic: Option<String>,
}

impl WaitLedger {
    /// `wait`'s epoch: what an actor observes before it decides to park.
    pub fn epoch(&self, wait: WaitId) -> u64 {
        self.epochs.get(&wait).copied().unwrap_or(0)
    }

    /// Any sticky [`Violation`] recorded on this ledger so far.
    pub fn violation(&self) -> Option<Violation> {
        self.violation
    }

    /// The production revision bump of `wait` ran, writing `revision`.
    /// Refuses a `revision` not strictly greater than `self.epoch(wait)` by
    /// recording [`Violation::RevisionReused`].
    pub fn advance_to(&mut self, wait: WaitId, revision: u64) {
        let last = self.epoch(wait);
        if revision <= last || self.violation.is_some() {
            self.violation.get_or_insert(Violation::RevisionReused {
                wait,
                last,
                revision,
            });
            return;
        }
        self.epochs.insert(wait, revision);
        self.held.entry(wait).or_default().insert(revision);
        let advancer = self
            .stepping
            .map_or(Advancer::BetweenSteps, |step| Advancer::Actor(step.actor));
        self.unsent.insert(wait);
        self.advancers
            .entry(wait)
            .or_default()
            .insert(advancer, revision);
        if self.stepping.is_some() {
            self.advanced.insert(wait);
        }
    }

    /// The production wake of `wait`'s queue ran: every actor parked on it
    /// is woken, by the step running now (or between steps, for adapters
    /// whose vector send is split from its publication).
    pub fn wake(&mut self, wait: WaitId) {
        let waker = self.stepping.unwrap_or(Waker {
            actor: BETWEEN_STEPS,
            kind: OpKind::Begin,
        });
        for park in self.parked.values_mut() {
            if park.wait == wait && park.woken.is_none() {
                park.woken = Some(waker);
            }
        }
        // A send between steps delivers an owed publication; one with
        // nothing owed wakes waiters to re-probe an unmoved condition.
        if self.stepping.is_none() && !self.unsent.contains(&wait) && self.violation.is_none() {
            self.violation = Some(Violation::WakeWithoutPublication { wait });
        }
        self.unsent.remove(&wait);
        if self.stepping.is_some() {
            self.called.insert(wait);
        }
    }

    /// A publication of `wait`: [`advance_to`](Self::advance_to), then
    /// [`wake`](Self::wake).
    pub fn publish(&mut self, wait: WaitId, revision: u64) {
        self.advance_to(wait, revision);
        self.wake(wait);
    }

    /// Whether `actor` may run: not parked, or woken.
    pub fn is_runnable(&self, actor: usize) -> bool {
        self.parked
            .get(&actor)
            .is_none_or(|park| park.woken.is_some())
    }

    /// Where `actor` is parked, if it is.
    pub fn parked(&self, actor: usize) -> Option<Park> {
        self.parked.get(&actor).copied()
    }

    /// Whether a step returned `Broken`: the world has ended.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Whether a `Corrupt` step has corrupted `object`.
    pub fn corrupted(&self, object: ObjectId) -> bool {
        self.corrupted.contains(&object)
    }

    /// The objects corrupted so far.
    pub fn corruptions(&self) -> impl Iterator<Item = ObjectId> + '_ {
        self.corrupted.iter().copied()
    }

    /// The step about to run, so a wake inside it records its waker.
    pub(crate) fn begin_step(&mut self, actor: usize, kind: OpKind) {
        self.stepping = Some(Waker { actor, kind });
        self.advanced.clear();
        self.called.clear();
    }

    /// Account one step and check the step-local invariants. `before` is
    /// the ledger as the step found it.
    pub(crate) fn account(&mut self, facts: Facts, before: &WaitLedger) -> Result<(), Broken> {
        let Facts {
            actor,
            kind,
            class,
            state_unchanged,
            reads_corruption,
            panic,
        } = facts;
        self.stepping = None;
        let advanced = core::mem::take(&mut self.advanced);
        let called = core::mem::take(&mut self.called);
        // Sticky: the ledger keeps the violation, so a later standalone
        // `check_wakes` on it still reports it.
        if let Some(violation) = self.violation {
            return Err(violation.into_broken());
        }
        // I5: broken is fatal, contention is not, per object.
        let broken = class == Class::Broken;
        if reads_corruption && !broken {
            return Err((
                InvariantId::I5,
                format!("actor {actor} read a corrupted object and answered {class:?}, not Broken"),
            ));
        }
        if broken && !reads_corruption {
            let what = panic.map_or_else(
                || String::from("answered Broken"),
                |why| format!("panicked ({why})"),
            );
            return Err((
                InvariantId::I5,
                format!("actor {actor}'s step reads no corrupted object, and it {what}"),
            ));
        }
        if broken {
            // A fatal step publishes, closes and wakes nothing: no effect is
            // in force for it (only a `Done` step's are), so any touch is
            // undeclared, even though the world ends here.
            if let Some(&wait) = advanced.iter().chain(called.iter()).next() {
                return Err((
                    InvariantId::I4,
                    format!(
                        "actor {actor}'s {kind:?} answered Broken after touching {wait:?}: \
                         undeclared effect on a fatal step"
                    ),
                ));
            }
            self.ended = true;
            self.parked.remove(&actor);
            return Ok(());
        }
        if matches!(class, Class::Rerun(_)) && (!advanced.is_empty() || !called.is_empty()) {
            return Err((
                InvariantId::I4,
                format!(
                    "actor {actor}'s {kind:?} reran while advancing or waking a wait: \
                     a self-funding rerun"
                ),
            ));
        }
        // Only a committed (`Done`) step's declared effects are in force.
        let effects = if class == Class::Done {
            kind.effects()
        } else {
            Effects::NONE
        };
        if let (OpKind::Corrupt(object), Class::Done) = (kind, class) {
            self.corrupted.insert(object);
        }
        self.parked.remove(&actor);
        match class {
            // The park is recorded at the epoch the actor observed, even one
            // a peer has since moved: that peer's wake may still be owed (a
            // send split from its publication). Whether it is delivered is
            // I1 in every state, judged by `check_wakes`, which the explorer
            // runs right after this step and an adapter runs at its end.
            Class::NotNow(Enrolment { wait, observed }) => {
                // An epoch the wait hasn't reached can't have been observed,
                // and a later wake would erase the evidence.
                let now = self.epoch(wait);
                if observed > now {
                    return Err((
                        InvariantId::I1,
                        format!(
                            "actor {actor} parked on {wait:?} citing epoch {observed}; the wait is \
                             at {now}, so no step could have observed it"
                        ),
                    ));
                }
                if !state_unchanged || !advanced.is_empty() {
                    return Err((
                        InvariantId::I4,
                        format!("actor {actor}'s \"not now\" on {wait:?} changed the state"),
                    ));
                }
                if self.closed.contains(&wait) {
                    return Err((
                        InvariantId::I3,
                        format!("actor {actor} parked on {wait:?} after its close"),
                    ));
                }
                self.parked.insert(
                    actor,
                    Park {
                        wait,
                        epoch: observed,
                        woken: None,
                    },
                );
            }
            Class::Rerun(enrolment @ Enrolment { wait, observed }) => {
                let now = before.epoch(wait);
                if observed >= now {
                    return Err((
                        InvariantId::I4,
                        format!(
                            "actor {actor} reran on {wait:?} observed at epoch {observed}, while \
                             the wait was at epoch {now}: an observation must be strictly older"
                        ),
                    ));
                }
                // Observation provenance: the cited epoch is one the wait
                // held. After a jump from 0 to 3, revisions 1 and 2 were
                // never observable.
                if observed != 0
                    && !before
                        .held
                        .get(&wait)
                        .is_some_and(|held| held.contains(&observed))
                {
                    return Err((
                        InvariantId::I4,
                        format!(
                            "actor {actor} reran on {wait:?} citing epoch {observed}, which the \
                             wait never held: an observation no step could have made"
                        ),
                    ));
                }
                // I4(d): a peer's publication pays, never the actor's own.
                let peer_advanced = before.advancers.get(&wait).is_some_and(|by| {
                    by.iter().any(|(&advancer, &revision)| {
                        advancer != Advancer::Actor(actor) && revision > observed
                    })
                });
                if !peer_advanced {
                    return Err((
                        InvariantId::I4,
                        format!(
                            "actor {actor} reran on {wait:?} observed at epoch {observed}, but \
                             only its own publications moved the wait since: a self-funded rerun"
                        ),
                    ));
                }
                if !self.paid.entry(actor).or_default().insert(enrolment) {
                    return Err((
                        InvariantId::I4,
                        format!(
                            "actor {actor} reran again on its observation of {wait:?} at epoch \
                             {observed}: one stale observation pays one rerun"
                        ),
                    ));
                }
            }
            Class::Done | Class::Answer(_) | Class::Broken => {}
        }
        // Rule 4: no undeclared wait advanced, or had its wake called, inside
        // this step (an empty queue's wake included). It subsumes the
        // spurious wake: a wake of a wait the step neither publishes (a
        // declared publication must advance, checked below) nor closes is
        // undeclared, so its waiter would re-probe an unmoved epoch.
        if let Some(&wait) = advanced
            .iter()
            .chain(called.iter())
            .find(|&&wait| !effects.touches(wait))
        {
            return Err((
                InvariantId::I4,
                format!(
                    "actor {actor}'s {kind:?} ({class:?}) touched undeclared wait {wait:?} \
                     (declared {effects:?}): undeclared effect"
                ),
            ));
        }
        // A committed publication that changes no protocol state is a
        // heartbeat: it wakes waiters to re-probe an unchanged condition
        // (I4, polling), and each tick also hides a stranded waiter.
        if class == Class::Done
            && state_unchanged
            && let Some(wait) = effects.iter().find_map(|effect| match effect {
                Effect::Publish(wait) => Some(wait),
                Effect::Close(_) => None,
            })
        {
            return Err((
                InvariantId::I4,
                format!(
                    "actor {actor}'s committed {kind:?} published {wait:?} and changed nothing: \
                     a heartbeat"
                ),
            ));
        }
        // Only a committed step publishes or closes: a "not now" close
        // closes nothing, and every declared effect must happen.
        if class == Class::Done {
            for effect in effects.iter() {
                match effect {
                    Effect::Publish(wait) if !advanced.contains(&wait) => {
                        return Err((
                            InvariantId::I1,
                            format!(
                                "actor {actor}'s committed {kind:?} left {wait:?} at epoch {}",
                                self.epoch(wait)
                            ),
                        ));
                    }
                    Effect::Close(wait) => {
                        self.closed.insert(wait);
                        if let Some((&waiter, _)) = self
                            .parked
                            .iter()
                            .find(|(_, park)| park.wait == wait && park.woken.is_none())
                        {
                            return Err((
                                InvariantId::I3,
                                format!("the close of {wait:?} left actor {waiter} parked"),
                            ));
                        }
                    }
                    Effect::Publish(_) => {}
                }
            }
        }
        Ok(())
    }

    /// I1, in every state: no parked actor's wait moved past the epoch it
    /// parked at without a wake for it. Adapters without an enabled-op
    /// list (such as a loom execution's end check) call this directly.
    pub fn check_wakes(&self) -> Result<(), Broken> {
        if let Some(violation) = self.violation {
            return Err(violation.into_broken());
        }
        for (&actor, park) in &self.parked {
            let now = self.epoch(park.wait);
            if park.woken.is_none() && now != park.epoch {
                return Err((
                    InvariantId::I1,
                    format!(
                        "actor {actor} parked on {:?} at epoch {}; it is at {now} and no wake is pending",
                        park.wait, park.epoch
                    ),
                ));
            }
        }
        Ok(())
    }

    /// I4, at quiescence (a live world with no runnable operation): no
    /// actor may be left parked with no wake pending. A world a legal
    /// `Broken` ended owes no one a wake.
    pub(crate) fn check_quiescent(&self) -> Result<(), Broken> {
        if self.ended {
            return Ok(());
        }
        for (&actor, park) in &self.parked {
            if park.woken.is_none() {
                return Err((
                    InvariantId::I4,
                    format!(
                        "actor {actor} is parked on {:?} at epoch {} with no wake pending, \
                         and no operation is runnable: a lost wakeup or deadlock",
                        park.wait, park.epoch
                    ),
                ));
            }
        }
        Ok(())
    }
}
