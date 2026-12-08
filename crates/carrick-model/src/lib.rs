//! One model-check harness for Carrick's "not now" protocols (#3061, H0).
//!
//! The protocols that keep producing race P0s (the scheduler's idle and wake
//! pass, the enrol-then-probe object waits, fault settlement against sibling
//! edits, and the memory-ownership core) share one shape: an operation is
//! done, is "not now" and waits on a named release, reruns because its
//! observation went stale, answers the caller, or finds a broken invariant.
//! This crate gives them one vocabulary for that shape and one way to check
//! it, so each protocol models its own production calls and the harness, not
//! the protocol's author, checks the waits.
//!
//! - **Always compiled, `no_std`, no alloc:** [`Class`] (with its
//!   [`Enrolment`] and [`Answer`]), [`Verdict`], [`WaitId`], [`ObjectId`],
//!   [`InvariantId`], [`OpKind`] (with [`Effects`], [`EffectsFull`] and
//!   [`Effect`]), [`Step`] and the named stop points ([`StopPoint`],
//!   [`Stops`]). Production outcome types implement [`Verdict`] in their own
//!   crates, with an exhaustive match, so a new variant fails to compile
//!   until it is classified.
#![cfg_attr(
    any(test, feature = "std"),
    doc = " - **`std` feature (dev-dependencies only):** the breadth-first \
           [`explore`](explore::explore) over a [`Protocol`](explore::Protocol), \
           the [`WaitLedger`](ledger::WaitLedger) (with \
           [`Violation::RevisionReused`](ledger::Violation::RevisionReused) and \
           [`WaitLedger::check_wakes`](ledger::WaitLedger::check_wakes)) that \
           checks I1 to I5, the shortest \
           [`Counterexample`](explore::Counterexample) with a replay line that \
           names its mutant and drain bound \
           ([`replay_line`](explore::replay_line), `CARRICK_MODEL_REPLAY`), and \
           the seeded-[`mutant`] runner ([`mutants!`] declares the enum)."
)]
#![cfg_attr(
    not(any(test, feature = "std")),
    doc = " - **`std` feature (dev-dependencies only):** the breadth-first \
           `explore::explore` over a `Protocol`, the `ledger::WaitLedger` (with \
           `Violation::RevisionReused` and `WaitLedger::check_wakes`) that \
           checks I1 to I5, the shortest `Counterexample` with a replay line \
           that names its mutant and drain bound (`replay_line`, \
           `CARRICK_MODEL_REPLAY`), and the seeded-`mutant` runner (`mutants!` \
           declares the enum)."
)]
//!
//! Everything is generic: no `dyn`, so a venue that implements [`Stops`] in
//! a small CPL0 or EL1 frame pays nothing for it.
//!
//! ## Checker contracts and bounds
//!
//! - **I1 by the wait's condition (R1).** After every step, `explore`
//!   re-runs each parked, unwoken actor's op on a clone (no accounting,
//!   panics caught): anything but "not now" (on any wait: a fresh probe may
//!   meet another busy resource first) means its condition changed with no
//!   wake for it, I1. A disabled op is re-run too. It skips an actor whose
//!   wait's epoch moved (`WaitLedger::check_wakes` judges that wake as
//!   owed), one with a kick in flight (a runnable peer `OpKind::Finish` on
//!   its wait that, run on a clone, wakes it), an op reading a corrupted
//!   object (I5 owns it), and a re-run that is `Broken`, panics or breaks a
//!   protocol invariant (judged when the op really runs). An op that reads
//!   two waits and parks on one is flagged when the other moves: it should
//!   have enrolled on both. Stated limit: a kick reached only through a
//!   chain (an unmask step, then the `Finish`) is not in flight, so R1
//!   rejects that correct protocol; model the chain's first step as the
//!   `Finish` (#3243).
//! - **Starvation under weak fairness (R4, I4), by fair cycles.** The
//!   checker assumes weak fairness of every op: in an infinite run, an op
//!   enabled from some point on runs again and again. A kick R1 counts as
//!   in flight excuses one state; whether it ever runs is a property of
//!   infinite runs, so after exploring, `explore` checks the explored
//!   graph's cycles. A counterexample is a cycle in the clean subgraph on
//!   which an actor stays parked and unwoken, its op would answer (R1's
//!   re-run is not "not now") in some node of the cycle, and the cycle is
//!   weakly fair: every op enabled in every node of it also runs on it.
//!   Fairness is judged on the clean subgraph, like R3: an op counts as
//!   enabled at a node only through an edge to a clean node, so an
//!   always-enabled `Corrupt` (or any op whose only successors are corrupted
//!   or ended worlds) constrains nothing. Fairness is per op label: two
//!   distinct ops are two constraints, and one op value is one, whatever
//!   state it carries. A waking kick enabled throughout rules a cycle out, because running
//!   it wakes the actor. So a kick withdrawn on the cycle (in one step or
//!   two), or two kicks of which one is always enabled but neither
//!   continuously, starve the waiter; a one-shot withdrawal of a moot kick
//!   and a hand-off to an equivalent kick do not, because neither is a
//!   cycle. Only the one-shot shape is accepted: a producer and a stealer
//!   that repeat forever (the item back, the kick cancelled, on every lap)
//!   form a fair cycle and are rejected. A cycle on which the condition never holds starves no one (R3
//!   judges a waiter whose work never comes). Checked per strongly
//!   connected component; a found cycle is a counterexample in a
//!   truncated run too, since every explored node has all its edges. The
//!   counterexample's trace is the shortest prefix to the cycle, and its
//!   message names one lap; like R3's, it is a whole-graph verdict, so
//!   `replay` of its path returns the prefix, not the counterexample.
//!   Stated limits: fairness is weak, never strong (an op enabled only
//!   intermittently need never run); a perpetual `Finish` that really
//!   wakes the waiter on every run excuses it in every state, so it masks
//!   R1 for that waiter, and such a protocol publishes forever and never
//!   closes, so it is never certified live (#3243).
//! - **Stranded waiters by reachability (R3, I4), and truncation.** In a
//!   closed exploration (`Report::truncated == 0`, so
//!   `Report::liveness_judged()`), an actor parked in a state from which no
//!   reachable state unparks it fails I4, whatever else keeps running:
//!   unwoken (a lost wakeup or deadlock) or woken with its op never enabled
//!   again (its answer never arrives); a non-ended quiescent state (no
//!   runnable op) is the special case, checked on every step even in a
//!   truncated run. R3 is judged on the corruption-free subgraph: a state
//!   holding any corruption (an ended world included) is neither a seed,
//!   a candidate nor traversed, so a reachable corruption excuses no
//!   stranded waiter in the states before it. R3's counterexample is a
//!   whole-graph verdict: its path replays to the stranded state, but
//!   `replay` judges steps, not reachability, so replaying an R3 path
//!   returns the trace, not the counterexample. R3 can be vacuous:
//!   `liveness_judged()` says the run closed, not that the clean subgraph
//!   is large; a protocol that corrupts on every path has almost nothing
//!   for R3 (or R4) to judge, so read it with the run's coverage.
//!   R1 also leaves a parked op whose re-run is `Broken`, panics or breaks
//!   a protocol invariant to the step that really runs it, so in a
//!   truncated run such an op the bound cut off is not judged. A run the
//!   depth bound cut off decides nothing past the bound: it certifies safety
//!   to its depth and reports `liveness_judged() == false`. A protocol whose
//!   epochs grow without bound (any publishing cycle, a livelock, an
//!   unbounded heartbeat that moves only its own revision) never closes, so its
//!   liveness is never certified; a protocol that needs a progress bound
//!   states it in its own `Protocol::check`. Beside both,
//!   `WaitLedger::check_wakes` checks I1 (no parked actor's wait moved past
//!   its observed epoch without a wake) with no op list, for adapters such
//!   as loom. Once a step ends the world (`Class::Broken`, or a caught
//!   panic), `Protocol::enabled` is never called on that state again.
//! - **Wakes and publications.** A park citing an epoch its wait hasn't
//!   reached is refused when it is accounted (I1). A wake between steps (a
//!   split send) must deliver a publication still owed one (an advance with
//!   no wake since): otherwise it is `Violation::WakeWithoutPublication`
//!   (I4, polling). In `explore`, a publication and its wake are one step:
//!   a protocol that splits them is checked through the ledger API, as an
//!   adapter is. A finite heartbeat (a one-shot publication that changes
//!   only its own revision, waking a waiter to re-park) is accepted: telling
//!   it from a coarse queue's broadcast needs a declared projection (#3243).
//! - **Observation timing: a stated limit.** The ledger cannot tell when an
//!   adapter took the observation a "not now" cites. A waiter that probes,
//!   lets a publication pass, and then enrols citing the new epoch without
//!   re-probing sleeps past available work until an unrelated publication
//!   wakes it, and the checker accepts that when such a wake is reachable
//!   (R1's re-run of the enrolling op answers "not now" again; R3 finds a
//!   wake). Adapters must observe in the step that reads the condition,
//!   before the read. Making the ledger the only issuer of observations
//!   (`ledger.observe(actor, w)`) closes this, together with attributing a
//!   between-step advance to its actor (today an adapter's own split
//!   publication pays its own rerun, and a rerun may cite a held revision
//!   it never observed): #3242.
//! - **The I2 retry contract.** When an operation returns
//!   `Class::Answer(Answer::Settled)`, the I2 drain explores every ordering
//!   of peers' runnable `OpKind::Finish` steps (up to `Bound::drain`) and
//!   retries the exact same `Op` wherever it is enabled, for that runnable
//!   actor, at the end of a drain order. That is an endpoint check: an `Op`
//!   one finish disables and a later one re-enables is retried. It fails I2 when that single retry step is immediately
//!   `Class::Done`. Adapters must keep `Op` identity stable across peer
//!   finishes; a success that requires another retry step (for example,
//!   `Class::Rerun` followed by a second step) is out of scope. An op the
//!   protocol doesn't declare non-blocking (`Protocol::nonblocking`) may
//!   never answer `Class::Answer(Answer::Declined)`: that is I2 at once.
//! - **Observation identity.** An observation is `(actor, wait, epoch)` for
//!   the whole trace: `Class::Rerun(w.at(e))` is admitted only if
//!   `e < ledger.epoch(w)` before the step, pays at most once per
//!   `(actor, w, e)` in a trace, may neither advance nor wake any wait, and
//!   is paid only by an advance of `w` past `e` by another actor (or
//!   between steps), never by the actor's own publication.
//!   An adapter with two outstanding observations of one wait at the same
//!   epoch under one actor must give them separate actor identities.
//!   A rerun must cite a revision the wait held: after a production jump
//!   from 0 to 100, an observation of any of 1 to 99 is refused. Which held
//!   revision the actor really observed is still the adapter's (#3242).
//! - **What the ledger observes of an effect.** A declared
//!   `Effect::Publish(w)` of a `Done` step must advance `w` inside the
//!   step; its wake may come later, between steps (a split send), and a
//!   waiter left unwoken is then I1 at `WaitLedger::check_wakes`. A declared
//!   `Effect::Close(w)` is recorded from the declaration and checked through
//!   its waiters (none stays parked, none parks later); the ledger can't
//!   see a production close happen.
//! - **Bounded-model assumptions.** Exploration and replay assume
//!   deterministic callbacks that terminate without side effects outside
//!   their `&mut` arguments, finite `enabled` operation lists in a fixed
//!   order per state (replay indexes into that list), and explicit
//!   exploration bounds (`Bound::depth` on trace length and `Bound::drain`
//!   on peer finishes per I2 check; exhausting `Bound::drain` fails I2
//!   rather than certifying a partial drain).
#![no_std]

#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(test)]
mod bank_window;
#[cfg(any(test, feature = "std"))]
pub mod explore;
#[cfg(test)]
mod fault_selection_custody;
#[cfg(test)]
mod fork_intent_handoff;
#[cfg(test)]
mod fork_stock_crossing;
#[cfg(test)]
mod host_signal_blocked_root;
#[cfg(test)]
mod itimer_real_deadline;
#[cfg(test)]
mod itimer_real_expiry;
#[cfg(test)]
mod kats;
#[cfg(test)]
mod kats_adversarial;
#[cfg(any(test, feature = "std"))]
pub mod ledger;
#[cfg(any(test, feature = "std"))]
pub mod loom_ledger;
#[cfg(any(test, feature = "std"))]
pub mod mutant;
#[cfg(test)]
mod ring_root_lifecycle;
#[cfg(test)]
mod service_park_slot;
pub mod service_park_view;
#[cfg(test)]
mod settlement_wait;
#[cfg(test)]
mod soft_pool;
#[cfg(test)]
mod soft_smp;
#[cfg(test)]
mod toy;
#[cfg(test)]
mod vfork_loan;

/// How one step of a protocol ended.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Class {
    /// The operation took effect.
    Done,
    /// Contention: the operation keeps its request, enrols on the wait's
    /// release, probes once and parks. Never an errno, never fatal. The
    /// [`Enrolment`] carries the epoch the actor actually observed, and the
    /// park is recorded there: a park on a stale observation is a lost
    /// wakeup (I1) unless a wake for it is still owed and delivered (a send
    /// split from its publication).
    NotNow(Enrolment),
    /// The operation's observation of the wait went stale: rerun now. The
    /// [`Enrolment`] is the observation it acted on; it is paid only if its
    /// epoch was strictly older than the wait's before this step, pays at
    /// most once per `(actor, wait, epoch)` in a trace, and the rerun step
    /// itself may neither advance nor wake any wait (I4).
    Rerun(Enrolment),
    /// A broken invariant (`Stale`, `Invalid`, `Quarantined`): fatal.
    Broken,
    /// The operation answered its caller (a Linux result, an errno).
    Answer(Answer),
}

/// Why an operation answered its caller instead of waiting.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Answer {
    /// The answer claims no peer's finish could change it (end of file,
    /// `ENOENT`). I2 judges it: if some drain order of peers' in-flight
    /// finishes leaves the same `Op` enabled and its immediate retry is
    /// `Done`, it refused contention.
    Settled,
    /// Linux's own answer to contention the caller asked not to wait on
    /// (`EAGAIN` under `O_NONBLOCK`, `EBUSY` from a trylock). Only an op the
    /// protocol declares non-blocking may answer it; from any other op it
    /// is I2.
    Declined,
}

/// A "not now"'s enrolment: the wait, and the epoch of it the actor
/// observed before it decided to park: the epoch read in the step that
/// reads the wait's condition, before that read (in production, the
/// `ObjectWaitSnapshot` taken before the probe, never one taken at
/// enrolment after it).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Enrolment {
    pub wait: WaitId,
    pub observed: u64,
}

/// A production outcome's class. Implement it in the outcome's own crate
/// with an exhaustive `match` and no wildcard arm.
pub trait Verdict {
    fn class(&self) -> Class;
}

impl Verdict for Class {
    fn class(&self) -> Class {
        *self
    }
}

/// What a wait's release is produced by.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum WaitKind {
    /// A software producer: a lock release, a publication, a close.
    Software,
    /// A hardware producer: an interrupt vector, a device completion.
    Hardware,
}

/// One wait a "not now" names: the release it enrols on. In production the
/// key is the wait-queue key and its epoch is `ObjectWaitSnapshot::revision`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WaitId {
    pub key: u64,
    pub kind: WaitKind,
}

impl WaitId {
    pub const fn software(key: u64) -> Self {
        Self {
            key,
            kind: WaitKind::Software,
        }
    }
    pub const fn hardware(key: u64) -> Self {
        Self {
            key,
            kind: WaitKind::Hardware,
        }
    }
    /// Enrol on this wait, having observed it at `observed`.
    pub const fn at(self, observed: u64) -> Enrolment {
        Enrolment {
            wait: self,
            observed,
        }
    }
}

/// One object a protocol's state holds, as far as corruption goes: a
/// `Corrupt` step names the one it corrupts, and a step reads a set of them
/// (I5 is per object).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ObjectId(pub u64);

/// The harness's own invariants. A protocol's own (`V1`, `G5`, `L2`, ...)
/// are [`InvariantId::Protocol`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum InvariantId {
    /// No lost wakeup: one parked on `(w, e)` sees `e(w) = e`, or a wake
    /// for it is pending; while it sees `e(w) = e` with no wake pending and
    /// no peer finish on `w` in flight, its op still answers "not now" on
    /// `w` (R1);
    /// every committed publication advances its wait's epoch to a strictly
    /// greater production revision.
    I1,
    /// No false refusal: a `Settled` answer refused contention if the same
    /// `Op` is enabled after some order of the peers' in-flight finishes and
    /// immediately retries as `Done`, and a drain that runs out of budget
    /// proves nothing, and fails; a `Declined` answer from an op not
    /// declared non-blocking is a refusal outright.
    I2,
    /// Every committed close of a wait wakes every actor enrolled on it
    /// before the close, and no later enrolment on the closed wait parks.
    I3,
    /// "Not now" never polls: it changes no protocol state and touches no
    /// wait; no reachable state (in a closed exploration; a quiescent one
    /// in any run) leaves an actor parked and unwoken with no reachable
    /// wake, and no weakly fair cycle starves a parked actor whose op would
    /// answer on it (R4); a committed publication changes protocol state (otherwise it
    /// is a heartbeat); inside an accounted step,
    /// only a committed step's declared [`Effects`] may advance a wait or
    /// call its wake, empty queue or not (so no wake is spurious, and a
    /// fatal step touches nothing); a `Rerun` neither advances nor wakes
    /// any wait, acts only on a strictly older observation that another
    /// actor's advance made stale, and each `(actor, wait, epoch)` pays at
    /// most one rerun per trace.
    I4,
    /// Broken is fatal and contention is not: a step is `Broken` (or
    /// panics) exactly when it reads a corrupted object.
    I5,
    /// The protocol's own invariant, by name.
    Protocol(&'static str),
}

/// One wait effect a committed step declares.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Effect {
    /// Publishes the wait's release: advances its epoch and wakes its queue.
    Publish(WaitId),
    /// Closes the wait: every waiter is woken and no later enrolment parks.
    Close(WaitId),
}

impl Effect {
    /// The wait this effect touches.
    pub const fn wait(self) -> WaitId {
        match self {
            Self::Publish(wait) | Self::Close(wait) => wait,
        }
    }
}

/// Returned by [`Effects::try_push`] when all [`Effects::MAX`] slots are full.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct EffectsFull;

/// Up to [`Self::MAX`] [`Effect`]s declared by one atomic [`OpKind::Finish`]
/// or [`OpKind::Commit`] step. Stored inline (`no_std`, no alloc); array
/// conversions exist only up to length four, so a fifth static entry fails to
/// compile, and [`Self::try_push`] returns [`Err`]`(`[`EffectsFull`]`)` rather
/// than dropping it.
#[derive(Clone, Copy, Default, Eq, Hash, PartialEq)]
pub struct Effects {
    entries: [Option<Effect>; Self::MAX],
    len: u8,
}

impl Effects {
    /// Fixed inline capacity of one atomic step's effect list.
    pub const MAX: usize = 4;

    /// No wait effects.
    pub const NONE: Self = Self::new();

    /// An empty effect list.
    pub const fn new() -> Self {
        Self {
            entries: [None; Self::MAX],
            len: 0,
        }
    }

    /// A single-effect list.
    pub const fn one(effect: Effect) -> Self {
        Self {
            entries: [Some(effect), None, None, None],
            len: 1,
        }
    }

    /// Single [`Effect::Publish`] on `wait`.
    pub const fn publish(wait: WaitId) -> Self {
        Self::one(Effect::Publish(wait))
    }

    /// Single [`Effect::Close`] on `wait`.
    pub const fn close(wait: WaitId) -> Self {
        Self::one(Effect::Close(wait))
    }

    /// Number of declared effects (`0..=4`).
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether no effects are declared.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append `effect`, or fail with [`EffectsFull`] if four are already held.
    pub const fn try_push(mut self, effect: Effect) -> Result<Self, EffectsFull> {
        let index = self.len as usize;
        if index >= Self::MAX {
            return Err(EffectsFull);
        }
        self.entries[index] = Some(effect);
        self.len += 1;
        Ok(self)
    }

    /// Iterate over the declared effects in order.
    pub fn iter(&self) -> impl Iterator<Item = Effect> + '_ {
        self.entries[..self.len()].iter().flatten().copied()
    }

    /// Whether any declared effect touches `wait`.
    pub fn touches(&self, wait: WaitId) -> bool {
        self.iter().any(|effect| effect.wait() == wait)
    }

    /// Whether [`Effect::Close`]`(wait)` is declared.
    pub fn closes(&self, wait: WaitId) -> bool {
        self.iter().any(|effect| effect == Effect::Close(wait))
    }
}

impl core::fmt::Debug for Effects {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl From<Effect> for Effects {
    fn from(effect: Effect) -> Self {
        Self::one(effect)
    }
}

impl From<[Effect; 0]> for Effects {
    fn from([]: [Effect; 0]) -> Self {
        Self::NONE
    }
}

impl From<[Effect; 1]> for Effects {
    fn from([e0]: [Effect; 1]) -> Self {
        Self::one(e0)
    }
}

impl From<[Effect; 2]> for Effects {
    fn from([e0, e1]: [Effect; 2]) -> Self {
        Self {
            entries: [Some(e0), Some(e1), None, None],
            len: 2,
        }
    }
}

impl From<[Effect; 3]> for Effects {
    fn from([e0, e1, e2]: [Effect; 3]) -> Self {
        Self {
            entries: [Some(e0), Some(e1), Some(e2), None],
            len: 3,
        }
    }
}

impl From<[Effect; 4]> for Effects {
    fn from([e0, e1, e2, e3]: [Effect; 4]) -> Self {
        Self {
            entries: [Some(e0), Some(e1), Some(e2), Some(e3)],
            len: 4,
        }
    }
}

/// What an operation is, for the ledger and the I2 drain. Its effects count
/// only when its step is `Done`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OpKind {
    /// Starts an operation (it may hold something until its finish). No
    /// wait effects.
    Begin,
    /// Completes an operation in flight, with its wait effects (a two-phase
    /// put's publication, a two-phase close). The I2 drain runs only these.
    Finish(Effects),
    /// A new single-step commit with its wait effects: not a finish of
    /// anything in flight, so the I2 drain doesn't run it.
    Commit(Effects),
    /// Corrupts one object on purpose (an adversarial shell): every later
    /// step that reads it must be `Broken`.
    Corrupt(ObjectId),
}

impl OpKind {
    /// The wait effects this kind declares.
    pub const fn effects(self) -> Effects {
        match self {
            OpKind::Finish(effects) | OpKind::Commit(effects) => effects,
            OpKind::Begin | OpKind::Corrupt(_) => Effects::NONE,
        }
    }
}

/// One step of a trace: who ran which operation, and how it ended.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Step<Op> {
    pub actor: usize,
    pub op: Op,
    pub class: Class,
}

#[cfg_attr(
    any(test, feature = "std"),
    doc = "A crate's seeded mutants (see [`mutants!`]): an enum listing every mutant, each with its name."
)]
#[cfg_attr(
    not(any(test, feature = "std")),
    doc = "A crate's seeded mutants (see `mutants!`): an enum listing every mutant, each with its name."
)]
pub trait Mutant: Copy + Eq + core::fmt::Debug + 'static {
    const ALL: &'static [Self];
    fn name(self) -> &'static str;
}

/// A named point inside a production loop where a witness or a model may
/// stop the lane (`after_drain`, `before_halt`, `after_final_recheck`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StopPoint(pub &'static str);

/// The stop points a venue offers. Generic, never `dyn`: [`NoStops`] is a
/// zero-sized venue whose calls compile away.
pub trait Stops {
    fn at(&self, point: StopPoint);
}

/// The production venue: no stops.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStops;

impl Stops for NoStops {
    #[inline(always)]
    fn at(&self, _: StopPoint) {}
}
