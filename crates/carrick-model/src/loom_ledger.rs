//! The wait ledger for loom models (#3061 S1), and the interrupt model a
//! venue's halt runs against.
//!
//! A loom model runs the production code on loom's threads, so it has no
//! explorer step to account. Its actors tell the [`LoomLedger`] what they
//! did instead, at the points that matter to I1: the read of the conditions
//! a wait guards ([`LoomLedger::probe`]), a publication
//! ([`LoomLedger::publish`]), a send ([`ModelIrq::send`]), and a park. Each is accounted on H0's
//! [`WaitLedger`] exactly as an explorer step is (`begin_step`, the
//! production pair, then `account`), so the explorer's rules hold here
//! unchanged: the ledger owns every epoch, a publication is a committed
//! step that changed the shared state, a "not now" park changes nothing,
//! and a send between steps must deliver a publication still owed one.
//! I1 for the parks is checked at the end of each execution
//! ([`LoomLedger::finish`]), once every actor has run to its end and so
//! every send a publisher owes has been made.
//!
//! Never at a halt: a publisher may advance the epoch, then reach a loom
//! scheduling point before it sends, and a waiter that halts in between is
//! woken by that send. A halt-time check would call that correct protocol a
//! lost wake (#3061 S1 pre-review).
//!
//! **Split sends go through this API only** (the #3181 ruling for S1). The
//! publication is [`LoomLedger::publish`], and the send that delivers it is
//! a bare wake between steps, [`ModelIrq::send`], the one send entry: it
//! sets the target's pending bit as it wakes, so no send can pay a debt
//! without the interrupt it stands for. A send with nothing owed is a spurious wake, and the send itself fails
//! the execution (I4, `WakeWithoutPublication`), rather than leaving it to
//! [`LoomLedger::finish`].
//!
//! **Fairness: weak fairness on an owed send, and nothing stronger.** A
//! loom execution is finite and every actor runs to its end, so a send its
//! publisher owes is made before [`LoomLedger::finish`] judges it. This
//! adapter judges only I1 over each execution; cycles (H0's R4) are the
//! explorer's, and no known answer here relies on more than that.
//!
//! **The probe's contract.** An actor probes a wait right before the read
//! of the conditions it guards, and parks (halts) only when that read found
//! nothing to do. A publisher publishes once what it published is visible
//! to that read: in a model, right after the production call that made it
//! visible returns, never before. So a publication after the probe either
//! was seen by the read (the actor didn't park) or needs a send, and the
//! probe's epoch is the one the park waits from. The ghost epoch may lag
//! the real publication, never lead it, so it can miss no lost wake that
//! the end state shows. A kick withdrawn before it publishes (a stealer
//! that took the work it was for) owes nothing; one withdrawn after it
//! published leaves its publication unsent, which I1 finds.
//!
//! **Stated limits.** The end check judges only what the actors report: a
//! publisher that omits its ghost publication hides its own lost wake, so
//! each model also asserts its production outcome directly (the scheduler's
//! migration model does). Cycles are not judged here: H0's rejection of a
//! two-step steal repeated forever (`a_two_step_steal_that_cancels_the_kick_starves_the_scan`)
//! is its R4 over the explorer's graph, and a loom execution, being finite,
//! can only show the lap that ends with a withdrawn send unpaid.
//!
//! It sits behind a `std` mutex, never a loom one: it is ghost state, so it
//! adds no interleavings of its own, and each call is one indivisible step
//! between the model's loom operations, as one ICR write or one `sti; hlt`
//! is on a CPU.
//!
//! [`ModelIrq`] is the interrupt semantics, per actor: a send sets the
//! target's pending bit and wakes its wait, the pass's drain clears the
//! bit, and a halt returns at once while the bit is set and otherwise
//! sleeps (parks on the wait). Nothing else wakes a sleeping actor.

use std::collections::BTreeMap;
use std::format;
use std::sync::Mutex;

use crate::ledger::{Broken, Facts, WaitLedger};
use crate::{Class, Effects, InvariantId, OpKind, WaitId};

#[derive(Default)]
struct Inner {
    ledger: WaitLedger,
    /// Each actor's last probe: the wait and its epoch when the actor read
    /// the conditions that wait guards.
    probes: BTreeMap<usize, (WaitId, u64)>,
    /// [`ModelIrq`]'s pending bits, by actor.
    pending: BTreeMap<usize, bool>,
}

impl Inner {
    /// One accounted step of `actor`, as the explorer accounts one:
    /// `effect` runs the production pair (`advance_to`, `wake`) inside it.
    fn step(
        &mut self,
        actor: usize,
        kind: OpKind,
        class: Class,
        state_unchanged: bool,
        effect: impl FnOnce(&mut WaitLedger),
    ) -> Result<(), Broken> {
        let before = self.ledger.clone();
        self.ledger.begin_step(actor, kind);
        effect(&mut self.ledger);
        self.ledger.account(
            Facts {
                actor,
                kind,
                class,
                state_unchanged,
                reads_corruption: false,
                panic: None,
            },
            &before,
        )
    }

    /// A bare send between steps: it must deliver a publication owed one.
    fn send(&mut self, wait: WaitId) -> Result<(), Broken> {
        self.ledger.wake(wait);
        match self.ledger.violation() {
            Some(_) => self.ledger.check_wakes(),
            None => Ok(()),
        }
    }
}

/// See the module documentation. Make one per loom execution.
#[derive(Default)]
pub struct LoomLedger {
    inner: Mutex<Inner>,
}

impl LoomLedger {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        // A panic inside an earlier call already failed the execution.
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut inner)
    }

    /// `actor` is about to read the conditions `wait` guards: a park that
    /// follows waits from this epoch, so any publication after it needs a
    /// send.
    pub fn probe(&self, actor: usize, wait: WaitId) {
        self.with(|inner| {
            let epoch = inner.ledger.epoch(wait);
            inner.probes.insert(actor, (wait, epoch));
        });
    }

    /// `actor` published what `wait` guards: the production call before it
    /// changed the shared state (so this is no heartbeat), and the wait's
    /// revision moves to the next one. The send that delivers it is
    /// separate ([`ModelIrq::send`]); one that never comes is what I1 finds.
    pub fn publish(&self, actor: usize, wait: WaitId) {
        self.with(|inner| {
            let revision = inner.ledger.epoch(wait).saturating_add(1);
            raise(inner.step(
                actor,
                OpKind::Commit(Effects::publish(wait)),
                Class::Done,
                false,
                |ledger| ledger.advance_to(wait, revision),
            ));
        });
    }

    /// I1 at the end of an execution: nobody sleeps past a publication with
    /// no send for it.
    pub fn finish(&self) {
        self.with(|inner| raise(inner.ledger.check_wakes()));
    }

    #[allow(
        clippy::panic,
        reason = "a loom execution fails only by panicking: a park with no probe is a broken model"
    )]
    fn park(inner: &mut Inner, actor: usize, wait: WaitId) {
        let epoch = match inner.probes.get(&actor) {
            Some(&(probed, epoch)) if probed == wait => epoch,
            _ => panic!("actor {actor} parks on {wait:?} with no probe of it"),
        };
        // "Not now" changes nothing: the park is recorded at the probe's
        // epoch, even one a peer has since moved, and whether that peer's
        // send comes is `finish`'s I1.
        raise(inner.step(
            actor,
            OpKind::Begin,
            Class::NotNow(wait.at(epoch)),
            true,
            |_| {},
        ));
    }

    /// A pending vector ended the halt at once: the actor runs on.
    fn unpark(inner: &mut Inner, actor: usize) {
        raise(inner.step(actor, OpKind::Begin, Class::Done, true, |_| {}));
    }
}

/// A broken harness invariant fails the loom execution, named first so a
/// mutant's test can tell which invariant killed it.
#[allow(
    clippy::panic,
    reason = "a loom execution fails only by panicking; the message names the invariant"
)]
fn raise(result: Result<(), Broken>) {
    if let Err((invariant, message)) = result {
        panic!("{}", broken_message(invariant, &message));
    }
}

/// The panic message for a broken invariant: `"I1: ..."`.
pub fn broken_message(invariant: InvariantId, message: &str) -> std::string::String {
    format!("{invariant:?}: {message}")
}

/// See the module documentation. Actor `n`'s vector wait is
/// [`ModelIrq::wait`]`(n)`.
pub struct ModelIrq<'a> {
    ledger: &'a LoomLedger,
}

impl<'a> ModelIrq<'a> {
    pub fn new(ledger: &'a LoomLedger) -> Self {
        Self { ledger }
    }

    /// The wait a halted `actor` sleeps on: its vector.
    pub const fn wait(actor: usize) -> WaitId {
        WaitId::hardware(actor as u64)
    }

    /// Send `actor` its vector: set its pending bit, wake its halt. The
    /// sender published first ([`LoomLedger::publish`] on
    /// [`Self::wait`]`(actor)`); a vector with nothing published is a
    /// spurious interrupt and fails here (I4).
    pub fn send(&self, actor: usize) {
        self.ledger.with(|inner| {
            inner.pending.insert(actor, true);
            raise(inner.send(Self::wait(actor)));
        });
    }

    /// `actor`'s pass drains its vectors (`sti; nop; cli`, or ARM's
    /// unmasked window): the pending bit clears. It publishes nothing.
    pub fn drain(&self, actor: usize) {
        self.ledger.with(|inner| {
            inner.pending.insert(actor, false);
        });
    }

    /// `actor` is about to read the conditions its vector's senders
    /// publish ([`LoomLedger::probe`] on its vector wait).
    pub fn probe(&self, actor: usize) {
        self.ledger.probe(actor, Self::wait(actor));
    }

    /// `actor` halts (`sti; hlt`, WFI). Returns `true` if it sleeps: no
    /// vector was pending. A pending vector ends the halt at once and is
    /// taken. A sleeping actor stays parked until a send wakes it; whether
    /// one ever does is [`LoomLedger::finish`]'s I1.
    pub fn halt(&self, actor: usize) -> bool {
        self.ledger.with(|inner| {
            LoomLedger::park(inner, actor, Self::wait(actor));
            let pending = inner.pending.insert(actor, false).unwrap_or(false);
            if pending {
                LoomLedger::unpark(inner, actor);
            }
            !pending
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic)]
    use super::*;

    fn panics_with(f: impl FnOnce() + std::panic::UnwindSafe) -> std::string::String {
        let payload = std::panic::catch_unwind(f).expect_err("the ledger should have failed");
        payload
            .downcast_ref::<std::string::String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).into()))
            .unwrap_or_default()
    }

    fn runnable(ledger: &LoomLedger, actor: usize) -> bool {
        ledger.with(|inner| inner.ledger.is_runnable(actor))
    }

    #[test]
    fn a_vector_sent_before_the_halt_ends_it_at_once() {
        let ledger = LoomLedger::new();
        let irq = ModelIrq::new(&ledger);
        irq.probe(1);
        ledger.publish(0, ModelIrq::wait(1));
        irq.send(1);
        assert!(!irq.halt(1));
        ledger.finish();
    }

    #[test]
    fn a_vector_sent_after_the_halt_wakes_it() {
        let ledger = LoomLedger::new();
        let irq = ModelIrq::new(&ledger);
        irq.probe(1);
        assert!(irq.halt(1));
        ledger.publish(0, ModelIrq::wait(1));
        irq.send(1);
        assert!(runnable(&ledger, 1));
        ledger.finish();
    }

    /// The sender publishes, then sends; the pass drains the vector, so a
    /// halt after the pass's probe sleeps, at the epoch it probed.
    #[test]
    fn a_drained_vector_no_longer_ends_the_halt() {
        let ledger = LoomLedger::new();
        let irq = ModelIrq::new(&ledger);
        ledger.publish(0, ModelIrq::wait(1));
        irq.send(1);
        irq.drain(1);
        irq.probe(1);
        assert!(irq.halt(1));
        assert!(!runnable(&ledger, 1));
        ledger.finish();
    }

    /// The port's I4: a vector sent with nothing published is a spurious
    /// interrupt, and the send itself fails the execution.
    #[test]
    fn a_vector_sent_with_nothing_published_is_refused_at_the_send() {
        let message = panics_with(|| {
            let ledger = LoomLedger::new();
            let irq = ModelIrq::new(&ledger);
            irq.send(1);
        });
        assert!(
            message.starts_with("I4: ") && message.contains("WakeWithoutPublication"),
            "{message}"
        );
        // A second send of one publication has nothing left owed either.
        let message = panics_with(|| {
            let ledger = LoomLedger::new();
            let irq = ModelIrq::new(&ledger);
            ledger.publish(0, ModelIrq::wait(1));
            irq.send(1);
            irq.send(1);
        });
        assert!(
            message.starts_with("I4: ") && message.contains("WakeWithoutPublication"),
            "{message}"
        );
    }

    #[test]
    fn a_publication_with_no_vector_is_a_lost_wake() {
        // Published after the halt: found at the end.
        let message = panics_with(|| {
            let ledger = LoomLedger::new();
            let irq = ModelIrq::new(&ledger);
            irq.probe(1);
            assert!(irq.halt(1));
            ledger.publish(0, ModelIrq::wait(1));
            ledger.finish();
        });
        assert!(message.starts_with("I1: "), "{message}");
        // Published between the probe and the halt, never sent: found at
        // the end too.
        let message = panics_with(|| {
            let ledger = LoomLedger::new();
            let irq = ModelIrq::new(&ledger);
            irq.probe(1);
            ledger.publish(0, ModelIrq::wait(1));
            assert!(irq.halt(1));
            ledger.finish();
        });
        assert!(message.starts_with("I1: "), "{message}");
    }

    #[test]
    fn a_halt_between_the_publication_and_its_send_is_woken_by_the_send() {
        // The publisher advances the epoch, the waiter halts, then the send
        // comes: a correct protocol, never a lost wake.
        let ledger = LoomLedger::new();
        let irq = ModelIrq::new(&ledger);
        irq.probe(1);
        ledger.publish(0, ModelIrq::wait(1));
        assert!(irq.halt(1));
        irq.send(1);
        assert!(runnable(&ledger, 1));
        ledger.finish();
    }

    /// The kick shapes of H0's R4 answers, driven as a loom execution
    /// reports them. The scan (actor 1) halts on its vector wait. A producer
    /// (actor 0) queues work and arms a kick; the kick runs in two steps, a
    /// publication and its send. A stealer (actor 2) takes the work (which
    /// disarms a kick not yet published, and cancels a published kick's send
    /// still in flight) and may restore it, paying a kick of its own or not.
    struct Kick<'a> {
        ledger: &'a LoomLedger,
        irq: ModelIrq<'a>,
        queued: bool,
        armed: bool,
        /// A published kick whose send hasn't run.
        in_flight: bool,
    }

    impl<'a> Kick<'a> {
        fn new(ledger: &'a LoomLedger) -> Self {
            Self {
                ledger,
                irq: ModelIrq::new(ledger),
                queued: false,
                armed: false,
                in_flight: false,
            }
        }
        /// The scan's pass on an empty queue: drain, probe, find nothing,
        /// halt. Returns whether it sleeps.
        fn scan_sleeps(&self) -> bool {
            assert!(!self.queued, "the scan would take the queued work");
            self.irq.drain(1);
            self.irq.probe(1);
            self.irq.halt(1)
        }
        /// A producer queues work and arms the scan's kick.
        fn queue(&mut self) {
            self.queued = true;
            self.armed = true;
        }
        /// The kick's publication, by `by`: only while it is still armed.
        fn kick_publish(&mut self, by: usize) {
            if core::mem::take(&mut self.armed) {
                self.ledger.publish(by, ModelIrq::wait(1));
                self.in_flight = true;
            }
        }
        /// The published kick's send, if it is still in flight.
        fn kick_send(&mut self) {
            if core::mem::take(&mut self.in_flight) {
                self.irq.send(1);
            }
        }
        /// The stealer takes the work: an unpublished kick is disarmed (it
        /// is moot), and a published kick's send in flight is cancelled.
        fn steal_take(&mut self) {
            assert!(core::mem::take(&mut self.queued), "nothing to steal");
            self.armed = false;
            self.in_flight = false;
        }
        /// The stealer restores the work to the queue, paying a kick of its
        /// own (published and sent) or not.
        fn steal_restore(&mut self, pays_kick: bool) {
            self.queued = true;
            if pays_kick {
                self.armed = true;
                self.kick_publish(2);
                self.kick_send();
            }
        }
    }

    /// Accept (H0's `a_one_shot_steal_that_clears_a_moot_kick_is_live`):
    /// the stealer takes the work before its kick publishes, so the kick is
    /// moot and runs as nothing; the scan sleeps on with nothing owed. A
    /// later put brings its own kick, which wakes it.
    #[test]
    fn a_stealer_cancelling_a_moot_kick_is_accepted() {
        let ledger = LoomLedger::new();
        let mut k = Kick::new(&ledger);
        assert!(k.scan_sleeps());
        k.queue();
        k.steal_take();
        k.kick_publish(0);
        k.kick_send();
        assert!(!k.queued && !k.in_flight);
        assert!(!runnable(&ledger, 1), "the moot kick sent nothing");
        ledger.finish();
        k.queue();
        k.kick_publish(0);
        k.kick_send();
        assert!(runnable(&ledger, 1), "the put's kick wakes the scan");
        ledger.finish();
    }

    /// Reject (the lap H0's `a_two_step_steal_that_cancels_the_kick_starves_the_scan`
    /// repeats, and H0's `a_kick_withdrawn_before_it_runs_is_a_lost_wakeup`):
    /// the producer's kick publishes; the stealer takes the work, which
    /// cancels the send in flight, and restores it without a kick. The work
    /// is queued, no send is left, and the scan sleeps past the
    /// publication: I1. The same steal is live when the restore pays.
    #[test]
    fn a_two_step_steal_is_rejected() {
        let message = panics_with(|| {
            let ledger = LoomLedger::new();
            let mut k = Kick::new(&ledger);
            assert!(k.scan_sleeps());
            k.queue();
            k.kick_publish(0);
            k.steal_take();
            k.steal_restore(false);
            k.kick_send();
            assert!(k.queued && !k.armed && !k.in_flight, "queued, owed no send");
            assert!(!runnable(&ledger, 1), "the scan still sleeps");
            ledger.finish();
        });
        assert!(message.starts_with("I1: "), "{message}");
        let ledger = LoomLedger::new();
        let mut k = Kick::new(&ledger);
        assert!(k.scan_sleeps());
        k.queue();
        k.kick_publish(0);
        k.steal_take();
        k.steal_restore(true);
        k.kick_send();
        assert!(k.queued);
        assert!(runnable(&ledger, 1), "the restore's kick wakes the scan");
        ledger.finish();
    }
}
