//! A piece of state, its lock and its waiters. Whoever changes the state hands each waiter its
//! result in the same lock hold (`core.md` 3.1, 3.2).
use crate::list::{List, Node};
use crate::lock::{At, Law, Level, Locked, MaySleep, MayWaitForever, level};
use crate::word::{Batch, Claim, Ended, KILL, Source, Thread};
use crate::{AtomPtr, Platform, bug, check};
use core::fmt::Debug;
use core::pin::{Pin, pin};
use core::sync::atomic::Ordering::Relaxed;

/// Something a thread can wait for.
pub trait State: Send + 'static {
    type Want: Copy + Debug + Send;
    type Got: Send;
    const NAME: &'static str;
    /// Nobody overtakes the first waiter.
    const FIFO: bool = false;
    /// May a waiter with this want go now? Looks only at `self` and `want`.
    fn ready(&self, want: &Self::Want) -> bool;
    /// Take it. Called only when `ready` has just said yes, under the same lock.
    fn take(&mut self, want: &Self::Want) -> Self::Got;
}
/// A kernel lock whose holder never waits for a guest or the host.
pub trait Prompt: State {}
/// A change already sent to the host. Even a kill waits for the answer.
pub trait HostChange: State {}

/// The deadline is absolute, so waiting again after an interruption doesn't start it over.
#[derive(Clone, Copy, Default)]
pub struct Until {
    pub deadline: Option<u64>,
    /// Alerts that end the wait, besides a kill.
    pub accept: u8,
}

/// Deadlines are waits too. The clock is a gate: a timer claims under the clock's lock, and the
/// waiter leaves under that lock. The design doesn't say how a timer is cancelled.
pub struct Clock {
    pub now: u64,
}
impl State for Clock {
    type Want = u64;
    type Got = ();
    const NAME: &'static str = "clock";
    fn ready(&self, deadline: &u64) -> bool {
        self.now >= *deadline
    }
    fn take(&mut self, _: &u64) {}
}
pub type Timers<P> = Gate<Clock, level::TimerL, P>;

pub struct Current<'a, P: Platform> {
    pub thread: &'a Thread<P>,
    pub timers: &'a Timers<P>,
}

pub(crate) struct Waiting<T: State, L: Level, P: Platform> {
    state: T,
    waiters: List<T, L, P>,
    /// For planted bugs: skip the law once; and a waiter that was claimed but not handed its result.
    lawless: bool,
    owed: *const Node<T, L, P>,
}
// SAFETY: the list points at nodes that are only reached under the gate's lock.
unsafe impl<T: State, L: Level, P: Platform> Send for Waiting<T, L, P> {}

pub struct Gate<T: State, L: Level, P: Platform>(Locked<Waiting<T, L, P>, L, P>);

impl<T: State, L: Level, P: Platform> Waiting<T, L, P> {
    fn may_go(&self, want: &T::Want) -> bool {
        self.state.ready(want) && (!T::FIFO || self.waiters.is_empty() || P::bug() == bug::BARGE)
    }

    /// The law, stated apart from the code that restores it.
    fn holds(&self) -> bool {
        let mut c = self.waiters.first();
        while let Some(n) = c {
            if n.thread().waiting() && self.state.ready(&n.inner(|i| i.want)) {
                return false;
            }
            c = if T::FIFO { None } else { self.waiters.after(n) };
        }
        true
    }

    /// Move up to `n` live waiters whose want `pick` changes, to `to`, or to the back of this queue.
    fn shift(&mut self, mut to: Option<&mut Self>, home: &Gate<T, L, P>, n: u32, pick: impl Fn(&T::Want) -> Option<T::Want>) -> u32 {
        let (mut moved, last) = (0, self.waiters.tail);
        let mut c = self.waiters.first();
        while let Some(node) = c {
            if moved == n {
                break;
            }
            c = if core::ptr::eq(node, last) { None } else { self.waiters.after(node) };
            let Some(want) = pick(&node.inner(|i| i.want)) else { continue };
            self.waiters.unlink(node);
            if !node.thread().waiting() && P::bug() != bug::REQUEUE_MOVES_CLAIMED {
                continue; // it already has its answer
            }
            P::note("a waiter is moved");
            node.inner(|i| i.want = want);
            node.home.store(core::ptr::from_ref(home).cast_mut(), Relaxed);
            match &mut to {
                Some(to) => to.waiters.push_back(node),
                None => self.waiters.push_back(node),
            }
            moved += 1;
        }
        moved
    }
}

impl<T: State, L: Level, P: Platform> Law<P> for Waiting<T, L, P> {
    /// Nobody is left waiting for something that is already true.
    fn settle(&mut self, run: &mut Batch<P>) {
        if core::mem::take(&mut self.lawless) {
            return;
        }
        loop {
            let mut granted = false;
            let mut c = self.waiters.first();
            while let Some(n) = c {
                c = self.waiters.after(n);
                let want = n.inner(|i| i.want);
                if !self.state.ready(&want) {
                    if T::FIFO {
                        break;
                    }
                    continue;
                }
                check(!n.thread().running(), "I6: a thread is enrolled outside a wait");
                let early = (P::bug() == bug::TAKE_BEFORE_CLAIM).then(|| self.state.take(&want));
                match n.thread().claim(n.source) {
                    Claim::Won(r) => {
                        if P::bug() == bug::GRANT_OUTSIDE_LOCK {
                            self.owed = n;
                        } else {
                            let got = early.unwrap_or_else(|| self.state.take(&want));
                            n.inner(|i| i.got = Some(got));
                        }
                        self.waiters.unlink(n);
                        if let Some(r) = r {
                            run.push(r)
                        }
                        granted = true;
                    }
                    Claim::Lost => {
                        if P::bug() == bug::COUNT_LOST {
                            self.state.take(&want);
                        }
                        self.waiters.unlink(n)
                    }
                }
            }
            if !granted || P::bug() == bug::ONE_PASS {
                break;
            }
        }
        check(!P::AUDIT || self.holds(), "I2: the lock opened with a waiter that could go");
    }
}

enum First<G> {
    Go(G),
    Refused(u8),
    Enrolled,
}

impl<T: State, L: Level, P: Platform> Gate<T, L, P> {
    pub fn new(state: T) -> Self {
        Gate(Locked::new(Waiting { state, waiters: List::new(), lawless: false, owed: core::ptr::null() }))
    }

    /// Look at or change the state. Waiters it satisfies are granted before the lock opens.
    pub fn with<H: Level, R>(&self, at: &mut At<H>, f: impl FnOnce(&mut T, &mut At<L>) -> R) -> R {
        let r = self.0.with(at, |q, at| f(&mut q.state, at));
        if P::bug() == bug::GRANT_OUTSIDE_LOCK {
            self.0.with(at, |q, _| {
                // SAFETY: none. That's the bug.
                if let Some(n) = unsafe { core::mem::replace(&mut q.owed, core::ptr::null()).as_ref() } {
                    let got = q.state.take(&n.inner(|i| i.want));
                    n.inner(|i| i.got = Some(got));
                }
            });
        }
        r
    }

    /// Take it if it's there. Never sleeps.
    pub fn try_now<H: Level>(&self, at: &mut At<H>, want: &T::Want) -> Option<T::Got> {
        self.0.with(at, |q, _| q.may_go(want).then(|| q.state.take(want)))
    }

    /// Change the state, grant, then change it back, in one hold (`FUTEX_WAKE`, `PulseEvent`).
    pub fn pulse<H: Level, R>(&self, at: &mut At<H>, set: impl FnOnce(&mut T), clear: impl FnOnce(&mut T) -> R) -> R {
        let done = self.pulse_and_requeue(self, at, 0, |t| Ok::<_, ()>(set(t)), |_| None, clear);
        let Ok((r, _)) = done else { unreachable!() };
        r
    }

    /// Check, wake and move, in one hold of both locks (`FUTEX_CMP_REQUEUE`).
    ///
    /// The design has `requeue(to, at, n, pick)`. That can't make the check or the wake in the same
    /// hold as the move, and it locks one gate twice when both words are in one bucket.
    pub fn pulse_and_requeue<H: Level, R, E>(
        &self,
        to: &Self,
        at: &mut At<H>,
        n: u32,
        set: impl FnOnce(&mut T) -> Result<(), E>,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
        clear: impl FnOnce(&mut T) -> R,
    ) -> Result<(R, u32), E> {
        self.0.with_pair(&to.0, at, |a, b, run| {
            set(&mut a.state)?;
            a.settle(run);
            let r = clear(&mut a.state);
            Ok((r, a.shift(b, to, n, pick)))
        })
    }

    /// Sleep until granted. Always ends for a kill.
    pub fn wait<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current<P>, want: T::Want, until: Until) -> Result<T::Got, Ended> {
        let Ok(r) = self.wait_unless(at, me, want, until, |_, _| Ok::<_, core::convert::Infallible>(()));
        r
    }

    /// As `wait`, but `veto` runs first, under the lock (futex: does the word still match?).
    pub fn wait_unless<H: MayWaitForever, E>(
        &self,
        at: &mut At<H>,
        me: &Current<P>,
        want: T::Want,
        until: Until,
        veto: impl FnOnce(&mut T, &mut At<L>) -> Result<(), E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        self.wait_for(at, me, want, until.deadline, until.accept | KILL, veto)
    }

    /// For a lock whose holder is prompt. Can't fail.
    pub fn wait_prompt<H: MaySleep>(&self, at: &mut At<H>, me: &Current<P>, want: T::Want) -> T::Got
    where
        T: Prompt,
    {
        self.wait_unbroken(at, me, want)
    }

    /// For a change already sent to the host. Even a kill waits for the answer.
    pub fn wait_committed<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current<P>, want: T::Want) -> T::Got
    where
        T: HostChange,
    {
        self.wait_unbroken(at, me, want)
    }

    fn wait_unbroken<H: MaySleep>(&self, at: &mut At<H>, me: &Current<P>, want: T::Want) -> T::Got {
        let accept = if P::bug() == bug::COMMITTED_TAKES_KILL { KILL } else { 0 };
        let r = self.wait_for(at, me, want, None, accept, |_, _| Ok::<_, core::convert::Infallible>(()));
        match r {
            Ok(Ok(got)) => got,
            Ok(Err(_)) => panic!("I8: a committed wait ended without its answer"),
        }
    }

    fn wait_for<H: MaySleep, E>(
        &self,
        at: &mut At<H>,
        me: &Current<P>,
        want: T::Want,
        deadline: Option<u64>,
        accept: u8,
        veto: impl FnOnce(&mut T, &mut At<L>) -> Result<(), E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        let node = pin!(Node::new(self, me.thread, Source::Gate, want));
        let node = node.as_ref();
        // 1. Check and enrol in one hold of the lock.
        let enter = |q: &mut Waiting<T, L, P>| {
            if q.may_go(&want) {
                let jumped = T::FIFO && q.waiters.first().is_some_and(|n| n.thread().waiting());
                check(!jumped, "I10: a newcomer overtook the first waiter");
                return First::Go(q.state.take(&want));
            }
            match me.thread.arm(accept) {
                Err(alerts) => First::Refused(alerts),
                Ok(()) => {
                    q.waiters.push_back(&node);
                    First::Enrolled
                }
            }
        };
        let first = if P::bug() == bug::CHECK_THEN_ENROL {
            let now = self.0.with(at, |q, at| {
                veto(&mut q.state, at)?;
                Ok(q.may_go(&want).then(|| q.state.take(&want)))
            })?;
            match now {
                Some(got) => First::Go(got),
                None => self.0.with(at, |q, _| {
                    q.lawless = true;
                    let _ = me.thread.arm(accept);
                    q.waiters.push_back(&node);
                    First::Enrolled
                }),
            }
        } else {
            self.0.with(at, |q, at| veto(&mut q.state, at).map(|()| enter(q)))?
        };
        match first {
            First::Go(got) => return Ok(Ok(got)),
            First::Refused(alerts) => return Ok(Err(refused(alerts))),
            First::Enrolled => {}
        }
        // 2. Sleep until something has claimed the word.
        sleep(at, me, deadline);
        // 3. Leave the queue and read the result, in one hold of the lock.
        let got = leave(node, at);
        Ok(end(me, got.is_some(), deadline.is_some()).map(|()| got.expect("checked by `end`")))
    }

    /// For a wait that is already armed: claim it for this gate, or enrol. True if it is decided.
    fn join<H: Level>(&self, at: &mut At<H>, node: Pin<&Node<T, L, P>>) -> bool {
        self.0.with(at, |q, _| {
            let want = node.inner(|i| i.want);
            if q.may_go(&want) {
                if let Claim::Won(_) = node.thread().claim(node.source) {
                    let got = q.state.take(&want);
                    node.inner(|i| i.got = Some(got));
                }
                return true;
            }
            q.waiters.push_back(&node);
            false
        })
    }
}

impl<P: Platform> Timers<P> {
    /// The clock has moved. Everything due is claimed under the clock's lock.
    pub fn tick<H: Level>(&self, at: &mut At<H>, now: u64) {
        if P::bug() == bug::TIMER_CLAIMS_LATE {
            // What the design's text leaves open: take the expired timer off the queue under the
            // CPU's lock, then claim its thread. For one timer, which is enough.
            let due = self.0.with(at, |q, _| {
                q.state.now = now;
                q.lawless = true;
                let n = q.waiters.first()?;
                q.waiters.unlink(n);
                Some(n.thread)
            });
            P::note("a timer is off the queue, its thread not yet claimed");
            if let Some(t) = due {
                // SAFETY: the models keep their threads until the end.
                if let Claim::Won(Some(r)) = unsafe { &*t }.claim(Source::Clock) {
                    r.queue()
                }
            }
            return;
        }
        self.with(at, |c, _| c.now = c.now.max(now))
    }
}

fn refused(alerts: u8) -> Ended {
    if alerts & KILL != 0 { Ended::Killed } else { Ended::Attention(alerts) }
}

fn sleep<H: Level, P: Platform>(at: &mut At<H>, me: &Current<P>, deadline: Option<u64>) {
    const { assert!(H::RANK < 40, "sleeping under a spinlock") };
    match deadline {
        None => me.thread.sleep(),
        Some(d) => {
            let timer = pin!(Node::new(me.timers, me.thread, Source::Clock, d));
            me.timers.join(at, timer.as_ref());
            me.thread.sleep();
            leave(timer.as_ref(), at);
        }
    }
}

/// Unlink under the lock of the gate the node names, which a requeue may have changed.
fn leave<T: State, L: Level, P: Platform, H: Level>(node: Pin<&Node<T, L, P>>, at: &mut At<H>) -> Option<T::Got> {
    loop {
        let home = node.home.load(Relaxed);
        // SAFETY: the waiter borrows its first gate. Requeue is only for gates that are never freed.
        let left = unsafe { &*home }.0.with(at, |q, _| {
            if node.home.load(Relaxed) != home && P::bug() != bug::STALE_HOME {
                return None;
            }
            q.lawless = P::bug() == bug::LEAVE_WITHOUT_LAW;
            q.waiters.unlink(&node);
            Some(node.inner(|i| i.got.take()))
        });
        if let Some(got) = left {
            return got;
        }
    }
}

/// Every queue has been left. Say how the wait ended.
fn end<P: Platform>(me: &Current<P>, got: bool, timed: bool) -> Result<(), Ended> {
    let (won, alerts) = me.thread.disarm();
    check(got == (won == Source::Gate), "I3: the result doesn't match the winner");
    match won {
        Source::Gate => Ok(()),
        Source::Clock => {
            check(timed, "I3: timed out without a deadline");
            Err(Ended::TimedOut)
        }
        Source::Alert => {
            check(alerts != 0, "I3: an alert won, but none is posted");
            Err(refused(alerts))
        }
    }
}

/// One of several things to wait for. It keeps its own result, because each gate's type differs.
pub struct Watch<'g, T: State, L: Level, P: Platform> {
    gate: &'g Gate<T, L, P>,
    node: Node<T, L, P>,
}
impl<'g, T: State, L: Level, P: Platform> Watch<'g, T, L, P> {
    pub fn new(gate: &'g Gate<T, L, P>, me: &Current<P>, want: T::Want) -> Self {
        Watch { gate, node: Node::new(gate, me.thread, Source::Gate, want) }
    }
    pub fn got(self: Pin<&Self>) -> Option<T::Got> {
        self.node.inner(|i| i.got.take())
    }
    fn node(self: Pin<&Self>) -> Pin<&Node<T, L, P>> {
        // SAFETY: the node is pinned with its watch.
        unsafe { self.map_unchecked(|w| &w.node) }
    }
}
/// A [`Watch`] with its type forgotten.
pub trait Watched<P: Platform> {
    fn join(self: Pin<&Self>, at: &mut At<level::Top>) -> bool;
    fn try_now(self: Pin<&Self>, at: &mut At<level::Top>) -> bool;
    /// Leave the queue. True if this one won.
    fn leave(self: Pin<&Self>, at: &mut At<level::Top>) -> bool;
}
impl<T: State, L: Level, P: Platform> Watched<P> for Watch<'_, T, L, P> {
    fn join(self: Pin<&Self>, at: &mut At<level::Top>) -> bool {
        self.gate.join(at, self.node())
    }
    fn try_now(self: Pin<&Self>, at: &mut At<level::Top>) -> bool {
        let got = self.gate.try_now(at, &self.node.inner(|i| i.want));
        self.node.inner(|i| {
            i.got = got;
            i.got.is_some()
        })
    }
    fn leave(self: Pin<&Self>, at: &mut At<level::Top>) -> bool {
        let got = leave(self.node(), at);
        self.node.inner(|i| {
            i.got = got;
            i.got.is_some()
        })
    }
}

/// Wait for whichever comes first. The index of the winner, which holds its own result.
pub fn wait_any<P: Platform>(at: &mut At<level::Top>, me: &Current<P>, set: &[Pin<&dyn Watched<P>>], until: Until) -> Result<usize, Ended> {
    if let Err(alerts) = me.thread.arm(until.accept | KILL) {
        // The design returns here. Linux's `ppoll` reports a ready descriptor even with a signal
        // pending (`native/facts.c`), and `wait` looks at its gate first too.
        let ready = if P::bug() == bug::ANY_REFUSED_BLIND { None } else { set.iter().position(|w| w.try_now(at)) };
        return ready.ok_or(refused(alerts));
    }
    let joined = set.iter().position(|w| w.join(at)).map_or(set.len(), |i| i + 1);
    sleep(at, me, until.deadline);
    let mut won = None;
    for (i, w) in set[..joined].iter().enumerate() {
        if P::bug() == bug::ANY_STAYS && won.is_some() {
            break;
        }
        if w.leave(at) {
            check(won.is_none(), "I1: two gates won one wait");
            won = Some(i);
        }
    }
    end(me, won.is_some(), until.deadline.is_some())?;
    Ok(won.expect("checked by `end`"))
}
