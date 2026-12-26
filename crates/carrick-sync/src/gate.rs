//! A piece of state, its lock and its waiters (GATE). Whoever changes the state hands each waiter
//! its result in the same lock hold.
use crate::{
    AlarmIs, Alerts, At, Current, Drain, Ended, Level, Locked, MaySleep, MayWaitForever, Node,
    Observer, Platform, Spin, Ticks, TimerL, Top, Waits, Word, check,
    list::{Detached, Place, Queue, Who},
    must, stop,
    word::{Source, say},
    wrong,
};
use carrick_wire::Stumble;
use core::{
    any::{Any, TypeId},
    convert::Infallible,
    fmt::{self, Debug},
    marker::PhantomData,
    pin::{Pin, pin},
    ptr,
};

/// Something to wait for.
pub trait State: Send + 'static {
    type Want: Copy + Debug + Send;
    type Got: Send;
    const NAME: &'static str;
    /// Nobody overtakes the first waiter.
    const FIFO: bool = false;
    /// May a waiter with this want go now? It may look only at `self` and `want`.
    fn ready(&self, want: &Self::Want) -> bool;
    /// Called only when `ready` has just said yes, under the same lock.
    fn take(&mut self, want: &Self::Want) -> Self::Got;
    /// Nobody who still waits can be `ready` any more, whatever it wants. Then nobody looks at the
    /// rest.
    fn is_over(&self) -> bool {
        false
    }
}
/// A state whose waiters never wait for a program or the host.
pub trait Prompt: State {}

/// The deadline is absolute, so waiting again after an interruption doesn't start it over.
#[derive(Clone, Copy, Debug, Default)]
pub struct Until {
    pub deadline: Option<Ticks>,
    /// Alerts that end the wait. A kill always does.
    pub accept: Alerts,
}

pub struct Gate<T: State, L: Spin, P: Platform>(Locked<Waiting<T, L, P>, L, P>);

pub(crate) struct Waiting<T: State, L: Spin, P: Platform> {
    state: T,
    queue: Queue<T, L, P>,
    /// Somebody queues here who could go on, because a test wants it: [`Stumble::WaitOnce`]. Whoever has the lock next,
    /// lets them go first.
    #[cfg(carrick_planted)]
    late: bool,
    /// For planted mistakes: skip the law once, and a waiter that was claimed and has no result yet.
    #[cfg(carrick_planted)]
    pub lawless: bool,
    #[cfg(carrick_planted)]
    owed: Option<ptr::NonNull<Place<T, L, P>>>,
}
// SAFETY: it points at places that are reached only under the gate's lock.
unsafe impl<T: State, L: Spin, P: Platform> Send for Waiting<T, L, P> {}
impl<T: State, L: Spin, P: Platform> Drop for Waiting<T, L, P> {
    fn drop(&mut self) {
        check(
            self.queue.is_empty(),
            "O4: a gate went away while something waited for it",
        )
    }
}

/// `Some` if `T` is [`Clock`], whose `Want` is [`Ticks`].
pub(crate) fn as_ticks<T: State>(want: &T::Want) -> Option<Ticks> {
    (TypeId::of::<T>() == TypeId::of::<Clock>()).then(|| {
        // SAFETY: `T` is `Clock`, so `T::Want` is `Ticks`.
        unsafe { *ptr::from_ref(want).cast::<Ticks>() }
    })
}

impl<T: State, L: Spin, P: Platform> Waiting<T, L, P> {
    /// It is there, and nobody else is first in line.
    pub(crate) fn may_go(&self, want: &T::Want) -> bool {
        self.state.ready(want) && (!T::FIFO || self.queue.is_empty() || wrong!(Barge))
    }
    /// True if `place` is the head of a FIFO queue (so removing it may unblock whoever follows).
    pub(crate) fn is_fifo_head(&self, place: &Place<T, L, P>) -> bool {
        T::FIFO && self.queue.first().is_some_and(|f| ptr::eq(f, place))
    }

    /// Joins the queue: sorted by deadline for [`Clock`], and at the back for everything else.
    ///
    /// # Safety
    /// `place` is the caller's own and in no queue, and neither moves nor goes away until it has left
    /// this one. So does whoever waits in it.
    pub(crate) unsafe fn queue_up(
        &mut self,
        home: &Gate<T, L, P>,
        place: &Place<T, L, P>,
        who: Who<T, L, P>,
        want: T::Want,
    ) {
        if let Who::Thread(word, _) = who {
            // SAFETY: the caller's.
            unsafe { (*word).remember(place) }
        }
        place.move_to(home);
        // SAFETY: the caller's.
        unsafe { place.inner(|i| i.waiter = Some((who, want))) };
        // SAFETY: the caller's.
        unsafe { self.link(home, place, want) }
    }
    /// Links `place` into the queue of `home`: sorted by deadline in a tree for [`Clock`], and at
    /// the back of the list otherwise.
    ///
    /// # Safety
    /// As for `queue_up`. `place` has its waiter and its home already.
    unsafe fn link(&mut self, home: &Gate<T, L, P>, place: &Place<T, L, P>, want: T::Want) {
        if let Some(deadline) = as_ticks::<T>(&want)
            && !wrong!(TickLooksAtOne)
        {
            let was_empty = self.queue.is_empty();
            // SAFETY: the caller's.
            let became_first = unsafe { self.queue.insert_sorted(place, deadline) };
            // If it's ready, the caller settles it now.
            let first = became_first && !self.state.ready(&want);
            let alarm = if first && (was_empty || !wrong!(OnlyTheFirstTimeTells)) {
                AlarmIs::TooLate
            } else {
                AlarmIs::Right
            };
            if let Some(clock) = (home as &dyn Any).downcast_ref::<Timers<P>>() {
                P::time_was_set(clock, alarm)
            }
        } else {
            // SAFETY: the caller's.
            unsafe { self.queue.push(place) };
        }
    }
    /// # Safety
    /// `place` isn't in another gate's queue.
    pub(crate) unsafe fn leave(&mut self, place: &Place<T, L, P>) {
        // SAFETY: the caller's.
        unsafe { self.queue.unlink(place) }
    }
    /// True if `place` is linked in this gate's queue. Only compares pointers.
    pub(crate) fn has(&self, place: &Place<T, L, P>) -> bool {
        self.queue.has(place)
    }

    /// The law: nobody is left waiting for something that is already true.
    pub(crate) fn settle(&mut self, at: &mut At<'_, L>) {
        #[cfg(carrick_planted)]
        if self.late || core::mem::take(&mut self.lawless) {
            return;
        }
        loop {
            if self.state.is_over() && !wrong!(OverIsNeverAsked) {
                return;
            }
            let mut granted = false;
            let mut next = self.queue.first();
            while let Some(place) = next {
                next = self.queue.after(place);
                #[cfg(test)]
                looks::settle();
                // SAFETY: we hold the lock, and it is in our queue.
                let (who, want) = unsafe { place.waiter() };
                if !self.state.ready(&want) {
                    let fifo = T::FIFO && !wrong!(FifoSkipsFirst);
                    let sorted = as_ticks::<T>(&want).is_some() && !wrong!(TickLooksAtOne);
                    if fifo || sorted {
                        break;
                    }
                    continue;
                }
                if wrong!(SettleSkipsAnObject) && matches!(who, Who::Object(_)) {
                    continue;
                }
                // SAFETY: as above. It has gone, whoever decided so.
                unsafe { self.queue.unlink(place) };
                match who {
                    // SAFETY: a thread in our queue is in its wait. It can't end before it has had
                    // our lock.
                    Who::Thread(word, source) => match unsafe { (*word).claim(source) } {
                        #[cfg(carrick_planted)]
                        true if wrong!(GrantOutsideLock) => self.owed = Some(place.into()),
                        true => {
                            let got = self.state.take(&want);
                            // SAFETY: as above.
                            unsafe { place.inner(|i| i.got = Some(got)) };
                            if self.state.is_over() && !wrong!(OverIsNeverAsked) {
                                return;
                            }
                            granted = true;
                        }
                        #[cfg(carrick_planted)]
                        false if wrong!(TakeBeforeClaim) => drop(self.state.take(&want)),
                        // Something else ended its wait, and it is on its way here to leave.
                        false => {}
                    },
                    Who::Object(node) => {
                        let got = self.state.take(&want);
                        // SAFETY: a node in our queue holds a count on its owner. After this, the
                        // object may run on another CPU, and be gone.
                        unsafe { Node::grant(node, at, got) };
                        if self.state.is_over() && !wrong!(OverIsNeverAsked) {
                            return;
                        }
                        granted = true;
                    }
                }
            }
            // A `take` can let somebody else go.
            if !granted || wrong!(OnePass) {
                break;
            }
        }
    }

    /// The law for one who is in this queue: may it go?
    fn could_go(&self, place: &Place<T, L, P>, want: &T::Want) -> bool {
        let first = self.queue.first().is_some_and(|f| ptr::eq(f, place));
        self.state.ready(want) && (!T::FIFO || first)
    }
    /// Stops a test build if somebody has been overlooked. It asks everyone, and not only those whom
    /// `settle` would, and also those whose wait has ended already, because `settle` takes them out. So
    /// it touches no atomic, and a model has no more orders to try.
    fn audit(&self) {
        if !cfg!(debug_assertions) {
            return;
        }
        #[cfg(carrick_planted)]
        if self.late {
            return;
        }
        self.queue.audit();
        let (mut next, mut before) = (self.queue.first(), None);
        while let Some(place) = next {
            // SAFETY: we hold the lock, and it is in our queue.
            let (_, want) = unsafe { place.waiter() };
            let overlooked = self.could_go(place, &want);
            check(!overlooked, "I2: somebody waits for what is there");
            let due = as_ticks::<T>(&want);
            check(before <= due, "I2: a clock's queue is out of order");
            before = due;
            next = self.queue.after(place);
        }
    }

    /// For whoever has just taken the lock. Nothing has changed here since somebody queued late, so they go as they could
    /// have gone then.
    #[cfg(carrick_planted)]
    fn catch_up(&mut self, at: &mut At<'_, L>) {
        if core::mem::take(&mut self.late) {
            self.settle(at)
        }
    }

    /// For the idle check: what does whoever waits in `place` wait for, and should it have gone on?
    ///
    /// # Safety
    /// `place` is in this queue.
    pub(crate) unsafe fn look(&self, place: &Place<T, L, P>, out: &mut dyn fmt::Write) -> Waits {
        // SAFETY: the caller's, and whoever can reach `self` holds the lock.
        let (_, want) = unsafe { place.waiter() };
        let overlooked = self.could_go(place, &want);
        let ready = if overlooked { ", which is there" } else { "" };
        say(out, format_args!("{} ({want:?}){ready}", T::NAME));
        if overlooked {
            Waits::Overlooked
        } else {
            Waits::Rightly
        }
    }

    /// Moves up to `n` waiting threads whose want `pick` changes to `to`, or to the back of this
    /// queue.
    fn shift(
        &mut self,
        mut to: Option<&mut Self>,
        home: &Gate<T, L, P>,
        n: u32,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
    ) -> u32 {
        let same_tree = to.is_none() && Queue::<T, L, P>::is_tree();
        let mut reinsert = Detached::new();
        let (mut moved, last) = (0, self.queue.last());
        let mut next = self.queue.first();
        while let Some(place) = next
            && moved < n
        {
            next = if ptr::eq(place, last) && !wrong!(RequeueMovesTwice) {
                None
            } else {
                self.queue.after(place)
            };
            // SAFETY: we hold the lock, and it is in our queue.
            let (who, want) = unsafe { place.waiter() };
            let Some(want) = pick(&want) else {
                if wrong!(TheLastWaiterMustMove) {
                    next = self.queue.after(place) // it only stops at one that has moved
                }
                continue;
            };
            let Who::Thread(word, _) = who else {
                // It would have to be withdrawn from a gate that it never joined.
                stop("an object can't be moved to another gate")
            };
            // SAFETY: we hold both locks. A place stays valid until its thread leaves, under the
            // lock of the gate that it calls home.
            unsafe {
                self.queue.unlink(place);
                if !(*word).waiting() && !wrong!(RequeueMovesClaimed) {
                    continue; // it has its answer already
                }
                note!("a waiter is moved");
                place.inner(|i| i.waiter = Some((who, want)));
                place.move_to(home);
                match &mut to {
                    Some(to) => to.link(home, place, want),
                    None if same_tree => reinsert.push(place),
                    None => self.link(home, place, want),
                }
            }
            moved += 1;
        }
        if same_tree {
            // SAFETY: every detached place is still unlinked and valid under `self`'s lock.
            while let Some(place) = unsafe { reinsert.pop() } {
                // SAFETY: as above.
                unsafe {
                    let (_, want) = place.waiter();
                    self.link(home, place, want);
                }
            }
        }
        moved
    }
}

/// When a thread goes on that has nothing to wait for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Goes {
    AtOnce,
    /// It queues all the same, and others run. Then the gate's own rule lets it go. Only a test wants that:
    /// [`Stumble::WaitOnce`].
    Late,
}
impl Goes {
    /// Goes wherever a thread may have to wait, once for each time.
    pub(crate) fn here<P: Platform>() -> Goes {
        if P::stumbles(Stumble::WaitOnce) {
            Goes::Late
        } else {
            Goes::AtOnce
        }
    }
}

/// How a wait begins.
enum First<G> {
    Go(G),
    Refused(Alerts),
    Queued,
    /// It could have gone on.
    #[cfg(carrick_planted)]
    Late,
}

impl<T: State, L: Spin, P: Platform> Gate<T, L, P> {
    pub fn new(state: T) -> Self {
        Gate(Locked::new(Waiting {
            state,
            queue: Queue::new(),
            #[cfg(carrick_planted)]
            late: false,
            #[cfg(carrick_planted)]
            lawless: false,
            #[cfg(carrick_planted)]
            owed: None,
        }))
    }
    /// Takes the lock for `f`, and then restores the law.
    pub(crate) fn hold<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut Waiting<T, L, P>, &mut At<'_, L>) -> R,
    ) -> R {
        self.hold_raw(at, |w, at| {
            let r = f(w, at);
            w.settle(at);
            r
        })
    }
    /// The same, but `f` calls `settle` itself, and only if it can have let somebody go. A test build
    /// looks whether that was right. Everybody who changes something takes the lock through here,
    /// except for a requeue, which takes two.
    pub(crate) fn hold_raw<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut Waiting<T, L, P>, &mut At<'_, L>) -> R,
    ) -> R {
        self.0.hold(at, |w, at| {
            #[cfg(carrick_planted)]
            w.catch_up(at);
            let r = f(w, at);
            w.audit();
            r
        })
    }

    /// Looks at or changes the state. Waiters it satisfies are granted before the lock opens.
    pub fn with<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut T, &mut At<'_, L>) -> R,
    ) -> R {
        let r = self.hold(at, |w, at| f(&mut w.state, at));
        #[cfg(carrick_planted)]
        if wrong!(GrantOutsideLock) {
            self.0.hold(at, |w, _| {
                let Some(place) = w.owed.take() else { return };
                // SAFETY: none. That's the mistake.
                unsafe {
                    let got = w.state.take(&place.as_ref().waiter().1);
                    place.as_ref().inner(|i| i.got = Some(got))
                }
            })
        }
        r
    }
    /// For calls that may not block. `None` means "not there", and nothing else.
    pub fn try_now<H: Level>(&self, at: &mut At<'_, H>, want: &T::Want) -> Option<T::Got> {
        self.hold_raw(at, |w, at| {
            let got = w.may_go(want).then(|| w.state.take(want));
            if got.is_some() && !wrong!(TryNowWithoutLaw) {
                w.settle(at);
            }
            got
        })
    }
    /// For a lock whose holders are mostly quick, before the caller queues for it. Gives up at once
    /// if somebody else has queued, because nobody may overtake them.
    pub(crate) fn try_briefly<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        want: &T::Want,
    ) -> Option<T::Got> {
        for tries in 0.. {
            let (got, queued) = self.hold_raw(at, |w, at| {
                let got = w.may_go(want).then(|| w.state.take(want));
                if got.is_some() {
                    w.settle(at);
                }
                (got, !w.queue.is_empty())
            });
            if got.is_some() || (queued && !wrong!(TryBriefIgnoresQueue)) || !P::try_again(tries) {
                return got;
            }
        }
        None
    }
    /// Sleeps until granted.
    pub fn wait<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        until: Until,
    ) -> Result<T::Got, Ended> {
        let Ok(r) = self.wait_unless(at, me, want, until, |_, _| Ok::<_, Infallible>(()));
        r
    }
    /// As `wait`, but `veto` runs first, in the lock hold that enrols (a futex's check).
    pub fn wait_unless<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        until: Until,
        veto: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<(), E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        self.wait_until(at, me, want, until, Goes::here::<P>(), veto)
    }
    /// `goes` as for `wait_for`.
    pub(crate) fn wait_until<H: MayWaitForever, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        until: Until,
        goes: Goes,
        veto: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<(), E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        // `Mutex` is the only one who waits for its turn here.
        let accept = if wrong!(MutexHidesAKill) && T::NAME == "a sleeping lock" {
            until.accept
        } else {
            until.accept.or(Alerts::KILL)
        };
        self.wait_for(at, me, want, until.deadline, accept, goes, veto)
    }
    /// Sleeps until granted, even if the thread is killed.
    pub fn wait_prompt<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
    ) -> T::Got
    where
        T: Prompt,
    {
        self.wait_prompt_after(at, me, want, |_| ())
    }
    /// The same, but `first` runs before anything else, in the lock hold that looks and queues.
    pub fn wait_prompt_after<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        first: impl FnOnce(&mut T),
    ) -> T::Got
    where
        T: Prompt,
    {
        self.wait_promptly(at, me, want, Goes::here::<P>(), first)
    }
    /// `goes` as for `wait_for`.
    pub(crate) fn wait_promptly<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        goes: Goes,
        first: impl FnOnce(&mut T),
    ) -> T::Got
    where
        T: Prompt,
    {
        let accept = if wrong!(PromptTakesKill) {
            Alerts::KILL
        } else {
            Alerts::NONE
        };
        let veto = |state: &mut T, _: &mut At<'_, L>| {
            first(state);
            Ok::<_, Infallible>(())
        };
        let Ok(r) = self.wait_for(at, me, want, None, accept, goes, veto);
        must(r.ok(), "I8: a prompt wait ended without its result")
    }

    /// `goes` is about a thread that could go on.
    #[expect(clippy::too_many_arguments, reason = "every way to wait ends here")]
    fn wait_for<H: MaySleep, E>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        want: T::Want,
        deadline: Option<Ticks>,
        accept: Alerts,
        #[cfg_attr(
            not(carrick_planted),
            expect(unused_variables, reason = "no test wants anything here")
        )]
        goes: Goes,
        veto: impl FnOnce(&mut T, &mut At<'_, L>) -> Result<(), E>,
    ) -> Result<Result<T::Got, Ended>, E> {
        // Then it goes on as if it had only been slow on its way here.
        #[cfg(carrick_planted)]
        let killed = goes == Goes::Late && P::stays_until_killed(at);
        #[cfg(carrick_planted)]
        let goes = if killed { Goes::AtOnce } else { goes };
        let place = pin!(Place::new());
        let place = place.as_ref();
        let who = Who::Thread(me.word(), Source::Gate);
        // 1. Look and queue, in one hold of the lock.
        let first = self.hold(at, |w, at| {
            veto(&mut w.state, at)?;
            #[cfg(carrick_planted)]
            if killed && accept.both(Alerts::KILL).any() {
                return Ok(First::Refused(Alerts::KILL));
            }
            // It would have gone on whatever it was told, so only a kill may end this wait.
            #[cfg(carrick_planted)]
            if goes == Goes::Late
                && !wrong!(NobodyQueuesLate)
                && w.may_go(&want)
                && me.word().arm(accept.both(Alerts::KILL)).is_ok()
            {
                w.late = true;
                // SAFETY: as below.
                unsafe { w.queue_up(self, &place, who, want) };
                return Ok(First::Late);
            }
            if w.may_go(&want) {
                #[cfg(test)]
                check(!w.overtakes(), "I10: a newcomer overtook the first waiter");
                return Ok(First::Go(w.state.take(&want)));
            }
            #[cfg(carrick_planted)]
            if wrong!(CheckThenEnrol) {
                return Ok(First::Refused(Alerts::NONE));
            }
            if let Err(due) = me.word().arm(accept) {
                return Ok(First::Refused(due));
            }
            // SAFETY: it is pinned here, and we don't return before we have left the queue.
            unsafe { w.queue_up(self, &place, who, want) };
            Ok(First::Queued)
        })?;
        #[cfg(carrick_planted)]
        let first = if wrong!(CheckThenEnrol) && matches!(first, First::Refused(_)) {
            self.hold(at, |w, _| {
                w.lawless = true;
                #[expect(clippy::let_underscore_must_use, reason = "that's the mistake")]
                let _ = me.word().arm(accept);
                // SAFETY: as above.
                unsafe { w.queue_up(self, &place, who, want) };
                First::Queued
            })
        } else {
            first
        };
        match first {
            First::Go(got) => return Ok(Ok(got)),
            First::Refused(due) => return Ok(Err(Ended::by(due))),
            First::Queued => {}
            #[cfg(carrick_planted)]
            First::Late => {
                P::others_run(at);
                // Whoever had the lock meanwhile has let it go, or this does.
                self.hold(at, |_, _| {});
                // Or somebody else was faster, and from now on it waits as everybody does.
                me.word().accept_too(accept)
            }
        }
        // 2. Sleep until something has claimed the word.
        sleep(at, me, deadline);
        // 3. Leave the queue and read the result, in one hold of the lock.
        let got = leave(place, at);
        Ok(end(me, got, deadline))
    }

    /// Changes the state, grants, then changes it back, in one hold (`FUTEX_WAKE`, `PulseEvent`).
    pub fn pulse<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        set: impl FnOnce(&mut T),
        clear: impl FnOnce(&mut T) -> R,
    ) -> R {
        self.hold(at, |w, at| {
            set(&mut w.state);
            if !wrong!(PulseWithoutLaw) {
                w.settle(at);
            }
            // Afterwards, whoever has been overlooked waits for something that isn't there any more.
            w.audit();
            clear(&mut w.state)
        })
    }
    /// A `pulse` that `set` may refuse. The same hold then moves up to `n` of the waiters that
    /// `pick` gives a new want to `to`, which may be this gate, and says how many.
    ///
    /// Both gates must be in a table that is never freed, and only threads may wait in them: moving
    /// an object stops the kernel.
    pub fn pulse_and_requeue<H: Level, R, E>(
        &'static self,
        to: &'static Self,
        at: &mut At<'_, H>,
        n: u32,
        set: impl FnOnce(&mut T) -> Result<(), E>,
        pick: impl Fn(&T::Want) -> Option<T::Want>,
        clear: impl FnOnce(&mut T) -> R,
    ) -> Result<(R, u32), E> {
        self.0.hold_pair(&to.0, at, |a, mut b, at| {
            #[cfg(carrick_planted)]
            {
                a.catch_up(at);
                if let Some(b) = &mut b {
                    b.catch_up(at)
                }
            }
            let done = set(&mut a.state).map(|()| {
                if !wrong!(RequeueWakesWithoutLaw) {
                    a.settle(at);
                }
                a.audit();
                let r = clear(&mut a.state);
                (r, a.shift(b.as_deref_mut(), to, n, pick))
            });
            if !wrong!(RequeueMovesWithoutLaw) {
                a.settle(at);
            }
            a.audit();
            if let Some(b) = b {
                if !wrong!(RequeueMovesWithoutLaw) {
                    b.settle(at);
                }
                b.audit()
            }
            done
        })
    }

    /// An object joins the queue. The node keeps `owner` alive until it is withdrawn, or
    /// [`Observer::granted`] has returned. `node` finds it inside the owner. It must be waiting for
    /// nothing, here or at another gate. If more than one CPU may change its wait, give the object
    /// a lock of its own: two CPUs enrolling one node stop the kernel. If the gate is ready for it
    /// already, it is granted at once.
    ///
    /// Because the node keeps `owner` alive, an object waiting at its own gate never ends by
    /// itself: its owner must withdraw the node first.
    ///
    /// Nothing keeps the gate alive, so its owner must withdraw the node first. The kernel stops if
    /// a gate is dropped with a node in it. It also stops if one was moved, replaced or swapped, at
    /// the next `withdraw` or `check` of a node that was in it: both compare the address and look
    /// for the node in this gate's own queue. Once the node is granted, the gate may go: nothing
    /// looks for it again.
    pub fn enrol<O: Observer<T>, H: Level>(
        &self,
        at: &mut At<'_, H>,
        owner: &O::Ref,
        node: fn(&O) -> &Node<T, L, P>,
        want: T::Want,
    ) {
        node(owner).enrol::<O, H>(at, owner.clone(), self, want)
    }
    /// The node waits for nothing afterwards. If it was granted and [`Observer::granted`] hasn't
    /// been called yet, the result comes back here instead. One step decides which of the two gets
    /// it.
    ///
    /// After a `None`, one last `granted` may still be on its way on another CPU, even once the node
    /// has been enrolled again. So an object that enrols again must be able to tell which wait a
    /// call belongs to: by its `Got`, or, for a timer, by looking at the time.
    pub fn withdraw<H: Level>(&self, at: &mut At<'_, H>, node: &Node<T, L, P>) -> Option<T::Got> {
        node.withdraw(at, self)
    }
    /// For the idle check. Is anybody at fault that this node waits here? Says in `out` what it
    /// waits for. The answer is only about this moment, unless every CPU is idle.
    pub fn check<H: Level>(
        &self,
        at: &mut At<'_, H>,
        node: &Node<T, L, P>,
        out: &mut dyn fmt::Write,
    ) -> Waits {
        let home = self;
        #[cfg(carrick_planted)]
        let home = if wrong!(ACheckFollowsItsGate) {
            // SAFETY: none. That's the mistake.
            unsafe { &*node.home() }
        } else {
            home
        };
        home.0.hold(at, |w, at| node.check(w, home, at, out))
    }
    /// The same for a thread's place.
    ///
    /// # Safety
    /// `place` is in this queue.
    pub(crate) unsafe fn look(
        &self,
        place: &Place<T, L, P>,
        at: &mut At<'_, Drain>,
        out: &mut dyn fmt::Write,
    ) -> Waits {
        // It neither restores the law nor stops, and `check` doesn't either: the idle check says what is
        // wrong, and goes on.
        // SAFETY: the caller's.
        self.0.hold(at, |w, _| unsafe { w.look(place, out) })
    }

    /// For a thread that is armed already: claims it for this gate, or queues it. True if its wait
    /// is decided.
    ///
    /// # Safety
    /// The caller doesn't return before it has called `leave`.
    unsafe fn join<H: Level>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, P>,
        source: Source,
        place: Pin<&Place<T, L, P>>,
        want: T::Want,
    ) -> bool {
        self.hold_raw(at, |w, at| {
            if !w.may_go(&want) {
                // SAFETY: it is pinned, and the caller's.
                unsafe { w.queue_up(self, &place, Who::Thread(me.word(), source), want) };
                return false;
            }
            place.move_to(self);
            if me.word().claim(source) {
                let got = w.state.take(&want);
                // SAFETY: it is in no queue, and it is this thread's own.
                unsafe { place.inner(|i| i.got = Some(got)) };
                if !wrong!(JoinWithoutLaw) {
                    w.settle(at);
                }
            }
            true
        })
    }
}
#[cfg(test)]
impl<T: State, L: Spin, P: Platform> Waiting<T, L, P> {
    /// Would somebody who goes now overtake a live waiter?
    fn overtakes(&self) -> bool {
        // SAFETY: we hold the lock, and it is in our queue.
        T::FIFO
            && self
                .queue
                .first()
                .is_some_and(|f| match unsafe { f.waiter() }.0 {
                    // SAFETY: as in `settle`.
                    Who::Thread(word, _) => unsafe { (*word).waiting() },
                    Who::Object(_) => true,
                })
    }
}

/// Each CPU's clock is a gate too: a timer claims its thread under the clock's lock.
pub struct Clock {
    now: Ticks,
}
impl Clock {
    pub const fn new(now: Ticks) -> Clock {
        Clock { now }
    }
}
impl State for Clock {
    type Want = Ticks;
    type Got = ();
    const NAME: &'static str = "the clock";
    fn ready(&self, deadline: &Ticks) -> bool {
        self.now >= *deadline
    }
    fn take(&mut self, _: &Ticks) {}
}
pub type Timers<P> = Gate<Clock, TimerL, P>;
impl<P: Platform> Waiting<Clock, TimerL, P> {
    /// The queue is sorted by deadline, so the head holds the earliest.
    fn earliest(&self) -> Option<Ticks> {
        let first = self.queue.first()?;
        // SAFETY: we hold the lock, and it is in our queue.
        Some(unsafe { first.waiter().1 })
    }
}
impl<P: Platform> Timers<P> {
    /// Does anybody wait for a time here? For whoever holds the one lock under every spinlock, and has to know that of another CPU's
    /// clock. It's true until that lock opens.
    ///
    /// # Safety
    /// The caller isn't in a hold of this clock.
    pub unsafe fn has_a_waiter<H: Spin>(&self, at: &At<'_, H>) -> bool {
        // SAFETY: the caller's.
        unsafe { self.0.look_beside(at, |w| !w.queue.is_empty()) }
    }
    /// Everything that is due by `now` is granted. Returns the earliest deadline that is left, for
    /// this CPU's alarm. A thread that goes to sleep may add an earlier one, so ask again whenever
    /// one has.
    pub fn tick<H: Level>(&self, at: &mut At<'_, H>, now: Ticks) -> Option<Ticks> {
        #[cfg(carrick_planted)]
        if wrong!(TimerClaimsLate) {
            // Take the timer off the queue, and claim its thread once the lock is open.
            let due = self.hold(at, |w, _| {
                (w.state.now, w.lawless) = (now, true);
                let place = w.queue.first()?;
                // SAFETY: we hold the lock, and it is in our queue.
                unsafe {
                    w.queue.unlink(place);
                    Some(place.waiter().0)
                }
            });
            note!("a timer is off the queue, its thread not yet claimed");
            if let Some(Who::Thread(word, source)) = due {
                // SAFETY: the models keep their threads until the end.
                unsafe { (*word).claim(source) };
                crate::drain::queue_woken::<H, P>(at);
            }
            return None;
        }
        self.hold_raw(at, |w, at| {
            w.state.now = if wrong!(ClockGoesBack) {
                now
            } else {
                w.state.now.max(now)
            };
            w.settle(at);
            w.earliest()
        })
    }
}

fn sleep<H: MaySleep, P: Platform>(
    at: &mut At<'_, H>,
    me: &Current<'_, P>,
    deadline: Option<Ticks>,
) {
    let Some(deadline) = deadline else {
        return me.word().sleep(at);
    };
    let clock = P::clock();
    let timer = pin!(Place::new());
    let timer = timer.as_ref();
    // SAFETY: we leave below.
    unsafe { clock.join(at, me, Source::Clock, timer, deadline) };
    me.word().sleep(at);
    #[cfg(carrick_planted)]
    if wrong!(LeavesThisCpusClock) {
        timer.move_to(P::clock())
    }
    leave(timer, at);
}

/// Unlinks it under the lock of the gate that it calls home, which a requeue may have changed.
fn leave<T: State, L: Spin, P: Platform, H: Level>(
    place: Pin<&Place<T, L, P>>,
    at: &mut At<'_, H>,
) -> Option<T::Got> {
    loop {
        let home = place.home();
        // SAFETY: its thread borrows the gate that it joined. Requeue is only for gates that are
        // never freed, and so are clocks.
        let left = unsafe { &*home }.hold_raw(at, |w, at| {
            if place.home() != home && !wrong!(StaleHome) {
                return None;
            }
            let was_first = w.is_fifo_head(&place);
            // SAFETY: we hold the lock of its home.
            unsafe { w.queue.unlink(&place) };
            if was_first && !wrong!(LeaveWithoutLaw) {
                w.settle(at);
            }
            // SAFETY: we hold the lock of its home, and it is unlinked now.
            Some(unsafe { place.inner(|i| i.got.take()) })
        });
        if let Some(got) = left {
            return got;
        }
    }
}

/// Every queue has been left. Says how the wait ended.
fn end<P: Platform, R>(
    me: &Current<'_, P>,
    got: Option<R>,
    deadline: Option<Ticks>,
) -> Result<R, Ended> {
    let (won, due) = me.word().disarm();
    check(
        got.is_some() == (won == Source::Gate),
        "I3: the result doesn't match the winner",
    );
    match won {
        Source::Gate => Ok(must(got, "I3: a gate won, but left no result")),
        Source::Clock => {
            check(deadline.is_some(), "I3: timed out without a deadline");
            Err(Ended::TimedOut)
        }
        Source::Alert => {
            check(due.any(), "I3: an alert won, but none is due");
            Err(Ended::by(due))
        }
    }
}

/// One of several things that a thread waits for. It keeps its own result, and stays on the thread
/// that made it.
pub struct Watch<'g, T: State, L: Spin, P: Platform> {
    gate: &'g Gate<T, L, P>,
    want: T::Want,
    place: Place<T, L, P>,
    word: PhantomData<(&'g Word<P>, *mut ())>,
}
impl<'g, T: State, L: Spin, P: Platform> Watch<'g, T, L, P> {
    pub fn new(gate: &'g Gate<T, L, P>, _: &Current<'g, P>, want: T::Want) -> Self {
        Watch {
            gate,
            want,
            place: Place::new(),
            word: PhantomData,
        }
    }
    /// Takes this gate's result. A result nobody fetches is dropped at the next wait.
    pub fn got(self: Pin<&Self>) -> Option<T::Got> {
        // SAFETY: it is in a queue only during `wait_any`, and that is where our thread is then.
        unsafe { self.place.inner(|i| i.got.take()) }
    }
    fn place(self: Pin<&Self>) -> Pin<&Place<T, L, P>> {
        // SAFETY: the place is pinned with its watch.
        unsafe { self.map_unchecked(|w| &w.place) }
    }
}
/// A [`Watch`] with its type forgotten.
pub trait Watched<P: Platform>: sealed::Watched<P> {}
impl<T: State, L: Spin, P: Platform> Watched<P> for Watch<'_, T, L, P> {}
mod sealed {
    use super::*;
    pub trait Watched<P: Platform> {
        /// # Safety
        /// The caller doesn't return before it has called `leave`.
        unsafe fn join(self: Pin<&Self>, at: &mut At<'_, Top>, me: &Current<'_, P>) -> bool;
        fn try_now(self: Pin<&Self>, at: &mut At<'_, Top>) -> bool;
        /// Drops a result that nobody fetched.
        fn forget(self: Pin<&Self>);
        /// Leaves the queue. True if this one won.
        fn leave(self: Pin<&Self>, at: &mut At<'_, Top>) -> bool;
    }
}
impl<T: State, L: Spin, P: Platform> Watch<'_, T, L, P> {
    /// Keeps the result, and says whether there is one.
    fn keep(&self, got: Option<T::Got>) -> bool {
        let some = got.is_some();
        // SAFETY: this watch is in no queue (called before any watch joins, or after `leave`
        // unlinked it), and belongs to this thread.
        unsafe { self.place.inner(|i| i.got = got) };
        some
    }
}
impl<T: State, L: Spin, P: Platform> sealed::Watched<P> for Watch<'_, T, L, P> {
    unsafe fn join(self: Pin<&Self>, at: &mut At<'_, Top>, me: &Current<'_, P>) -> bool {
        // SAFETY: the caller's.
        unsafe {
            self.gate
                .join(at, me, Source::Gate, self.place(), self.want)
        }
    }
    fn try_now(self: Pin<&Self>, at: &mut At<'_, Top>) -> bool {
        self.keep(self.gate.try_now(at, &self.want))
    }
    fn forget(self: Pin<&Self>) {
        self.keep(None);
    }
    fn leave(self: Pin<&Self>, at: &mut At<'_, Top>) -> bool {
        self.keep(leave(self.place(), at))
    }
}

/// Waits for whichever comes first, and says which. It looks at every gate before it looks at the
/// alerts. Each [`Watch`] in `set` must be distinct: listing one twice stops the kernel.
pub fn wait_any<P: Platform>(
    at: &mut At<'_, Top>,
    me: &Current<'_, P>,
    set: &[Pin<&dyn Watched<P>>],
    until: Until,
) -> Result<usize, Ended> {
    // Forget every old result before any watch is in a queue: one may be listed twice.
    set.iter().for_each(|w| w.forget());
    let accept = if wrong!(AnyIgnoresAKill) {
        until.accept
    } else {
        until.accept.or(Alerts::KILL)
    };
    if let Err(due) = me.word().arm(accept) {
        // Linux's `ppoll` reports a ready descriptor even with a signal pending, and `wait` looks at
        // its gate first too.
        let ready = if wrong!(AnyRefusedBlind) {
            None
        } else {
            set.iter().position(|w| w.try_now(at))
        };
        return ready.ok_or(Ended::by(due));
    }
    // SAFETY: we leave below.
    let decided = set.iter().position(|w| unsafe { w.join(at, me) });
    let joined = decided.map_or(set.len(), |i| i + 1);
    sleep(at, me, until.deadline);
    let mut won = None;
    for (i, w) in set.iter().take(joined).enumerate() {
        if wrong!(AnyStays) && won.is_some() {
            break;
        }
        if w.leave(at) {
            check(won.is_none(), "I1: two gates won one wait");
            won = Some(i);
        }
    }
    end(me, won, until.deadline)
}

#[cfg(test)]
pub(crate) mod looks {
    use core::cell::Cell;
    std::thread_local! {
        static SETTLE: Cell<usize> = const { Cell::new(0) };
        static CLOCK: Cell<usize> = const { Cell::new(0) };
    }
    pub(crate) fn settle() {
        SETTLE.with(|n| n.set(n.get() + 1));
    }
    pub(crate) fn clock() {
        CLOCK.with(|n| n.set(n.get() + 1));
    }
    pub(crate) fn take_settle() -> usize {
        SETTLE.with(|n| n.replace(0))
    }
    pub(crate) fn take_clock() -> usize {
        CLOCK.with(|n| n.replace(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DrainList, Keep, ObjectL, RawLock};
    use std::{
        boxed::Box,
        cell::{Cell, UnsafeCell},
        ops::Deref,
        ptr::NonNull,
        sync::{
            Arc,
            atomic::{AtomicPtr, AtomicU64, Ordering},
        },
        vec::Vec,
    };

    /// A single-threaded platform for counting looks and checking random sequences against a list.
    struct Plain;
    std::thread_local! {
        static LIST: DrainList = const { DrainList::new() };
        static EARLIER: Cell<usize> = const { Cell::new(0) };
    }
    struct NoLock;
    impl RawLock for NoLock {
        const ONE: bool = true;
        fn new() -> Self {
            NoLock
        }
        unsafe fn hold<R>(&self, f: impl FnOnce() -> R) -> R {
            f()
        }
    }
    // SAFETY: used on one thread at a time.
    unsafe impl Platform for Plain {
        type U64 = AtomicU64;
        type Ptr<T> = AtomicPtr<T>;
        type Cell<T> = UnsafeCell<T>;
        type Lock = NoLock;
        type Seat = ();
        unsafe fn switch_away<H: MaySleep>(_: &(), _: &mut At<'_, H>, _: impl FnOnce() -> bool) {
            unreachable!("plain tests never park")
        }
        unsafe fn queue(_: *const (), _: &mut At<'_, Drain>) {}
        fn nudge(_: &()) {}
        unsafe fn drain_list<R>(f: impl FnOnce(&DrainList) -> R) -> R {
            LIST.with(f)
        }
        fn clock() -> &'static Timers<Self> {
            unreachable!("plain tests pass a clock directly")
        }
        fn time_was_set(_: &Timers<Self>, alarm: AlarmIs) {
            if matches!(alarm, AlarmIs::TooLate) {
                EARLIER.with(|n| n.set(n.get() + 1));
            }
        }
        fn try_again(_: u32) -> bool {
            false
        }
    }
    fn top() -> At<'static, Top> {
        // SAFETY: one test per thread, nothing held.
        unsafe { At::enter() }
    }
    fn drain() {
        let mut at = top();
        LIST.with(|l| l.run(&mut at.lend()));
    }
    fn take_earlier() -> usize {
        EARLIER.with(|n| n.replace(0))
    }

    struct Shared<T>(Arc<T>);
    impl<T> Clone for Shared<T> {
        fn clone(&self) -> Self {
            Shared(self.0.clone())
        }
    }
    impl<T> Deref for Shared<T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.0
        }
    }
    // SAFETY: `Arc` keeps the target pinned until the last reference drops.
    unsafe impl<T: Send + Sync> Keep<T> for Shared<T> {
        fn into_raw(self) -> NonNull<T> {
            // SAFETY: `Arc::into_raw` is never null.
            unsafe { NonNull::new_unchecked(Arc::into_raw(self.0).cast_mut()) }
        }
        unsafe fn from_raw(raw: NonNull<T>) -> Self {
            // SAFETY: came from `into_raw`.
            Shared(unsafe { Arc::from_raw(raw.as_ptr()) })
        }
    }

    #[derive(Default)]
    struct Bucket {
        key: u32,
        budget: u32,
        woken: u32,
    }
    impl State for Bucket {
        type Want = u32;
        type Got = ();
        const NAME: &'static str = "a futex";
        fn ready(&self, key: &u32) -> bool {
            self.budget > 0 && self.key == *key
        }
        fn take(&mut self, _: &u32) {
            self.budget -= 1;
            self.woken += 1;
        }
        fn is_over(&self) -> bool {
            self.budget == 0
        }
    }
    struct Sleeper {
        node: Node<Bucket, ObjectL, Plain>,
        woke: AtomicU64,
    }
    impl Observer<Bucket> for Sleeper {
        type Ref = Shared<Self>;
        fn granted(this: &Shared<Self>, _: &mut At<'_, Drain>, _: ()) {
            this.woke.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct Bell {
        node: Node<Clock, TimerL, Plain>,
        id: usize,
        fired: Arc<std::sync::Mutex<Vec<usize>>>,
    }
    impl Observer<Clock> for Bell {
        type Ref = Shared<Self>;
        fn granted(this: &Shared<Self>, _: &mut At<'_, Drain>, _: ()) {
            this.fired.lock().unwrap().push(this.id);
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Waking one of 1,000 sleepers stops looking once the budget is spent.
    #[test]
    fn a_wake_of_one_looks_at_few() {
        const N: usize = 1_000;
        let gate = Gate::<Bucket, ObjectL, Plain>::new(Bucket::default());
        let mut sleepers: Vec<_> = (0..N)
            .map(|_| {
                Shared(Arc::new(Sleeper {
                    node: Node::new(),
                    woke: AtomicU64::new(0),
                }))
            })
            .collect();
        for s in &sleepers {
            gate.enrol(&mut top(), s, |s: &Sleeper| &s.node, 1);
        }

        // 1. Waking 1 of 1,000 matching sleepers via `pulse` looks at 1 waiter, not 2,998.
        let _ = looks::take_settle();
        let woken1 = gate.pulse(
            &mut top(),
            |b| {
                *b = Bucket {
                    key: 1,
                    budget: 1,
                    woken: 0,
                }
            },
            |b| {
                b.budget = 0;
                b.woken
            },
        );
        let seen1 = looks::take_settle();
        drain();

        // 2. Waking 0 looks at nobody.
        let _ = looks::take_settle();
        let woken0 = gate.pulse(
            &mut top(),
            |b| {
                *b = Bucket {
                    key: 1,
                    budget: 0,
                    woken: 0,
                }
            },
            |b| b.woken,
        );
        let seen0 = looks::take_settle();

        // 3. Waking 1 via `with` stops immediately after the grant too.
        let _ = looks::take_settle();
        gate.with(&mut top(), |b, _| {
            *b = Bucket {
                key: 1,
                budget: 1,
                woken: 0,
            }
        });
        let seen_with = looks::take_settle();
        drain();

        // 4. Re-enrol the two woken ones at key 2 behind the 998 on key 1, and wake 1 of key 2:
        //    must stop right after granting the 999th (not scan the 1,000th or run pass 2 / after clear).
        for s in &sleepers[..2] {
            gate.enrol(&mut top(), s, |s: &Sleeper| &s.node, 2);
        }
        let _ = looks::take_settle();
        let woken2 = gate.pulse(
            &mut top(),
            |b| {
                *b = Bucket {
                    key: 2,
                    budget: 1,
                    woken: 0,
                }
            },
            |b| {
                b.budget = 0;
                b.woken
            },
        );
        let seen2 = looks::take_settle();
        drain();

        let woke0 = sleepers[0].woke.load(Ordering::Relaxed);
        let woke1 = sleepers[1].woke.load(Ordering::Relaxed);

        // Clean up every enrolled node before asserting so a failure unwinds cleanly.
        for s in sleepers.drain(..) {
            let _ = gate.withdraw(&mut top(), &s.node);
        }
        drain();

        assert_eq!(woken1, 1);
        assert_eq!(woke0, 2);
        assert_eq!(woke1, 1);
        assert!(
            seen1 <= 2,
            "waking one of {N} looked at {seen1} waiters in settle"
        );
        assert_eq!(woken0, 0);
        assert_eq!(seen0, 0, "waking zero looked at {seen0} waiters in settle");
        assert!(
            seen_with <= 2,
            "with waking one of {N} looked at {seen_with} waiters in settle"
        );
        assert_eq!(woken2, 1);
        assert_eq!(
            seen2,
            N - 1,
            "waking one at position {} looked at {seen2} waiters in settle",
            N - 1
        );
    }

    /// Inserting 1,000 times, firing the next one, and cancelling early each take O(log N) looks.
    #[test]
    fn a_time_finds_its_place() {
        loom::model(|| {
            const N: usize = 1_000;
            // An AVL tree of 1,000 nodes has height at most 14; descent + rebalance <= 30 looks.
            const LIMIT: usize = 32;

            let mut rng = Rng(0x5eed_cafe_1234_5678);
            let patterns: [(&str, Vec<u64>); 5] = [
                ("falling", (1..=N as u64).rev().collect()),
                (
                    "falling behind 1",
                    core::iter::once(1).chain((2..=N as u64).rev()).collect(),
                ),
                ("rising", (1..=N as u64).collect()),
                ("random", (0..N).map(|_| 1 + rng.below(10_000)).collect()),
                ("equal", std::vec![500; N]),
            ];

            let mut failure: Option<std::string::String> = None;

            for (name, deadlines) in patterns {
                let clock = Timers::<Plain>::new(Clock::new(Ticks(0)));
                let words: Vec<_> = (0..N).map(|_| Box::pin(Word::<Plain>::new(()))).collect();
                let places: Vec<_> = (0..N)
                    .map(|_| Box::pin(Place::<Clock, TimerL, Plain>::new()))
                    .collect();

                let mut max_insert = 0;
                for i in 0..N {
                    assert!(words[i].arm(Alerts::NONE).is_ok());
                    // SAFETY: `words[i]` is pinned and outlives this call.
                    let me = unsafe { Current::new(&words[i]) };
                    let _ = looks::take_clock();
                    // SAFETY: `places[i]` is pinned and left below before dropping.
                    let decided = unsafe {
                        clock.join(
                            &mut top(),
                            &me,
                            Source::Clock,
                            places[i].as_ref(),
                            Ticks(deadlines[i]),
                        )
                    };
                    let seen = looks::take_clock();
                    assert!(!decided);
                    max_insert = max_insert.max(seen);
                    if seen > LIMIT && failure.is_none() {
                        failure = Some(std::format!(
                            "{name}: insert #{i} (deadline {}) took {seen} looks (limit {LIMIT})",
                            deadlines[i]
                        ));
                    }
                }

                // Cancel half of the timers early (from the front, middle and back) via `leave`.
                let mut max_cancel = 0;
                for i in (0..N).step_by(2) {
                    assert!(words[i].claim(Source::Gate));
                    let _ = looks::take_clock();
                    let _ = leave(places[i].as_ref(), &mut top());
                    let seen = looks::take_clock();
                    max_cancel = max_cancel.max(seen);
                    if seen > LIMIT && failure.is_none() {
                        failure = Some(std::format!(
                            "{name}: cancel #{i} took {seen} looks (limit {LIMIT})"
                        ));
                    }
                    let _ = words[i].disarm();
                }

                // Tick past the rest in sorted steps: firing each due timer takes O(log N) looks.
                let mut remaining: Vec<u64> = (1..N).step_by(2).map(|i| deadlines[i]).collect();
                remaining.sort_unstable();
                remaining.dedup();
                for t in remaining {
                    let _ = looks::take_clock();
                    let next = clock.tick(&mut top(), Ticks(t));
                    let seen = looks::take_clock();
                    assert!(next.is_none_or(|n| n > Ticks(t)));
                    let fired_at_t = (1..N)
                        .step_by(2)
                        .filter(|&i| deadlines[i] == t)
                        .count()
                        .max(1);
                    if seen > LIMIT * fired_at_t && failure.is_none() {
                        failure = Some(std::format!(
                            "{name}: tick({t}) firing {fired_at_t} took {seen} looks"
                        ));
                    }
                }
                for i in (1..N).step_by(2) {
                    let _ = leave(places[i].as_ref(), &mut top());
                    let (won, _) = words[i].disarm();
                    assert_eq!(won, Source::Clock);
                }
                let _ = (max_insert, max_cancel);
            }
            if let Some(why) = failure {
                panic!("{why}");
            }
        });
    }

    /// Random sequences of clock operations (enrol, withdraw, thread join/leave, tick, requeue)
    /// match a simple sorted list on every step: earliest alarm, `AlarmIs::TooLate`, firing order
    /// (including FIFO for equal deadlines), and `has_a_waiter`.
    #[test]
    fn random_clock_matches_a_list() {
        loom::model(|| {
            const OPS: usize = 2_000;
            const SLOTS: usize = 48;

            let clocks = Box::leak(Box::new([
                Timers::<Plain>::new(Clock::new(Ticks(0))),
                Timers::<Plain>::new(Clock::new(Ticks(0))),
            ]));
            let fired = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
            let bells: Vec<_> = (0..SLOTS)
                .map(|id| {
                    Shared(Arc::new(Bell {
                        node: Node::new(),
                        id,
                        fired: fired.clone(),
                    }))
                })
                .collect();

            // Simple reference model for each clock: (deadline, seq, id).
            let mut model: [Vec<(u64, u64, usize)>; 2] = [Vec::new(), Vec::new()];
            let mut now: [u64; 2] = [0, 0];
            let mut on_clock: [Option<usize>; SLOTS] = [None; SLOTS];
            let mut seq: u64 = 0;
            let mut rng = Rng(0x1234_5678_9abc_def0);
            let mut failure: Option<std::string::String> = None;

            for step in 0..OPS {
                if failure.is_some() {
                    break;
                }
                let c = rng.below(2) as usize;
                let op = rng.below(10);
                match op {
                    // Enrol a free slot with a random deadline (past, equal, near, or far).
                    0..=4 => {
                        let id = rng.below(SLOTS as u64) as usize;
                        if on_clock[id].is_some() {
                            continue;
                        }
                        let d = match rng.below(5) {
                            0 => now[c].saturating_sub(rng.below(3)),
                            1 => now[c] + 1 + rng.below(6), // lots of equal deadlines
                            2 => now[c] + 1 + rng.below(100),
                            3 => now[c] + 1000 - rng.below(1000),
                            _ => now[c] + rng.below(1 << 40),
                        };
                        let prev_min = model[c].iter().map(|e| e.0).min();
                        let expect_earlier = d > now[c] && prev_min.is_none_or(|m| d < m);

                        let _ = take_earlier();
                        fired.lock().unwrap().clear();
                        clocks[c].enrol(&mut top(), &bells[id], |b: &Bell| &b.node, Ticks(d));
                        let got_earlier = take_earlier();
                        drain();

                        if got_earlier != expect_earlier as usize {
                            failure = Some(std::format!(
                                "step {step}: AlarmIs::TooLate mismatch on enrol(id={id}, d={d}, now={})",
                                now[c]
                            ));
                        }
                        if d <= now[c] {
                            if *fired.lock().unwrap() != std::vec![id] {
                                failure = Some(std::format!(
                                    "step {step}: past timer didn't fire at once"
                                ));
                            }
                        } else {
                            if !fired.lock().unwrap().is_empty() {
                                failure = Some(std::format!("step {step}: future timer fired"));
                            }
                            seq += 1;
                            model[c].push((d, seq, id));
                            on_clock[id] = Some(c);
                        }
                    }
                    // Withdraw an enrolled slot early.
                    5..=7 => {
                        let id = rng.below(SLOTS as u64) as usize;
                        let Some(owner) = on_clock[id] else {
                            continue;
                        };
                        let got = clocks[owner].withdraw(&mut top(), &bells[id].node);
                        drain();
                        if got.is_some() {
                            failure = Some(std::format!("step {step}: non-due timer was granted"));
                        }
                        let pos = model[owner]
                            .iter()
                            .position(|e| e.2 == id)
                            .expect("model missing enrolled timer");
                        model[owner].remove(pos);
                        on_clock[id] = None;
                    }
                    // Tick forward (small step, jump, or backwards attempt).
                    _ => {
                        let target = match rng.below(4) {
                            0 => now[c].saturating_sub(rng.below(5)), // backwards: must clamp
                            1 => now[c] + 1,
                            2 => now[c] + rng.below(10),
                            _ => model[c]
                                .iter()
                                .map(|e| e.0)
                                .min()
                                .map_or(now[c] + 5, |m| m + rng.below(4)),
                        };
                        now[c] = now[c].max(target);
                        fired.lock().unwrap().clear();
                        let next = clocks[c].tick(&mut top(), Ticks(target));
                        drain();

                        let mut due: Vec<_> =
                            model[c].iter().copied().filter(|e| e.0 <= now[c]).collect();
                        due.sort_unstable(); // sorts by (deadline, seq, id) -> exact FIFO!
                        model[c].retain(|e| e.0 > now[c]);
                        for &(_, _, id) in &due {
                            on_clock[id] = None;
                        }
                        let want_fired: Vec<usize> = due.iter().map(|e| e.2).collect();
                        let got_fired = fired.lock().unwrap().clone();
                        if got_fired != want_fired {
                            failure = Some(std::format!(
                                "step {step}: wrong firing order at tick({target}) (now={}): got {got_fired:?}, want {want_fired:?}",
                                now[c]
                            ));
                        }
                        let want_next = model[c].iter().map(|e| e.0).min().map(Ticks);
                        if next != want_next && failure.is_none() {
                            failure = Some(std::format!(
                                "step {step}: wrong next alarm after tick({target}): got {next:?}, want {want_next:?}"
                            ));
                        }
                    }
                }

                // Check `has_a_waiter` on both clocks after every step.
                let mut at = top();
                struct Unit;
                impl crate::Law for Unit {
                    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
                }
                let guard = Locked::<_, crate::CpuL, Plain>::new(Unit);
                guard.hold(&mut at, |_, at| {
                    for i in 0..2 {
                        // SAFETY: neither clock is held.
                        let has = unsafe { clocks[i].has_a_waiter(at) };
                        if has == model[i].is_empty() && failure.is_none() {
                            failure =
                                Some(std::format!("step {step}: has_a_waiter wrong on clock {i}"));
                        }
                    }
                });
            }

            // Clean up all remaining timers before checking failure or running requeue checks.
            for id in 0..SLOTS {
                if let Some(c) = on_clock[id].take() {
                    let _ = clocks[c].withdraw(&mut top(), &bells[id].node);
                }
            }
            drain();

            if let Some(why) = failure {
                // SAFETY: both clocks are empty and no references remain.
                drop(unsafe { Box::from_raw(ptr::from_ref(clocks).cast_mut()) });
                panic!("{why}");
            }

            // Explicit equal-deadline check: remove a 2-child node among four equal timers and
            // confirm the remaining three still fire in FIFO order.
            let eq_at = now[0] + 50;
            for bell in &bells[..4] {
                clocks[0].enrol(&mut top(), bell, |b: &Bell| &b.node, Ticks(eq_at));
            }
            assert!(clocks[0].withdraw(&mut top(), &bells[1].node).is_none());
            fired.lock().unwrap().clear();
            assert_eq!(clocks[0].tick(&mut top(), Ticks(eq_at)), None);
            drain();
            let eq_fired = fired.lock().unwrap().clone();
            if eq_fired != std::vec![0, 2, 3] {
                // SAFETY: both clocks are empty and no references remain.
                drop(unsafe { Box::from_raw(ptr::from_ref(clocks).cast_mut()) });
                panic!(
                    "wrong firing order after equal-deadline cancel: got {eq_fired:?}, want [0, 2, 3]"
                );
            }
            now[0] = eq_at;

            // Also test same-clock and cross-clock `pulse_and_requeue` on thread places.
            let base = now[0].max(now[1]) + 100;
            let words: Vec<_> = (0..8).map(|_| Box::pin(Word::<Plain>::new(()))).collect();
            let places: Vec<_> = (0..8)
                .map(|_| Box::pin(Place::<Clock, TimerL, Plain>::new()))
                .collect();
            let initial = [
                base + 10,
                base + 5,
                base + 10,
                base + 20,
                base + 5,
                base + 15,
                base + 10,
                base + 1,
            ];
            for i in 0..8 {
                assert!(words[i].arm(Alerts::NONE).is_ok());
                // SAFETY: pinned for the duration of this block.
                let me = unsafe { Current::new(&words[i]) };
                // SAFETY: unlinked below before dropping.
                assert!(!unsafe {
                    clocks[0].join(
                        &mut top(),
                        &me,
                        Source::Clock,
                        places[i].as_ref(),
                        Ticks(initial[i]),
                    )
                });
            }
            let ((), moved_same) = clocks[0]
                .pulse_and_requeue(
                    &clocks[0],
                    &mut top(),
                    8,
                    |_| Ok::<_, Infallible>(()),
                    |d| {
                        if d.0 == base + 5 {
                            Some(Ticks(base + 12)) // moves into middle
                        } else if d.0 == base + 15 {
                            Some(Ticks(base + 2)) // moves near front
                        } else {
                            Some(Ticks(d.0 + 3))
                        }
                    },
                    |_| (),
                )
                .unwrap();
            let ((), moved_cross) = clocks[0]
                .pulse_and_requeue(
                    &clocks[1],
                    &mut top(),
                    4,
                    |_| Ok::<_, Infallible>(()),
                    |d| Some(*d),
                    |_| (),
                )
                .unwrap();
            for i in 0..8 {
                assert!(words[i].claim(Source::Gate));
                let _ = leave(places[i].as_ref(), &mut top());
                let _ = words[i].disarm();
            }
            let end0 = clocks[0].tick(&mut top(), Ticks(base + 100));
            let end1 = clocks[1].tick(&mut top(), Ticks(base + 100));
            // SAFETY: both clocks are empty and no references remain.
            drop(unsafe { Box::from_raw(ptr::from_ref(clocks).cast_mut()) });

            assert_eq!(
                moved_same, 8,
                "every timer in the same clock must move once"
            );
            assert_eq!(moved_cross, 4);
            assert_eq!(end0, None);
            assert_eq!(end1, None);
        });
    }
}
